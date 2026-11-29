<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Csrf;

use Componenta\Http\Cookie\Cookie;
use Componenta\Http\Cookie\CookieDefinition;
use Componenta\Http\Cookie\CookieHeader;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Componenta\Http\Cookie\SameSite;
use Componenta\Http\Cookie\SetCookieHeaders;
use Componenta\Stdlib\RandomToken;

use InvalidArgumentException;
use RuntimeException;

/**
 * @deprecated Prefer SessionCsrfTokenManager, NativeSessionCsrfTokenManager or HmacCsrfTokenManager.
 *
 * Legacy double-submit-cookie token manager. The cookie is constrained to
 * __Host- semantics to reduce sibling-subdomain cookie injection risk.
 */
final class CookieCsrfTokenManager implements CsrfTokenManagerInterface
{
    private const int TOKEN_BYTES = 32;

    private ?string $token = null;
    private bool $tokenRead = false;

    private readonly CookieDefinition $definition;

    public function __construct(
        private readonly string $cookieName = '__Host-csrf_token',
        private readonly int $ttl = 7200,
        string $path = '/',
        string $domain = '',
        bool $secure = true,
        string $sameSite = 'Strict',
        private readonly CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        if (!str_starts_with($cookieName, '__Host-')) {
            throw new InvalidArgumentException('Legacy CSRF cookie must use a __Host- name.');
        }

        $this->definition = new CookieDefinition(
            name: $cookieName,
            path: $path,
            domain: $domain === '' ? null : $domain,
            secure: $secure,
            sameSite: SameSite::fromString($sameSite),
        );
        // Validate the lifetime and the full emitted token size before use.
        $this->definition->createForLifetime(str_repeat('0', self::TOKEN_BYTES * 2), $ttl, time());
    }

    #[\Override]
    public function generate(): string
    {
        $token = RandomToken::generateHex(self::TOKEN_BYTES);
        $this->setCookie($this->definition->createForLifetime($token, $this->ttl, time()));
        $this->token = $token;
        $this->tokenRead = true;

        return $token;
    }

    #[\Override]
    public function validate(#[\SensitiveParameter] string $token): bool
    {
        $stored = $this->getActive();

        if ($stored === null || !RandomToken::matchesHex($token, self::TOKEN_BYTES)) {
            return false;
        }

        return hash_equals($stored, $token);
    }

    #[\Override]
    public function getActive(): ?string
    {
        if (!$this->tokenRead) {
            try {
                if (array_key_exists('HTTP_COOKIE', $_SERVER)) {
                    $header = $_SERVER['HTTP_COOKIE'];
                    $value = is_string($header)
                        ? CookieHeader::readValue([$header], [], $this->cookieName, $this->limits)
                        : null;
                } else {
                    $value = CookieHeader::readValue([], $_COOKIE, $this->cookieName, $this->limits);
                }
            } catch (InvalidArgumentException) {
                $value = null;
            }

            $this->token = $value !== null && RandomToken::matchesHex($value, self::TOKEN_BYTES)
                ? $value
                : null;
            $this->tokenRead = true;
        }

        return $this->token;
    }

    public function clear(): void
    {
        $this->setCookie($this->definition->expire());
        $this->token = null;
        $this->tokenRead = true;
    }

    private function setCookie(#[\SensitiveParameter] Cookie $cookie): void
    {
        if (headers_sent()) {
            throw new RuntimeException('Could not publish CSRF cookie.');
        }

        // Stage the exact common wire value and preserve other native fields.
        // This legacy transport requires a web SAPI; it is not a PSR-7 emitter.
        $existing = [];
        foreach (headers_list() as $header) {
            if (strncasecmp($header, 'Set-Cookie:', 11) === 0) {
                $existing[] = ltrim(substr($header, 11), " \t");
            }
        }

        try {
            $fields = SetCookieHeaders::replaceExclusive($existing, $cookie);
        } catch (InvalidArgumentException $exception) {
            throw new RuntimeException('Conflicting or malformed response cookie fields.', previous: $exception);
        }

        header_remove('Set-Cookie');
        foreach ($fields as $field) {
            header('Set-Cookie: ' . $field, false);
        }
    }
}
