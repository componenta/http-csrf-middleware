<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Csrf;

use Componenta\Http\Cookie\Cookie;
use Componenta\Http\Cookie\CookieDefinition;
use Componenta\Http\Cookie\CookieHeader;
use Componenta\Http\Cookie\SameSite;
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
        // Validate the configured lifetime before the first token is generated.
        $this->definition->createForLifetime('', $ttl, time());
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
                $header = $_SERVER['HTTP_COOKIE'] ?? null;
                $value = $header !== null && !is_string($header)
                    ? null
                    : CookieHeader::readValue($header === null ? [] : [$header], $_COOKIE, $this->cookieName);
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
        $definition = $cookie->definition;

        // The cookie object already contains a validated wire value.
        // PHP's native SAPI implements actual header emission and deletion.
        $options = [
            'expires' => $cookie->expiresAt ?? 0,
            'path' => $definition->path ?? '',
            'secure' => $definition->secure,
            'httponly' => $definition->httpOnly,
        ];
        if ($definition->sameSite !== null) {
            $options['samesite'] = $definition->sameSite->value;
        }

        if (!setrawcookie($definition->name, $cookie->value, $options)) {
            throw new RuntimeException('Could not publish CSRF cookie.');
        }
    }
}
