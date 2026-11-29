<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Csrf\Tests;

use Componenta\Http\Middleware\Csrf\CookieCsrfTokenManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\TestCase;

#[BackupGlobals(true)]
final class CookieCsrfTokenManagerTest extends TestCase
{
    public function testGeneratedTokenReplacesTheIncomingCookieForThisRequest(): void
    {
        $_COOKIE['__Host-csrf_token'] = str_repeat('a', 64);
        $manager = new CookieCsrfTokenManager();

        $token = $manager->generate();

        self::assertSame($token, $manager->getActive());
        self::assertTrue($manager->validate($token));
        self::assertFalse($manager->validate(str_repeat('a', 64)));
        $manager->clear();
        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate($token));
    }

    #[DataProvider('malformedCookies')]
    public function testMalformedCookiesAreUnavailable(mixed $value): void
    {
        $_COOKIE['__Host-csrf_token'] = $value;
        $manager = new CookieCsrfTokenManager();

        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate('attacker-value'));
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function malformedCookies(): iterable
    {
        yield 'array' => [['attacker-value']];
        yield 'integer' => [123];
        yield 'empty' => [''];
        yield 'wrong format' => ['attacker-value'];
        yield 'uppercase hex' => [str_repeat('A', 64)];
    }

    public function testExistingGeneratedCookieCanBeValidated(): void
    {
        $_COOKIE['__Host-csrf_token'] = str_repeat('a', 64);
        $manager = new CookieCsrfTokenManager();

        self::assertTrue($manager->validate(str_repeat('a', 64)));
        self::assertFalse($manager->validate(str_repeat('b', 64)));
    }

    #[DataProvider('unsafeLegacyCookieConfigurations')]
    public function testLegacyCookieRequiresHostPrefixAndHostScope(string $case, string|bool $value): void
    {
        $this->expectException(\InvalidArgumentException::class);

        match ($case) {
            'cookieName' => new CookieCsrfTokenManager(cookieName: (string) $value),
            'secure' => new CookieCsrfTokenManager(secure: (bool) $value),
            'path' => new CookieCsrfTokenManager(path: (string) $value),
            'domain' => new CookieCsrfTokenManager(domain: (string) $value),
            default => self::fail('Unknown cookie security case.'),
        };
    }

    /**
     * @return iterable<string, array{string, string|bool}>
     */
    public static function unsafeLegacyCookieConfigurations(): iterable
    {
        yield 'missing Host prefix' => ['cookieName', 'csrf_token'];
        yield 'not secure' => ['secure', false];
        yield 'non-root path' => ['path', '/app'];
        yield 'Domain attribute present' => ['domain', 'example.test'];
    }

    public function testPositiveMinimumCookieLifetimeIsAccepted(): void
    {
        $manager = new CookieCsrfTokenManager(ttl: 1);

        self::assertTrue($manager->validate($manager->generate()));
    }

    public function testNonPositiveCookieLifetimeIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new CookieCsrfTokenManager(ttl: 0);
    }

    #[DataProvider('unrepresentableCookieLifetimes')]
    public function testUnrepresentableLifetimeIsRejectedAtConfiguration(int $ttl): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new CookieCsrfTokenManager(ttl: $ttl);
    }

    /** @return iterable<array{int}> */
    public static function unrepresentableCookieLifetimes(): iterable
    {
        yield [PHP_INT_MAX];
        yield [(int) min(PHP_INT_MAX, 253402300800)];
    }

    #[DataProvider('supportedSameSiteValues')]
    public function testSupportedSameSiteValuesAreCaseInsensitive(string $sameSite): void
    {
        $manager = new CookieCsrfTokenManager(sameSite: $sameSite);

        self::assertTrue($manager->validate($manager->generate()));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function supportedSameSiteValues(): iterable
    {
        yield 'strict' => ['STRICT'];
        yield 'lax' => ['lAx'];
        yield 'none' => ['NoNe'];
    }

    public function testInvalidSameSiteFailsAtConfiguration(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new CookieCsrfTokenManager(sameSite: 'typo');
    }


    public function testRejectsOversizedWireFieldsDespiteValidParsedCookie(): void
    {
        $token = str_repeat('a', 64);
        $_COOKIE['__Host-csrf_token'] = $token;
        $_SERVER['HTTP_COOKIE'] = 'other=' . str_repeat('x', 17000) . '; __Host-csrf_token=' . $token;
        self::assertNull((new CookieCsrfTokenManager())->getActive());
    }

    public function testRejectsDuplicateWireTokensBeforeUsingParsedCookie(): void
    {
        $token = str_repeat('a', 64);
        $_COOKIE['__Host-csrf_token'] = $token;
        $_SERVER['HTTP_COOKIE'] = '__Host-csrf_token=' . $token . '; __Host-csrf_token=' . str_repeat('b', 64);

        $manager = new CookieCsrfTokenManager();
        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate($token));
    }

    public function testReadsOriginalWireTokenWithoutTrustingStaleParsedCookie(): void
    {
        $token = str_repeat('a', 64);
        $_COOKIE['__Host-csrf_token'] = str_repeat('b', 64);
        $_SERVER['HTTP_COOKIE'] = 'other=x; __Host-csrf_token=' . $token;

        self::assertSame($token, (new CookieCsrfTokenManager())->getActive());
        $_SERVER['HTTP_COOKIE'] = 'other=x';
        self::assertNull((new CookieCsrfTokenManager())->getActive());
    }

    #[DataProvider('invalidOriginalCookieFields')]
    public function testExplicitMalformedOriginalFieldNeverRestoresParsedToken(mixed $header): void
    {
        $token = str_repeat('a', 64);
        $_COOKIE['__Host-csrf_token'] = $token;
        $_SERVER['HTTP_COOKIE'] = $header;
        $manager = new CookieCsrfTokenManager();
        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate($token));
    }

    /** @return iterable<string, array{mixed}> */
    public static function invalidOriginalCookieFields(): iterable
    {
        yield 'null' => [null];
        yield 'integer' => [1];
        yield 'boolean' => [false];
        yield 'array' => [['cookie=x']];
        yield 'empty field' => [''];
        yield 'invalid field' => ['broken'];
    }

    public function testRejectsNameThatCannotAccommodateTheGeneratedToken(): void
    {
        $name = '__Host-' . str_repeat('x', 4096 - 64 - strlen('__Host-'));
        self::assertInstanceOf(CookieCsrfTokenManager::class, new CookieCsrfTokenManager(cookieName: $name));
        $this->expectException(\InvalidArgumentException::class);
        new CookieCsrfTokenManager(cookieName: $name . 'x');
    }
}
