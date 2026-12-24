<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Csrf\Tests;

use Componenta\Http\Middleware\Csrf\NativeSessionCsrfTokenManager;
use Componenta\Stdlib\RandomToken;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[BackupGlobals(true)]
final class NativeSessionCsrfTokenManagerTest extends TestCase
{
    protected function setUp(): void
    {
        // No files, cookies, or shared developer session storage.
        session_set_save_handler(new InMemoryCsrfSessionHandler(), false);
        session_id('csrf-package-test');
    }

    protected function tearDown(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    public function testGeneratedTokenIsAvailableAcrossManagerInstances(): void
    {
        $token = (new NativeSessionCsrfTokenManager())->generate();
        $manager = new NativeSessionCsrfTokenManager();

        self::assertSame($token, $manager->getActive());
        self::assertTrue($manager->validate($token));
        $replacement = $manager->generate();
        self::assertTrue($manager->validate($replacement));
        self::assertFalse($manager->validate($token));
    }

    public function testSessionDataSurvivesClosingAndReopeningTheNativeHandler(): void
    {
        $token = (new NativeSessionCsrfTokenManager())->generate();
        self::assertTrue(session_write_close());

        self::assertTrue((new NativeSessionCsrfTokenManager())->validate($token));
    }

    public function testNativeSessionRotationInvalidatesOldTokenEvenWhenSessionDataSurvives(): void
    {
        $manager = new NativeSessionCsrfTokenManager();
        $token = $manager->generate();
        $oldId = session_id();
        $_SESSION['retained'] = 'application-state';

        self::assertTrue(session_regenerate_id(true));
        self::assertNotSame($oldId, session_id());
        self::assertSame('application-state', $_SESSION['retained']);
        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate($token));

        $replacement = $manager->generate();
        self::assertNotSame($token, $replacement);
        self::assertTrue((new NativeSessionCsrfTokenManager())->validate($replacement));
    }

    public function testUnboundLegacyStoredTokenIsNotAccepted(): void
    {
        $manager = new NativeSessionCsrfTokenManager();
        $manager->generate();
        $legacy = str_repeat('a', 64);
        $_SESSION['_csrf_token'] = $legacy;
        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate($legacy));
    }

    public function testMalformedSessionValueDoesNotCauseATypeError(): void
    {
        $manager = new NativeSessionCsrfTokenManager();
        $manager->generate();
        $_SESSION['_csrf_token'] = ['attacker-value'];

        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate('attacker-value'));
        self::assertTrue($manager->validate($manager->generate()));
    }

    public function testMalformedStringSessionValueIsUnavailable(): void
    {
        $manager = new NativeSessionCsrfTokenManager();
        $manager->generate();
        $_SESSION['_csrf_token'] = 'weak-token';

        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate('weak-token'));
    }

    #[DataProvider('invalidSessionKeys')]
    public function testInvalidSessionKeyIsRejected(string $key): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new NativeSessionCsrfTokenManager($key);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidSessionKeys(): iterable
    {
        yield 'empty' => [''];
        yield 'control characters' => ["bad\r\nkey"];
        yield 'too long' => [str_repeat('k', 257)];
    }

    public function testMaximumSessionKeyLengthIsAccepted(): void
    {
        $manager = new NativeSessionCsrfTokenManager(str_repeat('k', 256));

        $token = $manager->generate();

        self::assertTrue($manager->validate($token));
    }

    public function testEmptySessionValueIsUnavailable(): void
    {
        $manager = new NativeSessionCsrfTokenManager();
        $manager->generate();
        $_SESSION['_csrf_token'] = '';

        self::assertNull($manager->getActive());
        self::assertFalse($manager->validate(''));
    }

    public function testFailedSessionStartupDoesNotIssueAnUnstoredToken(): void
    {
        session_set_save_handler(new InMemoryCsrfSessionHandler(false), false);
        // Capture PHP's expected storage warning; the manager must still throw.
        set_error_handler(static fn(int $severity, string $message): bool => $severity === E_WARNING);
        try {
            $this->expectException(\RuntimeException::class);
            (new NativeSessionCsrfTokenManager())->generate();
        } finally {
            restore_error_handler();
        }
    }
}

final class InMemoryCsrfSessionHandler implements \SessionHandlerInterface, \SessionIdInterface, \SessionUpdateTimestampHandlerInterface
{
    /** @var array<array-key, string> */
    private array $records = [];

    public function __construct(private bool $available = true) {}
    public function open(string $path, string $name): bool { return $this->available; }
    public function close(): bool { return true; }
    public function create_sid(): string { return RandomToken::generateHex(16); }
    public function validateId(string $id): bool { return isset($this->records[$id]); }
    public function read(string $id): string { return $this->records[$id] ?? ''; }
    public function updateTimestamp(string $id, string $data): bool { return $this->validateId($id); }
    public function gc(int $max_lifetime): int { return 0; }

    public function write(string $id, string $data): bool
    {
        $this->records[$id] = $data;
        return true;
    }

    public function destroy(string $id): bool
    {
        unset($this->records[$id]);
        return true;
    }
}
