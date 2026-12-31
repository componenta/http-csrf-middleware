<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Csrf\Tests;

use Componenta\Http\Middleware\Csrf\CsrfMiddleware;
use Componenta\Http\Middleware\Csrf\HmacCsrfTokenManager;
use Componenta\Http\Middleware\Csrf\InvalidCsrfTokenException;
use Componenta\Http\Middleware\Csrf\SessionCsrfTokenManager;
use Componenta\Session\Session;
use Componenta\Session\SessionId;
use Componenta\Session\SessionInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class CsrfMiddlewareTest extends TestCase
{
    #[DataProvider('submissionChannels')]
    public function testCrossSessionSubmissionIsForbidden(string $channel): void
    {
        $attackerToken = $this->manager('session-A')->generate();
        $request = $this->unsafeRequest();
        $request = $channel === 'header'
            ? $request->withHeader('X-CSRF-Token', $attackerToken)
            : $request->withParsedBody(['_csrf_token' => $attackerToken]);
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-B'), new Psr17Factory()))
            ->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertFalse($response->hasHeader('X-CSRF-Failure'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame(0, $handler->calls);
    }

    #[DataProvider('submissionChannels')]
    public function testOwnSessionSubmissionWorksAcrossRequests(string $channel): void
    {
        $token = $this->manager('session-A')->generate();
        $request = $this->unsafeRequest();
        $request = $channel === 'header'
            ? $request->withHeader('X-CSRF-Token', $token)
            : $request->withParsedBody(['_csrf_token' => $token]);
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process($request, $handler);

        self::assertSame(204, $response->getStatusCode());
        self::assertSame(1, $handler->calls);
        self::assertTrue($this->manager('session-A')->validate($handler->token ?? ''));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function submissionChannels(): iterable
    {
        yield 'header' => ['header'];
        yield 'form' => ['form'];
    }

    public function testInvalidOrEmptyHeaderCannotFallBackToValidBodyToken(): void
    {
        $valid = $this->manager('session-A')->generate();

        foreach ([
            $this->manager('session-B')->generate(),
            '',
        ] as $header) {
            $request = $this->unsafeRequest()
                ->withHeader('X-CSRF-Token', $header)
                ->withParsedBody(['_csrf_token' => $valid]);
            $handler = new CsrfProtectedHandler();

            $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
                ->process($request, $handler);

            self::assertSame(403, $response->getStatusCode());
            self::assertSame(0, $handler->calls);
        }
    }

    /** @return iterable<string, array{mixed}> */
    public static function invalidFormTokens(): iterable
    {
        yield 'non-scalar form field' => [['first', 'second']];
        yield 'incomplete session token' => ['a1'];
    }

    #[DataProvider('invalidFormTokens')]
    public function testInvalidFormTokenDoesNotReachTheHandler(mixed $value): void
    {
        $middleware = new CsrfMiddleware(
            SessionCsrfTokenManager::fromRequest(...),
            new Psr17Factory(),
            debugFailureHeader: true,
        );
        $request = $this->unsafeRequest()
            ->withAttribute(SessionInterface::class, new Session(new SessionId('form-session')))
            ->withParsedBody(['_csrf_token' => $value]);
        $handler = new CsrfProtectedHandler();

        $response = $middleware->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('token_invalid', $response->getHeaderLine('X-CSRF-Failure'));
        self::assertSame(0, $handler->calls);
    }

    public function testMultipleTokenHeaderValuesAreRejected(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process(
                $this->unsafeRequest()->withHeader('X-CSRF-Token', [$token, $token]),
                $handler,
            );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    public function testMissingManagerFromResolverIsAConfigurationError(): void
    {
        $middleware = new CsrfMiddleware(
            static fn(ServerRequestInterface $request): mixed => $request->getAttribute('manager'),
            new Psr17Factory(),
        );

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('CSRF manager resolver must return a token manager.');
        $middleware->process(new ServerRequest('GET', 'https://shop.example/'), new CsrfProtectedHandler());
    }

    public function testSafeRequestReceivesTokenAndUnsafeMissingTokenIsRejected(): void
    {
        $middleware = new CsrfMiddleware($this->manager('session-A'), new Psr17Factory());
        $handler = new CsrfProtectedHandler();

        self::assertSame(204, $middleware->process(
            new ServerRequest('GET', 'https://shop.example/form'),
            $handler,
        )->getStatusCode());
        self::assertTrue($this->manager('session-A')->validate($handler->token ?? ''));

        self::assertSame(403, $middleware->process($this->unsafeRequest(), $handler)->getStatusCode());
        self::assertSame(1, $handler->calls);
    }

    public function testMissingOriginAndRefererAreBlockedByDefault(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process(
                (new ServerRequest('POST', 'https://shop.example/change'))
                    ->withHeader('X-CSRF-Token', $token),
                $handler,
            );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    public function testMissingOriginCanBeExplicitlyAllowedForLegacyClients(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            allowMissingOrigin: true,
        );

        $response = $middleware->process(
            (new ServerRequest('POST', 'https://shop.example/change'))
                ->withHeader('X-CSRF-Token', $token),
            $handler,
        );

        self::assertSame(204, $response->getStatusCode());
        self::assertSame(1, $handler->calls);
    }

    public function testRefererIsUsedAsStrictFallback(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process(
                (new ServerRequest('POST', 'https://shop.example/change'))
                    ->withHeader('Referer', 'https://shop.example/forms/edit?id=1')
                    ->withHeader('X-CSRF-Token', $token),
                $handler,
            );

        self::assertSame(204, $response->getStatusCode());
        self::assertSame(1, $handler->calls);
    }

    #[DataProvider('rejectedOrigins')]
    public function testOpaqueAndHostileOriginsAreRejectedEvenWithValidToken(string $origin): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process(
                (new ServerRequest('POST', 'https://shop.example/change'))
                    ->withHeader('Origin', $origin)
                    ->withHeader('X-CSRF-Token', $token),
                $handler,
            );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function rejectedOrigins(): iterable
    {
        yield 'opaque null' => ['null'];
        yield 'different origin' => ['https://other.example'];
    }

    public function testConfiguredTargetOriginCanUseTrustedServerSideOrigin(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            targetOrigin: 'https://shop.example',
        );

        $response = $middleware->process(
            (new ServerRequest('POST', 'http://internal-service:8080/change'))
                ->withHeader('Origin', 'https://shop.example')
                ->withHeader('X-CSRF-Token', $token),
            $handler,
        );

        self::assertSame(204, $response->getStatusCode());
        self::assertSame(1, $handler->calls);
    }

    public function testConfiguredTargetOriginDoesNotTrustRequestUriHost(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            targetOrigin: 'https://shop.example',
        );

        $response = $middleware->process(
            (new ServerRequest('POST', 'https://attacker.example/change'))
                ->withHeader('Origin', 'https://attacker.example')
                ->withHeader('X-CSRF-Token', $token),
            $handler,
        );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    public function testInvalidTargetOriginFailsClosed(): void
    {
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory(), debugFailureHeader: true))
            ->process(
                (new ServerRequest('POST', '/change'))
                    ->withHeader('Origin', 'https://shop.example')
                    ->withHeader('X-CSRF-Token', $this->manager('session-A')->generate()),
                $handler,
            );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('target_origin_invalid', $response->getHeaderLine('X-CSRF-Failure'));
        self::assertSame(0, $handler->calls);
    }

    public function testCrossSiteFetchMetadataIsRejectedBeforeTokenValidation(): void
    {
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            checkOrigin: false,
        ))->process(
            (new ServerRequest('POST', 'https://shop.example/change'))
                ->withHeader('Sec-Fetch-Site', 'cross-site')
                ->withHeader('Origin', 'https://evil.example')
                ->withHeader('X-CSRF-Token', $this->manager('session-A')->generate()),
            $handler,
        );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    public function testExplicitTrustedOriginCanPassCrossSiteFetchMetadata(): void
    {
        $token = $this->manager('session-A')->generate();
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            trustedOrigins: ['https://app.example'],
        );

        $response = $middleware->process(
            (new ServerRequest('POST', 'https://shop.example/change'))
                ->withHeader('Sec-Fetch-Site', 'cross-site')
                ->withHeader('Origin', 'https://app.example')
                ->withHeader('X-CSRF-Token', $token),
            $handler,
        );

        self::assertSame(204, $response->getStatusCode());
    }

    public function testUnknownFetchMetadataFallsBackToOriginAndTokenValidation(): void
    {
        $handler = new CsrfProtectedHandler();
        $token = $this->manager('session-A')->generate();

        $response = (new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
        ))->process(
            (new ServerRequest('POST', 'https://shop.example/change'))
                ->withHeader('Sec-Fetch-Site', 'future-value')
                ->withHeader('Origin', 'https://shop.example')
                ->withHeader('X-CSRF-Token', $token),
            $handler,
        );

        self::assertSame(204, $response->getStatusCode());
        self::assertSame(1, $handler->calls);
    }

    public function testUnknownFetchMetadataDoesNotBypassOriginValidation(): void
    {
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
        ))->process(
            (new ServerRequest('POST', 'https://shop.example/change'))
                ->withHeader('Sec-Fetch-Site', 'future-value')
                ->withHeader('Origin', 'https://evil.example')
                ->withHeader('X-CSRF-Token', $this->manager('session-A')->generate()),
            $handler,
        );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    #[DataProvider('lowercaseStandardMethodNames')]
    public function testLowercaseStandardMethodNameIsNotTreatedAsSafe(string $method): void
    {
        $handler = new CsrfProtectedHandler();

        $response = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process(
                (new ServerRequest($method, 'https://shop.example/change'))
                    ->withHeader('Origin', 'https://shop.example'),
                $handler,
            );

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function lowercaseStandardMethodNames(): iterable
    {
        yield 'get' => ['get'];
        yield 'head' => ['head'];
        yield 'options' => ['options'];
        yield 'trace' => ['trace'];
    }

    #[DataProvider('safeMethods')]
    public function testSafeResponseDoesNotVaryOnUnsafeSecurityHeaders(string $method): void
    {
        $middleware = new CsrfMiddleware($this->manager('session-A'), new Psr17Factory());
        $handler = new CsrfProtectedHandler(new Response(204, ['Vary' => 'Accept-Encoding']));

        $response = $middleware->process(
            new ServerRequest($method, 'https://shop.example/resource'),
            $handler,
        );

        self::assertSame('Accept-Encoding', $response->getHeaderLine('Vary'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function safeMethods(): iterable
    {
        yield 'GET' => ['GET'];
        yield 'HEAD' => ['HEAD'];
        yield 'OPTIONS' => ['OPTIONS'];
        yield 'TRACE' => ['TRACE'];
    }

    public function testSuccessfulUnsafeResponseVariesOnSecurityContextHeaders(): void
    {
        $middleware = new CsrfMiddleware($this->manager('session-A'), new Psr17Factory());
        $handler = new CsrfProtectedHandler(new Response(204, ['Vary' => 'Accept-Encoding']));
        $request = $this->unsafeRequest()
            ->withHeader('Sec-Fetch-Site', 'same-origin')
            ->withHeader('X-CSRF-Token', $this->manager('session-A')->generate());

        $response = $middleware->process($request, $handler);

        self::assertSame(
            'Accept-Encoding, Origin, Referer, Sec-Fetch-Site',
            $response->getHeaderLine('Vary'),
        );
    }

    public function testVaryMergesNamesAsSeparateValuesKeepingTheFirstSpelling(): void
    {
        $manager = $this->manager('session-A');
        $middleware = new CsrfMiddleware($manager, new Psr17Factory());
        $handler = new CsrfProtectedHandler(new Response(204, [
            'Vary' => ['Accept-Encoding, oRiGin, ', 'accept-encoding, , X-Locale'],
        ]));
        $request = $this->unsafeRequest()->withHeader('X-CSRF-Token', $manager->generate());

        $response = $middleware->process($request, $handler);

        self::assertSame(
            ['Accept-Encoding', 'oRiGin', 'X-Locale', 'Referer', 'Sec-Fetch-Site'],
            $response->getHeader('Vary'),
        );
    }

    public function testDisabledChecksLeaveTheOriginalVaryLinesUntouched(): void
    {
        $manager = $this->manager('session-A');
        $middleware = new CsrfMiddleware($manager, new Psr17Factory(), checkOrigin: false, checkFetchMetadata: false);
        $original = new Response(204, ['Vary' => ['Accept-Encoding, Origin', 'origin']]);
        $request = $this->unsafeRequest()->withHeader('X-CSRF-Token', $manager->generate());

        $response = $middleware->process($request, new CsrfProtectedHandler($original));

        self::assertSame($original, $response);
    }

    public function testSuccessfulUnsafeResponsePreservesVaryWildcard(): void
    {
        $middleware = new CsrfMiddleware($this->manager('session-A'), new Psr17Factory());
        $handler = new CsrfProtectedHandler(new Response(204, ['Vary' => ['Origin', 'X-Locale, *, Accept']]));
        $request = $this->unsafeRequest()
            ->withHeader('Sec-Fetch-Site', 'same-origin')
            ->withHeader('X-CSRF-Token', $this->manager('session-A')->generate());

        $response = $middleware->process($request, $handler);

        self::assertSame(['*'], $response->getHeader('Vary'));
    }

    public function testExcludedSafePathBypassesTokenInjection(): void
    {
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            excludedPaths: ['/webhook'],
        );
        $handler = new CsrfProtectedHandler();

        $response = $middleware->process(
            new ServerRequest('GET', 'https://shop.example/webhook'),
            $handler,
        );

        self::assertSame(204, $response->getStatusCode());
        self::assertSame(1, $handler->calls);
        self::assertNull($handler->token);
    }

    public function testExcludedPathUsesPathSegmentBoundaryAndDoesNotInjectToken(): void
    {
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            excludedPaths: ['/webhook'],
        );

        $webhook = new CsrfProtectedHandler();
        self::assertSame(204, $middleware->process(
            new ServerRequest('POST', 'https://shop.example/webhook/provider'),
            $webhook,
        )->getStatusCode());
        self::assertNull($webhook->token);

        $lookalike = new CsrfProtectedHandler();
        self::assertSame(403, $middleware->process(
            $this->unsafeRequest('/webhook-admin'),
            $lookalike,
        )->getStatusCode());
        self::assertSame(0, $lookalike->calls);
    }

    #[DataProvider('ambiguousExcludedPaths')]
    public function testAmbiguousRequestPathCannotBypassCsrfExclusion(string $path): void
    {
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            excludedPaths: ['/webhook'],
        );
        $handler = new CsrfProtectedHandler();

        $response = $middleware->process($this->unsafeRequest($path), $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(0, $handler->calls);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function ambiguousExcludedPaths(): iterable
    {
        yield 'literal dot segment' => ['/webhook/../admin'];
        yield 'encoded dot segment' => ['/webhook/%2e%2e/admin'];
        yield 'double-encoded dot segment' => ['/webhook/%252e%252e/admin'];
        yield 'encoded path separator' => ['/webhook%2fadmin'];
    }

    #[DataProvider('unsafeConfigurations')]
    public function testUnsafeConfigurationIsRejected(string $case, string $value): void
    {
        $this->expectException(InvalidArgumentException::class);

        match ($case) {
            'trustedOrigin' => new CsrfMiddleware(
                $this->manager('session-A'),
                new Psr17Factory(),
                trustedOrigins: [$value],
            ),
            'excludedPath' => new CsrfMiddleware(
                $this->manager('session-A'),
                new Psr17Factory(),
                excludedPaths: [$value],
            ),
            'headerName' => new CsrfMiddleware(
                $this->manager('session-A'),
                new Psr17Factory(),
                headerName: $value,
            ),
            'fieldName' => new CsrfMiddleware(
                $this->manager('session-A'),
                new Psr17Factory(),
                fieldName: $value,
            ),
            'targetOrigin' => new CsrfMiddleware(
                $this->manager('session-A'),
                new Psr17Factory(),
                targetOrigin: $value,
            ),
            default => self::fail('Unknown unsafe configuration case.'),
        };
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function unsafeConfigurations(): iterable
    {
        yield 'trusted origin contains path' => ['trustedOrigin', 'https://example.test/path'];
        yield 'empty excluded path' => ['excludedPath', ''];
        yield 'root excluded path' => ['excludedPath', '/'];
        yield 'duplicate separator excluded path' => ['excludedPath', '//'];
        yield 'relative excluded path' => ['excludedPath', 'callback'];
        yield 'query string excluded path' => ['excludedPath', '/callback?event=x'];
        yield 'fragment excluded path' => ['excludedPath', '/callback#event'];
        yield 'dot-segment excluded path' => ['excludedPath', '/webhook/../admin'];
        yield 'encoded-separator excluded path' => ['excludedPath', '/webhook%2fadmin'];
        yield 'backslash excluded path' => ['excludedPath', '/webhook\\admin'];
        yield 'header injection' => ['headerName', "X-CSRF\r\nInjected"];
        yield 'empty token field' => ['fieldName', ''];
        yield 'token field too long' => ['fieldName', str_repeat('x', 257)];
        yield 'token field with a control character' => ['fieldName', "csrf\x7f"];
        yield 'target origin contains path' => ['targetOrigin', 'https://example.test/path'];
        yield 'opaque target origin' => ['targetOrigin', 'null'];
    }

    public function testFormTokenFieldAtTheLengthLimitIsAccepted(): void
    {
        $field = str_repeat('x', 256);
        $manager = $this->manager('session-A');
        $request = $this->unsafeRequest()->withParsedBody([$field => $manager->generate()]);
        $middleware = new CsrfMiddleware($manager, new Psr17Factory(), fieldName: $field);

        self::assertSame(204, $middleware->process($request, new CsrfProtectedHandler())->getStatusCode());
    }

    public function testUppercaseCrossSiteMetadataStillUsesTheExplicitOriginPolicy(): void
    {
        $manager = $this->manager('session-A');
        $request = $this->unsafeRequest()
            ->withHeader('Origin', 'https://second.example')
            ->withHeader('Sec-Fetch-Site', 'CROSS-SITE')
            ->withHeader('X-CSRF-Token', $manager->generate());

        $handler = new CsrfProtectedHandler();
        $restricted = new CsrfMiddleware($manager, new Psr17Factory(), checkOrigin: false, debugFailureHeader: true);
        $response = $restricted->process($request, $handler);
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('fetch_metadata_cross_site', $response->getHeaderLine('X-CSRF-Failure'));
        self::assertSame(0, $handler->calls);

        $allowlisted = new CsrfMiddleware(
            $manager,
            new Psr17Factory(),
            trustedOrigins: ['https://first.example', 'https://second.example'],
        );
        self::assertSame(204, $allowlisted->process($request, $handler)->getStatusCode());
        self::assertSame(1, $handler->calls);
    }

    #[DataProvider('missingOrUnusableCrossSiteOrigins')]
    public function testCrossSiteMetadataRequiresAUsableTrustedOrigin(?string $origin): void
    {
        $manager = $this->manager('session-A');
        $request = $this->unsafeRequest()->withoutHeader('Origin')
            ->withHeader('Sec-Fetch-Site', 'cross-site')
            ->withHeader('X-CSRF-Token', $manager->generate());
        if ($origin !== null) {
            $request = $request->withHeader('Origin', $origin);
        }
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware(
            $manager,
            new Psr17Factory(),
            trustedOrigins: ['https://first.example'],
            allowMissingOrigin: true,
            debugFailureHeader: true,
        );

        $response = $middleware->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('fetch_metadata_cross_site', $response->getHeaderLine('X-CSRF-Failure'));
        self::assertSame(0, $handler->calls);
    }

    /** @return iterable<string, array{?string}> */
    public static function missingOrUnusableCrossSiteOrigins(): iterable
    {
        yield 'header absent' => [null];
        yield 'opaque origin' => ['null'];
        yield 'resource URI' => ['https://first.example/path'];
    }

    #[DataProvider('invalidOriginDiagnostics')]
    public function testDistinguishesInvalidOriginAndRefererSources(string $header, string $value, string $reason): void
    {
        $manager = $this->manager('session-A');
        $request = $this->unsafeRequest()->withoutHeader('Origin')
            ->withHeader($header, $value)
            ->withHeader('X-CSRF-Token', $manager->generate());
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware($manager, new Psr17Factory(), debugFailureHeader: true);

        $response = $middleware->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame($reason, $response->getHeaderLine('X-CSRF-Failure'));
        self::assertSame(0, $handler->calls);
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function invalidOriginDiagnostics(): iterable
    {
        yield 'serialized origin contains a path' => ['Origin', 'https://shop.example/change', 'origin_malformed'];
        yield 'valid opaque origin' => ['Origin', 'null', 'origin_null'];
        yield 'referer lacks an authority' => ['Referer', '/change', 'referer_malformed'];
        yield 'referer is another origin' => ['Referer', 'https://other.example/change', 'referer_mismatch'];
    }

    public function testTrailingSlashInExcludedPrefixStillMatchesItsOwnSegment(): void
    {
        $handler = new CsrfProtectedHandler();
        $middleware = new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            excludedPaths: ['/callback/'],
        );

        self::assertSame(204, $middleware->process($this->unsafeRequest('/callback'), $handler)->getStatusCode());
        self::assertSame(204, $middleware->process($this->unsafeRequest('/callback/complete'), $handler)->getStatusCode());
        self::assertSame(403, $middleware->process($this->unsafeRequest('/callbacks'), $handler)->getStatusCode());
        self::assertSame(2, $handler->calls);
    }

    public function testValidationExceptionRetainsReasonAndDiagnosticMessage(): void
    {
        $failure = new InvalidCsrfTokenException('origin_missing', 'Unsafe request has no origin');

        self::assertSame('origin_missing', $failure->reason);
        self::assertSame('Unsafe request has no origin', $failure->getMessage());
    }

    public function testFailureReasonHeaderIsOptInOnly(): void
    {
        $request = $this->unsafeRequest()
            ->withHeader('Origin', 'https://evil.example')
            ->withHeader('X-CSRF-Token', $this->manager('session-A')->generate());

        $default = (new CsrfMiddleware($this->manager('session-A'), new Psr17Factory()))
            ->process($request, new CsrfProtectedHandler());
        self::assertFalse($default->hasHeader('X-CSRF-Failure'));

        $debug = (new CsrfMiddleware(
            $this->manager('session-A'),
            new Psr17Factory(),
            debugFailureHeader: true,
        ))->process($request, new CsrfProtectedHandler());

        self::assertSame('origin_mismatch', $debug->getHeaderLine('X-CSRF-Failure'));
    }

    private function manager(string $binding): HmacCsrfTokenManager
    {
        return new HmacCsrfTokenManager(
            str_repeat('k', 32),
            3600,
            $binding,
            clock: static fn(): int => 2_000_000_000,
        );
    }

    private function unsafeRequest(string $path = '/change'): ServerRequest
    {
        return (new ServerRequest('POST', 'https://shop.example' . $path))
            ->withHeader('Origin', 'https://shop.example');
    }
}

final class CsrfProtectedHandler implements RequestHandlerInterface
{
    public int $calls = 0;
    public ?string $token = null;

    public function __construct(
        private readonly ResponseInterface $response = new Response(204),
    ) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        ++$this->calls;
        $token = $request->getAttribute(CsrfMiddleware::ATTR_TOKEN);
        $this->token = is_string($token) ? $token : null;

        return $this->response;
    }
}
