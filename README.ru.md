# Componenta HTTP CSRF Middleware

PSR-15 защита от CSRF и token managers для PHP 8.4+.

Пакет сочетает session-bound CSRF token с проверкой браузерного контекста запроса. Для stateful-приложений основной защитой остаётся synchronizer token или HMAC-токен, привязанный к trusted session state. SameSite и Fetch Metadata используются как defense in depth.

## Установка

```bash
composer require componenta/http-csrf-middleware
```

## Рекомендуемые managers

| Manager | Назначение |
|---|---|
| `HmacCsrfTokenManager` | Stateless HMAC-токен, привязанный к доверенному session context. |
| `SessionCsrfTokenManager` | Токен, привязанный к серверной сессии Componenta Session (необязательная зависимость `componenta/session`). |
| `NativeSessionCsrfTokenManager` | Токен, привязанный к нативной PHP-сессии. |
| `CookieCsrfTokenManager` | Только legacy double-submit; для новых интеграций deprecated. |

Для Auth 3 используйте `AuthSessionCsrfTokenManager` / `AuthSessionCsrfMiddleware` из `componenta/auth-session-http`.

## HMAC и session binding

```php
$tokens = new HmacCsrfTokenManager(
    secretKey: $csrfKey,
    ttl: 3600,
    sessionBinding: $sessionId . ':' . $credentialGeneration,
);
```

Требования:

- случайный server secret минимум 32 байта;
- binding только из trusted server-side session state;
- binding меняется при новом login/session rotation и нужных credential rotations;
- binding нельзя брать из request input;
- manager создаётся в контексте текущей session, а не как singleton между пользователями.

Формат токена: `v2.nonce.timestamp.mac`. Session binding не раскрывается, но входит в MAC. Используется constant-time comparison, TTL и ограничение future skew 30 секунд.

## Модель middleware

Для unsafe methods должны пройти все включённые слои:

1. Fetch Metadata;
2. Origin/Referer;
3. CSRF token.

Safe методы RFC `GET`, `HEAD`, `OPTIONS`, `TRACE` не требуют submitted token и получают активный/новый token через request attribute. HTTP method token регистрозависим: lowercase-формы вроде `get` считаются custom unsafe methods и обязаны пройти CSRF validation.

Эта классификация следует семантике RFC 9110. Маршрут с safe method **не должен выполнять запрошенное изменение состояния**; state-changing `GET` нарушает HTTP-контракт и находится вне границы защиты этого middleware. OWASP также рекомендует не использовать `GET` для изменения состояния.

### Fetch Metadata

`checkFetchMetadata=true` по умолчанию.

Unsafe запрос с:

```http
Sec-Fetch-Site: cross-site
```

блокируется до проверки токена, кроме exact origins из `trustedOrigins`.

Поддерживаются `same-origin`, `same-site`, `cross-site`, `none`. Неизвестное будущее значение `Sec-Fetch-Site` игнорируется для forward compatibility; запрос всё равно обязан пройти проверки Origin/Referer и CSRF token.

Fetch Metadata — дополнительная браузерная защита и не заменяет CSRF token. Успешный unsafe-ответ добавляет `Vary: Origin, Referer, Sec-Fetch-Site` для включённых проверок и сохраняет `Vary: *` без расширения.

### Origin / Referer

`checkOrigin=true` по умолчанию.

Сначала проверяется `Origin`, при его отсутствии — `Referer`. Сравнение точное: scheme + host + effective port.

Fail-closed:

- malformed Origin/Referer;
- `Origin: null`;
- невозможно безопасно определить target HTTP(S) origin;
- отсутствуют и `Origin`, и `Referer`.

Для legacy/non-browser клиента совместимость включается только явно:

```php
allowMissingOrigin: true
```

CSRF token при этом всё равно обязателен.

### Target origin и reverse proxy

Если внешний origin приложения фиксирован, предпочтительно задать доверенный server-side target origin явно:

```php
new CsrfMiddleware(
    tokenManager: $tokens,
    responseFactory: $responseFactory,
    targetOrigin: 'https://shop.example.com',
);
```

`targetOrigin` должен быть точным non-opaque HTTP(S) origin. При его наличии Origin/Referer сравниваются с этой конфигурацией, а не с URI входящего запроса. Это соответствует рекомендации OWASP использовать доверенный configured target origin, когда это возможно, и убирает зависимость CSRF trust от Host или реконструкции proxy headers.

Если публичный origin динамический, CSRF middleware не должно само доверять `X-Forwarded-*`. Правильный порядок:

```text
TrustedProxyMiddleware
    -> CsrfMiddleware
    -> application
```

`componenta/http-trusted-proxy-middleware` сначала нормализует scheme/host/port только от trusted proxies и удаляет raw forwarding headers. Без `targetOrigin` CSRF middleware сравнивает source origin с этим нормализованным PSR-7 URI.

### Trusted origins

`trustedOrigins` — только exact allowlist:

```php
trustedOrigins: [
    'https://app.example.com',
    'https://admin.example.com:8443',
]
```

Path/query/fragment/userinfo, `null` и malformed values запрещены. Wildcard/suffix matching отсутствует.

## Передача токена

Предпочтительно:

```http
X-CSRF-Token: <token>
```

Для HTML form допускается `_csrf_token`.

Если token header присутствует, он имеет приоритет. Пустой, неверный или переданный несколькими header values токен не может fallback на валидный body token.

Не помещайте CSRF tokens в URL или logs.

## Excluded paths

`excludedPaths` предназначен только для маршрутов с отдельным trust mechanism, например signed webhooks.

```php
excludedPaths: ['/webhook']
```

совпадает с `/webhook` и `/webhook/provider`, но не с `/webhook-admin`.

Пустой path, `/`, query/fragment и неоднозначные пути запрещены. Exclusion fail-closed для literal dot segments, backslash, NUL, encoded path separators/dot segments и их повторного percent-encoding. Это не позволяет различиям нормализации между proxy/router и middleware превратить webhook-exemption в CSRF bypass. Только после этих проверок excluded request полностью обходит CSRF и не получает token attributes.

## Ошибки

Rejected request получает 403:

```http
Cache-Control: no-store
Pragma: no-cache
```

Причина ошибки наружу по умолчанию не выдаётся. Для локальной диагностики можно явно включить:

```php
debugFailureHeader: true
```

## Менеджер нативной PHP-сессии

`NativeSessionCsrfTokenManager` хранит случайный 32-байтовый токен вместе с привязкой к текущему идентификатору PHP-сессии. При регенерации идентификатора прежний токен перестаёт действовать даже при сохранении данных сессии. Старые непривязанные строковые значения после обновления не принимаются. Менеджер использует нативный API PHP-сессий и при необходимости запускает сессию; ошибки запуска не скрываются.

```php
use Componenta\Http\Middleware\Csrf\NativeSessionCsrfTokenManager;

$tokens = new NativeSessionCsrfTokenManager();
```

Безопасное управление идентификаторами и защита от фиксации сессии остаются ответственностью слоя сессий и аутентификации. Если обработчик меняет идентификатор, выдавайте токен уже для новой сессии.

## Legacy cookie manager

`CookieCsrfTokenManager` deprecated для нового кода. Это unsigned double-submit pattern.

Для снижения cookie-injection риска теперь обязательны `__Host-` semantics:

- имя начинается с `__Host-`;
- `Secure=true`;
- `Path=/`;
- `Domain` отсутствует.

Default: `__Host-csrf_token`.

Ограничения соответствуют проекту RFC 6265bis: `__Host-` требует Secure, области действия только текущего хоста и `Path=/`. Опубликованной основой остаётся RFC 6265; на 29.11.2026 новая редакция ожидает окончательного утверждения в очереди RFC Editor. SameSite остаётся defense in depth и не заменяет CSRF token.

## Проверка качества

GitHub Actions проверяет PHP 8.4/8.5, lowest/highest dependencies, `composer validate --strict`, `composer audit`, PHPStan level max по `src/tests` и PHPUnit regression tests.

Ориентиры: OWASP CSRF Prevention Cheat Sheet и path-confusion/canonicalization guidance, RFC 9110, RFC 6454, RFC 6265, проект RFC 6265bis и Fetch Metadata guidance.

## Долгоживущие процессы

Вместо фиксированного менеджера в `CsrfMiddleware` можно передать замыкание, принимающее текущий PSR-7 запрос и возвращающее менеджер для доверенного контекста сессии. Атрибут `csrf_token_manager` устарел; параметр `exposeTokenManager: false` отключает его публикацию. Для совместимости значение по умолчанию пока `true`. Исключения путей не допускают percent-кодирование, точку с запятой, двойные слеши, управляющие символы и сегменты `.`/`..`.

## Интеграция с Componenta Session

Установите необязательную зависимость `composer require componenta/session`. Разместите `SessionMiddleware` перед CSRF и передайте в `CsrfMiddleware` замыкание `SessionCsrfTokenManager::fromRequest(...)`, фабрику ответов, доверенный `targetOrigin` и `exposeTokenManager: false`. `SessionCsrfTokenManager` принимает `Componenta\Session\SessionInterface` в конструкторе или получает его из текущего запроса PSR-7 через `fromRequest()`. Менеджер хранит случайный токен в текущей серверной сессии. При изменении идентификатора прежний токен теряет силу даже при сохранении данных сессии. Безопасное создание, хранение и регенерация идентификаторов остаются ответственностью слоя сессий. Для Auth используется отдельная интеграция. Если параллельные первые запросы должны получать один и тот же токен, хранилище сессий должно предотвращать потерю обновлений.

Ответы, раскрывающие токен конкретной сессии, должны иметь `Cache-Control: private, no-store`. `Vary: Origin` не изолирует данные отдельных сессий.

Пустые и повторяющиеся значения выбранного заголовка `Origin` или `Referer` считаются некорректными. Разрешение отсутствующего origin не распространяется на некорректные заголовки. При наличии `Origin` переход к `Referer` не выполняется.

Устаревший cookie-менеджер отклоняет сроки действия, которые невозможно представить как дату истечения PHP-cookie, включая переполнение целого числа и дату позднее 9999 года.

## Переход на 4.x

Класс `Origin` перенесён в `Componenta\Http\Origin` из `componenta/http` 2.x. Для запроса PSR-7 передавайте схему, узел и порт URI в `Origin::fromComponents()`. Политики проверки источника и токенов остаются в этом пакете.

Устаревший cookie-менеджер отправляет общее представление Cookie через нативные заголовки SAPI, сохраняя посторонние поля Set-Cookie и отклоняя неоднозначные области действия. Для RoadRunner и других сред без SAPI-ответа используйте менеджер сессии или HMAC. Ограничения входящих полей настраиваются через `CookieHeaderLimits`.
