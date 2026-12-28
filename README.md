# straventa/latih-snap for PHP

Verify SNAP payment callbacks, sign requests and reuse access tokens. PHP 8.2 or newer with `ext-openssl`. No other dependency, and no HTTP client: you send the requests yourself.

Unofficial, not related to ASPI or any bank. It follows public SNAP documents; where they are silent or disagree, the choice is in [the assumptions](https://github.com/straventa/latih/blob/main/docs/assumptions.md).

## Install

```sh
composer require straventa/latih-snap
```

## A handler

Plain PHP. `$orders`, `$issuedTokens` and `creditOnce` stand for your own code.

```php
use Straventa\LatihSnap\{Reason, Refused, Response, Verifier};

$verifier = Verifier::rsa(file_get_contents('provider_public.pem'));
// HMAC: $verifier = Verifier::hmac(getenv('CLIENT_SECRET'));

try {
    $callback = $verifier->verify(
        $_SERVER['REQUEST_METHOD'],
        $_SERVER['REQUEST_URI'],              // path and query, as received
        getallheaders(),
        file_get_contents('php://input'),     // the raw bytes
    );
} catch (Refused $e) {
    Response::reject('52', $e->reason)->send();
    exit;
}

// HMAC only: a right signature does not say that your app gave out the token.
if ($callback->accessToken !== null && !$issuedTokens->isValid($callback->accessToken)) {
    Response::reject('52', Reason::InvalidToken)->send();
    exit;
}

$paid = json_decode($callback->body, true);   // only the bytes that were signed
// The originalReferenceNo that the provider returned for the order.
$order = $orders->findByProviderReference($paid['originalReferenceNo'] ?? '');
if ($order === null) {
    Response::reject('52', Reason::TransactionNotFound)->send();
} elseif (($paid['latestTransactionStatus'] ?? '') !== '00') {
    Response::ack('52')->send();              // noted, nothing to credit
} elseif (
    ($paid['amount']['value'] ?? null) !== $order->amount
    || ($paid['amount']['currency'] ?? null) !== 'IDR'
) {
    Response::reject('52', Reason::InvalidAmount)->send();
} else {
    creditOnce($order);                       // a unique key makes it once
    Response::ack('52')->send();
}
```

Catch your own errors too and answer `Response::reject('52', Reason::InternalError)`, so the provider sends the callback again.

The first argument of `ack` and `reject` is the service code of the callback you answer: `52` QRIS notification, `24` virtual account inquiry, `25` virtual account payment, `56` direct debit notification, `73` token request. `ack` takes the other body fields as a second argument, for example `virtualAccountData`.

## Rules people forget

- Verify the raw bytes received, never a parsed and re-encoded body.
- You set RSA or HMAC. Never guess it from the request.
- With HMAC, check after `verify` that your app gave out `Verified::$accessToken`, and answer `Reason::InvalidToken` if not.
- Credit only when the status is `00`, the reference is known, and the amount and currency equal the order.
- A provider may use one key for all its merchants, so a right signature does not say that a callback is about your order. Match `originalReferenceNo` to the one the provider returned for that order, not only your own reference.
- Credit once: a unique key on provider and `originalReferenceNo`, written in the same database transaction as the order.
- Answer a repeat of a paid callback with success (`2005200`). A `409` makes the provider keep sending it.
- `X-EXTERNAL-ID`, `X-PARTNER-ID` and `CHANNEL-ID` are not signed. Do not find duplicates by them.
- Callbacks have no age limit: a provider may resend one for hours. Their `X-TIMESTAMP` must still have the SNAP form, such as `2026-01-15T10:00:00+07:00`, or they are refused with `Reason::MalformedTimestamp`. Token requests are refused after 5 minutes.
- A header sent twice is refused. Web servers join the two with a comma; if yours keeps only one of them, the library cannot see the other.
- Never log the client secret, a private key or an access token.

## Laravel

Give the library the raw body, `$request->getContent()`, not `$request->all()` or `$request->json()`. Put the route where CSRF protection does not apply, such as `routes/api.php`. The signed path includes any prefix, such as `/api`, so give the provider the full address. [The Laravel guide](https://github.com/straventa/latih/blob/main/docs/guides/laravel.md) goes through a whole app, step by step.

```php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Straventa\LatihSnap\{Refused, Response, Verifier};

Route::post('/v1.0/qr/qr-mpm-notify', function (Request $request) {
    $send = fn (Response $r) => response($r->body, $r->status, $r->headers);
    try {
        $callback = Verifier::rsa(config('services.snap.public_key'))->verify(
            $request->method(),
            $request->getRequestUri(),
            $request->headers->all(),
            $request->getContent(),
        );
    } catch (Refused $e) {
        return $send(Response::reject('52', $e->reason));
    }
    // Check and credit once, as above.
    return $send(Response::ack('52'));
});
```

## The other operations

```php
use Straventa\LatihSnap\{Signer, Snap, TestCallback, TokenCache, TokenVerifier};

// The provider asks your app for a token (HMAC callbacks). Throws Refused.
(new TokenVerifier($clientId, $providerPublicKey))->verifyTokenRequest(getallheaders());

// Headers for your own requests. Send the same body bytes that you sign.
$headers = Signer::signTokenRequest($clientId, $privateKeyPem);
$headers = Signer::signTransaction('POST', $path, $body, $clientSecret, $accessToken); // HMAC
$headers = Signer::signTransaction('POST', $path, $body, $privateKeyPem);              // RSA

// One token for all PHP processes that name this file. Refreshed early.
// If that fails, the old token is given while it lasts.
// Give each client and environment its own file.
$tokens = new TokenCache(
    fn (): array => askForToken(),            // your HTTP call: the decoded answer
    '/var/lib/myapp/snap-token',              // a folder only your app can read
    "$clientId $baseUrl",                     // whose token; only its hash is stored
);
$token = $tokens->get();
$tokens->forget($token);                      // after the provider answers 401 xx 01

$string = Snap::stringToSign('POST', $path, $body, $timestamp, $accessToken);
```

`Verifier` and `TokenVerifier` take a second, next key, so a provider can change keys without lost callbacks. `Verified::$key` says which one matched.

In your tests, `TestCallback::signed($path, $body, $key)` builds a signed callback: a test RSA private key for RSA, or the client secret and a token for HMAC.

```php
$test = TestCallback::signed('/v1.0/qr/qr-mpm-notify', $body, $testPrivateKey);
$verifier->verify($test->method, $test->path, $test->headers, $test->body);
```

## Example app

[`example/`](https://github.com/straventa/latih/tree/main/php/example) is a shop in plain PHP with SQLite, for QRIS and virtual accounts, with the test routes `latih check` needs. It is test code, and is not part of the installed package. In a clone of the repository, with PHP installed, after `latih init` in an empty folder:

```sh
composer install -d /path/to/latih/php
PHP_CLI_SERVER_WORKERS=6 LATIH_DIR=.latih APP_DATA="$PWD" \
  php -S 127.0.0.1:3000 -t /path/to/latih/php/example/public /path/to/latih/php/example/public/index.php
# in a second terminal, in the same folder
latih check
latih check --product va
```

Set `LATIH_SIGNING=hmac` if `latih.toml` says so, and remove the `#` before `reconcile_path` there to run the `dropped` scenario.

## Checks

In a clone of the repository, `php/check.sh` runs the tests, including every case of `spec/vectors.json`, and `latih check` against the example with RSA and HMAC. It needs Docker, Cargo and curl, and uses the official PHP and Composer images, so PHP need not be installed. The containers use the host's network.

Licence: Apache 2.0.
