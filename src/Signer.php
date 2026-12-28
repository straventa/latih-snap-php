<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** Signs the requests you send. Each method gives the headers to add. */
final class Signer
{
    /**
     * The headers of an access token request.
     *
     * @return array<string, string>
     */
    public static function signTokenRequest(
        string $clientId,
        #[\SensitiveParameter] string $privateKeyPem,
        ?string $timestamp = null,
    ): array {
        $timestamp ??= Snap::timestamp();

        return [
            'X-CLIENT-KEY' => $clientId,
            'X-TIMESTAMP' => $timestamp,
            'X-SIGNATURE' => self::rsa(Snap::tokenStringToSign($clientId, $timestamp), $privateKeyPem),
        ];
    }

    /**
     * The headers of a transaction. With an access token, the key is the client
     * secret (HMAC). Without one, it is your RSA private key in PEM. Send the
     * same body bytes that you sign.
     *
     * @return array<string, string>
     */
    public static function signTransaction(
        string $method,
        string $path,
        string $body,
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $accessToken = null,
        ?string $timestamp = null,
    ): array {
        // Null asks for the RSA form. A blank token is a mistake.
        if ($accessToken !== null && trim($accessToken) === '') {
            throw new \InvalidArgumentException('the access token is blank');
        }
        $timestamp ??= Snap::timestamp();
        $string = Snap::stringToSign($method, $path, $body, $timestamp, $accessToken);
        if ($accessToken === null) {
            return ['X-TIMESTAMP' => $timestamp, 'X-SIGNATURE' => self::rsa($string, $key)];
        }

        return [
            'Authorization' => "Bearer $accessToken",
            'X-TIMESTAMP' => $timestamp,
            'X-SIGNATURE' => base64_encode(hash_hmac('sha512', $string, Key::secret($key), true)),
        ];
    }

    /** SHA256withRSA in base64. OpenSSL blinds RSA signing against timing attacks. */
    private static function rsa(string $string, #[\SensitiveParameter] string $privateKeyPem): string
    {
        if (!openssl_sign($string, $signature, Key::privateKey($privateKeyPem), OPENSSL_ALGO_SHA256)) {
            throw new KeyError(KeyProblem::PrivateKey);
        }

        return base64_encode($signature);
    }
}
