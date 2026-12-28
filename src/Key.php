<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/**
 * Loads keys and secrets and refuses the unsafe ones.
 *
 * @internal
 */
final class Key
{
    public static function publicKey(#[\SensitiveParameter] string $pem): \OpenSSLAsymmetricKey
    {
        // The first line is checked because OpenSSL also takes certificates
        // and file:// paths.
        $key = str_starts_with(ltrim($pem), '-----BEGIN PUBLIC KEY-----')
            ? openssl_pkey_get_public($pem)
            : false;

        return self::rsa($key, KeyProblem::PublicKey);
    }

    public static function privateKey(#[\SensitiveParameter] string $pem): \OpenSSLAsymmetricKey
    {
        $key = str_starts_with(ltrim($pem), '-----BEGIN PRIVATE KEY-----')
            ? openssl_pkey_get_private($pem)
            : false;

        return self::rsa($key, KeyProblem::PrivateKey);
    }

    public static function secret(#[\SensitiveParameter] string $secret): string
    {
        // White space, quotes and a byte order mark.
        $bare = preg_replace('/[\s\p{Z}\x{85}\x{feff}"\']+/u', '', $secret)
            ?? str_replace([' ', "\t", "\r", "\n", '"', "'"], '', $secret); // not UTF-8
        if ($bare === '') {
            throw new KeyError(KeyProblem::BlankSecret);
        }
        if (str_contains($secret, '-----BEGIN') || self::isBareKey($bare)) {
            throw new KeyError(KeyProblem::SecretIsPem);
        }

        return $secret;
    }

    /**
     * Whether the text is a key or certificate pasted without its PEM lines.
     * In DER, a public key (SPKI) is SEQUENCE { SEQUENCE, BIT STRING }, a
     * private key (PKCS#8) SEQUENCE { INTEGER, SEQUENCE, OCTET STRING, ... },
     * the older RSA forms (PKCS#1) begin SEQUENCE { INTEGER, INTEGER }, and a
     * certificate is SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }.
     */
    private static function isBareKey(#[\SensitiveParameter] string $base64): bool
    {
        $der = base64_decode(rtrim($base64, '='), true);
        $outer = $der === false ? null : self::element($der, 0);
        if ($outer === null || $outer[0] !== 0x30 || $outer[2] !== strlen($der)) {
            return false;
        }
        $tags = '';
        for ($at = $outer[1]; $at < strlen($der); $at = $inner[2]) {
            $inner = self::element($der, $at);
            if ($inner === null) {
                return false;
            }
            $tags .= sprintf('%02x.', $inner[0]);
        }

        return $tags === '30.03.' || $tags === '30.30.03.'
            || str_starts_with($tags, '02.30.04.') || str_starts_with($tags, '02.02.');
    }

    /** @return ?array{int, int, int} the tag, start and end of the DER element at $at */
    private static function element(#[\SensitiveParameter] string $der, int $at): ?array
    {
        if (strlen($der) - $at < 2) {
            return null;
        }
        $length = ord($der[$at + 1]);
        $start = $at + 2;
        if ($length > 127) {
            $count = $length - 128;
            if ($count < 1 || $count > 4 || strlen($der) - $start < $count) {
                return null;
            }
            $length = (int) hexdec(bin2hex(substr($der, $start, $count)));
            $start += $count;
        }

        return $length > strlen($der) - $start ? null : [ord($der[$at]), $start, $start + $length];
    }

    private static function rsa(\OpenSSLAsymmetricKey|false $key, KeyProblem $problem): \OpenSSLAsymmetricKey
    {
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_RSA) {
            throw new KeyError($problem);
        }
        if ($details['bits'] < 2048) {
            throw new KeyError(KeyProblem::TooShort);
        }

        return $key;
    }
}
