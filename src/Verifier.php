<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/**
 * Verifies transaction callbacks. You choose RSA or HMAC; it is never guessed
 * from the request. There is no age limit on a callback, because a provider may
 * resend the same one for hours, but its X-TIMESTAMP must have the SNAP form.
 */
final class Verifier
{
    /** @param list<\OpenSSLAsymmetricKey|string> $keys current, then next */
    private function __construct(
        private readonly array $keys,
        /** HMAC signs the access token too; RSA does not. */
        private readonly bool $hmac,
    ) {
    }

    /** For callbacks signed with the sender's RSA private key. Takes public keys in PEM. */
    public static function rsa(
        #[\SensitiveParameter] string $current,
        #[\SensitiveParameter] ?string $next = null,
    ): self {
        $keys = [Key::publicKey($current)];
        if ($next !== null) {
            $keys[] = Key::publicKey($next);
        }

        return new self($keys, false);
    }

    /** For callbacks signed with HMAC and the client secret. */
    public static function hmac(
        #[\SensitiveParameter] string $current,
        #[\SensitiveParameter] ?string $next = null,
    ): self {
        $keys = [Key::secret($current)];
        if ($next !== null) {
            $keys[] = Key::secret($next);
        }

        return new self($keys, true);
    }

    /**
     * Tries the received bytes as they are, then the minified body. With HMAC,
     * this says nothing about whether your app ever gave out the access token:
     * check that afterwards.
     *
     * @param string $path the relative URL with its query, exactly as received
     * @param array<array-key, mixed> $headers
     * @param string $body the raw bytes received
     * @throws Refused
     */
    public function verify(
        string $method,
        string $path,
        #[\SensitiveParameter] array $headers,
        string $body,
    ): Verified {
        $signature = Snap::signature($headers);
        $timestamp = Snap::required($headers, 'X-TIMESTAMP', Reason::MissingTimestamp);
        // The signed string joins with ":", so a free-form time could fit two requests.
        if (Snap::unixSeconds($timestamp) === null) {
            throw new Refused(Reason::MalformedTimestamp);
        }
        $token = null;
        if ($this->hmac) {
            $authorization = Snap::header($headers, 'Authorization') ?? '';
            [$scheme, $token] = explode(' ', $authorization, 2) + [1 => ''];
            $token = trim($token);
            // With ":" in it, part of the signed path could pass for the token.
            if (strcasecmp($scheme, 'Bearer') !== 0 || $token === '' || str_contains($token, ':')) {
                throw new Refused(Reason::MissingToken);
            }
        }
        $signature = Snap::decodeSignature($signature);

        $matching = function (string $bytes) use ($method, $path, $token, $timestamp, $signature): ?Verified {
            $string = Snap::join($method, $path, $token, $bytes, $timestamp);
            foreach ($this->keys as $slot => $key) {
                $right = $this->hmac
                    ? hash_equals(hash_hmac('sha512', $string, $key, true), $signature)
                    : openssl_verify($string, $signature, $key, OPENSSL_ALGO_SHA256) === 1;
                if ($right) {
                    return new Verified($bytes, $slot === 0 ? KeySlot::Current : KeySlot::Next, $token);
                }
            }

            return null;
        };

        return $matching($body)
            ?? $matching(Snap::minify($body) ?? throw new Refused(Reason::MalformedBody))
            ?? throw new Refused(Reason::BadSignature);
    }

    /** Keeps secrets out of var_dump and print_r. */
    public function __debugInfo(): array
    {
        return ['mode' => $this->hmac ? 'HMAC' : 'RSA', 'hasNext' => count($this->keys) > 1];
    }
}
