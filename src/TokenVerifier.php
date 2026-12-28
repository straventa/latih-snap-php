<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** Verifies access token requests, which are always signed with RSA. */
final class TokenVerifier
{
    /** How far the timestamp may be from now, either way. */
    private const MAX_AGE_SECONDS = 300;

    /** @var list<\OpenSSLAsymmetricKey> current, then next */
    private readonly array $keys;

    /**
     * Takes the ID of the one client to accept, and that client's public keys
     * in PEM. A signature alone does not say whom a request was meant for, so a
     * request with another X-CLIENT-KEY is refused.
     */
    public function __construct(
        private readonly string $clientId,
        #[\SensitiveParameter] string $current,
        #[\SensitiveParameter] ?string $next = null,
    ) {
        if (trim($clientId) === '') {
            throw new \InvalidArgumentException('the client ID is blank');
        }
        $keys = [Key::publicKey($current)];
        if ($next !== null) {
            $keys[] = Key::publicKey($next);
        }
        $this->keys = $keys;
    }

    /**
     * @param array<array-key, mixed> $headers
     * @param ?int $now seconds since 1970, for tests
     * @throws Refused
     */
    public function verifyTokenRequest(#[\SensitiveParameter] array $headers, ?int $now = null): KeySlot
    {
        $signature = Snap::signature($headers);
        $timestamp = Snap::required($headers, 'X-TIMESTAMP', Reason::MissingTimestamp);
        if (Snap::header($headers, 'X-CLIENT-KEY') !== $this->clientId) {
            throw new Refused(Reason::WrongClientId);
        }
        $sent = Snap::unixSeconds($timestamp) ?? throw new Refused(Reason::MalformedTimestamp);
        if (abs(($now ?? time()) - $sent) > self::MAX_AGE_SECONDS) {
            throw new Refused(Reason::StaleTimestamp);
        }
        $string = Snap::tokenStringToSign($this->clientId, $timestamp);
        $bytes = Snap::decodeSignature($signature);
        foreach ($this->keys as $slot => $key) {
            if (openssl_verify($string, $bytes, $key, OPENSSL_ALGO_SHA256) === 1) {
                return $slot === 0 ? KeySlot::Current : KeySlot::Next;
            }
        }
        throw new Refused(Reason::BadSignature);
    }
}
