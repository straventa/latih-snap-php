<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** For your tests: a callback signed the way a provider would sign it. */
final class TestCallback
{
    private function __construct(
        public readonly string $method,
        public readonly string $path,
        /** @var array<string, string> */
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    /**
     * With an access token, the key is the client secret (HMAC). Without one,
     * it is a test RSA private key in PEM.
     */
    public static function signed(
        string $path,
        string $body,
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $accessToken = null,
    ): self {
        $headers = [
            'Content-Type' => 'application/json',
            'X-PARTNER-ID' => 'test-partner',
            'X-EXTERNAL-ID' => (string) random_int(1, PHP_INT_MAX),
            'CHANNEL-ID' => '95221',
        ] + Signer::signTransaction('POST', $path, $body, $key, $accessToken);

        return new self('POST', $path, $headers, $body);
    }
}
