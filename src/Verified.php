<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** A callback whose signature is right. */
final class Verified
{
    public function __construct(
        /** The exact bytes the signature covers. Parse these, not the received ones. */
        public readonly string $body,
        public readonly KeySlot $key,
        /** HMAC only: look it up in the tokens you issued. Hidden from var_dump and print_r. */
        #[\SensitiveParameter] public readonly ?string $accessToken = null,
    ) {
    }

    /** Keeps the token out of var_dump and print_r. */
    public function __debugInfo(): array
    {
        return ['body' => $this->body, 'key' => $this->key];
    }
}
