<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** A key or secret that cannot be used. The message never holds the key. */
final class KeyError extends \InvalidArgumentException
{
    public function __construct(public readonly KeyProblem $problem)
    {
        parent::__construct(match ($problem) {
            KeyProblem::PrivateKey => 'not an RSA private key in PKCS#8 PEM (BEGIN PRIVATE KEY)',
            KeyProblem::PublicKey => 'not an RSA public key in PEM (BEGIN PUBLIC KEY)',
            KeyProblem::TooShort => 'the RSA key is shorter than 2048 bits',
            KeyProblem::BlankSecret => 'the client secret is blank',
            KeyProblem::SecretIsPem => 'the client secret is a PEM key, not a shared secret',
        });
    }
}
