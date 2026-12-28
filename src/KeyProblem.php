<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

enum KeyProblem
{
    case PrivateKey;
    case PublicKey;
    case TooShort;
    case BlankSecret;
    case SecretIsPem;
}
