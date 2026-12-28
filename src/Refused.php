<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** A request that must not be trusted. Answer it with Response::reject. */
final class Refused extends \RuntimeException
{
    public function __construct(public readonly Reason $reason)
    {
        parent::__construct($reason->message());
    }
}
