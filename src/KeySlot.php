<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** Which key matched. Next means the sender has already changed keys. */
enum KeySlot
{
    case Current;
    case Next;
}
