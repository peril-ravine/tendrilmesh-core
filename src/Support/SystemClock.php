<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Support;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;

/**
 * Default PSR-20 clock. Injected into core services so they never call
 * a framework's global `now()` helper directly.
 */
final class SystemClock implements ClockInterface
{
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable;
    }

    /**
     * Current Unix timestamp — convenience for the HMAC/token helpers.
     */
    public function timestamp(): int
    {
        return $this->now()->getTimestamp();
    }
}
