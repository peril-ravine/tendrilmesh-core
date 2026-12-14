<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Trust;

use TendrilMesh\Core\Support\SystemClock;

/**
 * Framework-agnostic trust proof generation + verification.
 *
 * A trust proof is a deterministic HMAC over the ordered peer pair and the
 * trust level, so either peer (or a third party) can verify a relationship
 * without a shared database — only the signing key is needed.
 */
final class TrustProof
{
    public const TTL = 3600;

    public function __construct(
        private readonly string $signingKey,
        private readonly SystemClock $clock = new SystemClock,
    ) {}

    /**
     * Deterministic signature over the (order-independent) peer pair + trust level.
     */
    public function sign(int|string $peer1Id, int|string $peer2Id, float $trustLevel): string
    {
        [$low, $high] = $this->orderedPair($peer1Id, $peer2Id);

        return hash_hmac('sha256', "{$low}|{$high}|{$trustLevel}", $this->signingKey);
    }

    /**
     * Verify a proof signature and (optionally) its freshness.
     */
    public function verify(
        int|string $peer1Id,
        int|string $peer2Id,
        float $trustLevel,
        string $signature,
        ?int $issuedAt = null
    ): bool {
        if ($issuedAt !== null && abs($this->clock->timestamp() - $issuedAt) > self::TTL) {
            return false;
        }

        return hash_equals($this->sign($peer1Id, $peer2Id, $trustLevel), $signature);
    }

    /**
     * @return array{0: int|string, 1: int|string}
     */
    private function orderedPair(int|string $a, int|string $b): array
    {
        return ((string) $a <= (string) $b) ? [$a, $b] : [$b, $a];
    }
}
