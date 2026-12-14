<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Reputation;

use TendrilMesh\Core\Contracts\ReputableInterface;

/**
 * Pure reputation scoring math — no persistence, no framework.
 *
 * This is the canonical implementation of the trust formula from
 * docs/Specs/TrustSystem.md. tendrilmesh-control's TrustCalculatorService wraps
 * this and handles reading/writing the User model + history records.
 *
 * Formula:
 *   Score = 10.0 (base)
 *         + (successful / total)   × 20.0   (activity)
 *         + (uptime / 100)          × 15.0   (reliability)
 *         + min(contributions×0.5, 25.0)     (contribution)
 *         − accumulated penalties
 * Clamped to [0, 100].
 */
final class ReputationCalculator
{
    public const BASE_SCORE = 10.0;
    public const MIN_SCORE = 0.0;
    public const MAX_SCORE = 100.0;
    public const DECAY_FLOOR = 5.0;

    /** Access tiers keyed by inclusive lower bound. */
    public const TIERS = [
        75.0 => 'elite',
        50.0 => 'highly_trusted',
        25.0 => 'trusted',
        10.0 => 'standard',
        5.0 => 'limited',
        0.0 => 'restricted',
    ];

    /**
     * Compute a score from scratch using the formula components.
     */
    public function calculate(ReputableInterface $subject, float $penalties = 0.0): float
    {
        $total = $subject->getSuccessfulTasks() + $subject->getFailedTasks();

        $activityBonus = $total > 0
            ? ($subject->getSuccessfulTasks() / $total) * 20.0
            : 0.0;

        $reliabilityBonus = ($subject->getUptimePercentage() / 100.0) * 15.0;

        $contributionBonus = min($subject->getNetworkContributions() * 0.5, 25.0);

        return $this->clamp(
            self::BASE_SCORE + $activityBonus + $reliabilityBonus + $contributionBonus - $penalties
        );
    }

    /**
     * Compute the decayed score for an inactive subject.
     *
     * Decay = (days_inactive × 0.5) × (current / 100), floored at DECAY_FLOOR.
     * Returns the current score unchanged when not eligible for decay.
     */
    public function decay(float $currentScore, int $daysInactive): float
    {
        if ($daysInactive <= 0 || $currentScore <= self::DECAY_FLOOR) {
            return $this->clamp($currentScore);
        }

        $penalty = ($daysInactive * 0.5) * ($currentScore / 100.0);

        return max(self::DECAY_FLOOR, $this->clamp($currentScore - $penalty));
    }

    /**
     * Resolve conflicting reputation reports via reputation-weighted average.
     *
     * @param  array<int, array{reporter_reputation: float, reported_score: float}>  $reports
     */
    public function resolveConflict(array $reports): float
    {
        if ($reports === []) {
            return self::BASE_SCORE;
        }

        $weightedSum = 0.0;
        $totalWeight = 0.0;

        foreach ($reports as $report) {
            $weight = (float) $report['reporter_reputation'];
            $weightedSum += (float) $report['reported_score'] * $weight;
            $totalWeight += $weight;
        }

        return $totalWeight > 0.0 ? $this->clamp($weightedSum / $totalWeight) : self::BASE_SCORE;
    }

    /**
     * Map a score to its named access tier.
     */
    public function tier(float $score): string
    {
        foreach (self::TIERS as $threshold => $name) {
            if ($score >= $threshold) {
                return $name;
            }
        }

        return 'restricted';
    }

    /**
     * Whether a score meets the standard P2P participation threshold (≥ 10.0).
     */
    public function canParticipate(float $score): bool
    {
        return $score >= 10.0;
    }

    public function clamp(float $score): float
    {
        return round(max(self::MIN_SCORE, min(self::MAX_SCORE, $score)), 2);
    }
}
