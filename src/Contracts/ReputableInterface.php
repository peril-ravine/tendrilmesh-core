<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Contracts;

/**
 * A participant whose reputation can be scored.
 *
 * TendrilMesh-control's User Eloquent model implements this so the framework-agnostic
 * reputation logic can operate on it without knowing about Eloquent.
 */
interface ReputableInterface
{
    public function getId(): int|string;

    public function getReputationScore(): float;

    public function getSuccessfulTasks(): int;

    public function getFailedTasks(): int;

    public function getUptimePercentage(): float;

    public function getNetworkContributions(): int;

    /**
     * Whole days since this participant's last activity, or null if unknown.
     */
    public function getDaysSinceLastActivity(): ?int;
}
