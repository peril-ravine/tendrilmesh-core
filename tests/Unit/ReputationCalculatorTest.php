<?php

declare(strict_types=1);

use TendrilMesh\Core\Contracts\ReputableInterface;
use TendrilMesh\Core\Reputation\ReputationCalculator;

/** Minimal in-memory test double. */
function fakeReputable(int $success, int $failed, float $uptime, int $contributions): ReputableInterface
{
    return new class($success, $failed, $uptime, $contributions) implements ReputableInterface
    {
        public function __construct(
            private int $success,
            private int $failed,
            private float $uptime,
            private int $contributions,
        ) {}

        public function getId(): int|string
        {
            return 1;
        }

        public function getReputationScore(): float
        {
            return 10.0;
        }

        public function getSuccessfulTasks(): int
        {
            return $this->success;
        }

        public function getFailedTasks(): int
        {
            return $this->failed;
        }

        public function getUptimePercentage(): float
        {
            return $this->uptime;
        }

        public function getNetworkContributions(): int
        {
            return $this->contributions;
        }

        public function getDaysSinceLastActivity(): ?int
        {
            return 0;
        }
    };
}

test('calculate applies the full formula', function () {
    $calc = new ReputationCalculator;
    // Base 10 + activity(80/100*20=16) + reliability(15) + contribution(10*0.5=5) = 46
    expect($calc->calculate(fakeReputable(80, 20, 100.0, 10)))->toBe(46.0);
});

test('calculate clamps to 100', function () {
    $calc = new ReputationCalculator;
    expect($calc->calculate(fakeReputable(1000, 0, 100.0, 1000)))->toBeLessThanOrEqual(100.0);
});

test('calculate handles zero tasks without division error', function () {
    $calc = new ReputationCalculator;
    // Base 10 + 0 activity + reliability(15) + 0 contribution = 25
    expect($calc->calculate(fakeReputable(0, 0, 100.0, 0)))->toBe(25.0);
});

test('decay floors at 5.0', function () {
    $calc = new ReputationCalculator;
    expect($calc->decay(10.0, 100))->toBe(5.0)
        ->and($calc->decay(6.0, 365))->toBe(5.0);
});

test('decay leaves active users unchanged', function () {
    $calc = new ReputationCalculator;
    expect($calc->decay(40.0, 0))->toBe(40.0);
});

test('tier mapping matches the spec bands', function () {
    $calc = new ReputationCalculator;
    expect($calc->tier(3.0))->toBe('restricted')
        ->and($calc->tier(7.0))->toBe('limited')
        ->and($calc->tier(15.0))->toBe('standard')
        ->and($calc->tier(30.0))->toBe('trusted')
        ->and($calc->tier(60.0))->toBe('highly_trusted')
        ->and($calc->tier(90.0))->toBe('elite');
});

test('canParticipate requires 10.0', function () {
    $calc = new ReputationCalculator;
    expect($calc->canParticipate(9.99))->toBeFalse()
        ->and($calc->canParticipate(10.0))->toBeTrue();
});

test('resolveConflict is reputation-weighted', function () {
    $calc = new ReputationCalculator;
    // High-rep reporter (90) says 20, low-rep reporter (10) says 80
    // → weighted toward 20
    $result = $calc->resolveConflict([
        ['reporter_reputation' => 90.0, 'reported_score' => 20.0],
        ['reporter_reputation' => 10.0, 'reported_score' => 80.0],
    ]);
    expect($result)->toBeLessThan(50.0);
});
