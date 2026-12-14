<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Reputation;

use TendrilMesh\Core\Support\SystemClock;

/**
 * Framework-agnostic reputation token generation + validation.
 *
 * Token = base64(json({score, timestamp, user_id, hmac})). HMAC-SHA256 over
 * "score|timestamp|user_id" using the injected signing key. 1-hour expiry.
 *
 * The signing key and clock are injected — no config() or now() calls.
 */
final class ReputationToken
{
    public const TTL = 3600;

    public function __construct(
        private readonly string $signingKey,
        private readonly SystemClock $clock = new SystemClock,
    ) {}

    public function generate(int|string $userId, float $score): string
    {
        $timestamp = $this->clock->timestamp();

        return base64_encode(json_encode([
            'score' => $score,
            'timestamp' => $timestamp,
            'user_id' => $userId,
            'hmac' => $this->sign($score, $timestamp, $userId),
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @return array{valid: bool, score: float, user_id: int|string|null, error: string|null}
     */
    public function validate(string $token): array
    {
        $fail = static fn (string $error): array => [
            'valid' => false, 'score' => 0.0, 'user_id' => null, 'error' => $error,
        ];

        $decoded = json_decode(base64_decode($token, true) ?: '', true);

        if (! is_array($decoded)) {
            return $fail('Malformed token.');
        }

        foreach (['score', 'timestamp', 'user_id', 'hmac'] as $field) {
            if (! array_key_exists($field, $decoded)) {
                return $fail("Missing field: {$field}");
            }
        }

        if (abs($this->clock->timestamp() - (int) $decoded['timestamp']) > self::TTL) {
            return $fail('Token expired.');
        }

        $expected = $this->sign((float) $decoded['score'], (int) $decoded['timestamp'], $decoded['user_id']);

        if (! hash_equals($expected, (string) $decoded['hmac'])) {
            return $fail('Invalid signature.');
        }

        return [
            'valid' => true,
            'score' => (float) $decoded['score'],
            'user_id' => $decoded['user_id'],
            'error' => null,
        ];
    }

    private function sign(float $score, int $timestamp, int|string|null $userId): string
    {
        return hash_hmac('sha256', "{$score}|{$timestamp}|{$userId}", $this->signingKey);
    }
}
