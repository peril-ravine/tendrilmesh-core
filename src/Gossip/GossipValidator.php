<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Gossip;

use TendrilMesh\Core\Support\SystemClock;

/**
 * Framework-agnostic gossip message signing + validation.
 *
 * Deduplication and reputation-token validation are handled by callbacks so
 * this class stays free of persistence and cross-service coupling.
 */
final class GossipValidator
{
    public function __construct(
        private readonly string $signingKey,
        private readonly SystemClock $clock = new SystemClock,
    ) {}

    /**
     * HMAC-sign a message (excludes the signature field; deterministic key order).
     *
     * @param  array<string, mixed>  $message
     */
    public function sign(array $message): string
    {
        unset($message['signature']);
        ksort($message);

        return hash_hmac('sha256', json_encode($message, JSON_THROW_ON_ERROR), $this->signingKey);
    }

    /**
     * Validate structure, type, age, hop count, witness rule, and signature.
     *
     * Reputation-token and duplicate checks are delegated to optional callbacks:
     *   $reputationCheck(string $token): bool  — true if sender reputation ≥ threshold
     *   $duplicateCheck(string $messageId): bool — true if already seen
     *
     * @param  array<string, mixed>  $message
     * @return array{valid: bool, error: string|null}
     */
    public function validate(
        array $message,
        ?callable $reputationCheck = null,
        ?callable $duplicateCheck = null
    ): array {
        $fail = static fn (string $e): array => ['valid' => false, 'error' => $e];

        foreach (['type', 'message_id', 'timestamp', 'from_peer_id', 'hop_count', 'payload'] as $field) {
            if (! array_key_exists($field, $message)) {
                return $fail("Missing required field: {$field}");
            }
        }

        if (! GossipMessage::isKnownType($message['type'])) {
            return $fail("Unknown message type: {$message['type']}");
        }

        $age = abs($this->clock->timestamp() - (int) $message['timestamp']);
        if ($age > GossipMessage::TTL) {
            return $fail("Message expired (age {$age}s > TTL ".GossipMessage::TTL.'s)');
        }

        if ((int) $message['hop_count'] >= GossipMessage::MAX_HOPS) {
            return $fail("Max hops reached ({$message['hop_count']}/".GossipMessage::MAX_HOPS.')');
        }

        if ($reputationCheck !== null && ! empty($message['reputation_token'])) {
            if (! $reputationCheck((string) $message['reputation_token'])) {
                return $fail('Insufficient sender reputation or invalid token.');
            }
        }

        // Signature is mandatory — an unsigned gossip message is
        // unauthenticated and must never be processed. (Residual risk:
        // the HMAC key is shared across the mesh, so a compromised node
        // can still forge; per-peer keys are the follow-up.)
        if (! is_string($message['signature'] ?? null) || $message['signature'] === ''
            || ! hash_equals($this->sign($message), $message['signature'])) {
            return $fail('Missing or invalid message signature.');
        }

        if ($message['type'] === GossipMessage::TYPE_REPUTATION_UPDATE) {
            $change = abs((float) ($message['payload']['reputation_change'] ?? 0));
            $witnesses = $message['payload']['witness_peers'] ?? [];
            if ($change > 1.0 && count($witnesses) < 2) {
                return $fail('Reputation change > 1.0 requires at least 2 witness peers.');
            }
        }

        if ($duplicateCheck !== null && $duplicateCheck((string) $message['message_id'])) {
            return $fail("Duplicate message: {$message['message_id']}");
        }

        return ['valid' => true, 'error' => null];
    }
}
