<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Gossip;

use TendrilMesh\Core\Identity\PeerSigningKey;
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
        return hash_hmac('sha256', self::signingBytes($message), $this->signingKey);
    }

    /**
     * Canonical bytes covered by the shared HMAC `signature` field.
     * `peer_sig` is included — legacy validators compute over it too,
     * which is what keeps dual-signed messages compatible.
     *
     * @param  array<string, mixed>  $message
     */
    public static function signingBytes(array $message): string
    {
        unset($message['signature']);
        ksort($message);

        return json_encode($message, JSON_THROW_ON_ERROR);
    }

    /**
     * Canonical bytes covered by the per-peer ed25519 `peer_sig`.
     * Excludes signature fields AND hop_count: hop count is relay
     * bookkeeping covered by the HMAC, while peer_sig authenticates
     * the *origin* — a relay must not invalidate it by forwarding.
     *
     * @param  array<string, mixed>  $message
     */
    public static function peerSigningBytes(array $message): string
    {
        unset($message['signature'], $message['peer_sig'], $message['hop_count']);
        ksort($message);

        return json_encode($message, JSON_THROW_ON_ERROR);
    }

    /**
     * Build the `peer_sig` block for an outgoing message. Must be added
     * BEFORE the HMAC `signature` is computed so the HMAC covers it.
     *
     * @param  array<string, mixed>  $message
     * @return array{alg: string, key_id: string, sig: string}
     */
    public static function signPeer(PeerSigningKey $key, array $message): array
    {
        return [
            'alg' => 'ed25519',
            'key_id' => $key->keyId(),
            'sig' => PeerSigningKey::base64UrlEncode($key->sign(self::peerSigningBytes($message))),
        ];
    }

    /**
     * Verify the `peer_sig` block on an incoming message. Cryptographic
     * verification only — the key_id embeds the public key, so this
     * proves key possession, NOT key ownership. Trust decisions belong
     * to the caller's peer-trust model (MeshRuntime §5).
     *
     * @param  array<string, mixed>  $message
     */
    public static function verifyPeer(array $message): bool
    {
        $peerSig = $message['peer_sig'] ?? null;
        if (! is_array($peerSig) || ($peerSig['alg'] ?? null) !== 'ed25519') {
            return false;
        }
        $keyId = $peerSig['key_id'] ?? null;
        $sig = $peerSig['sig'] ?? null;
        if (! is_string($keyId) || ! is_string($sig)) {
            return false;
        }
        $publicKey = PeerSigningKey::publicKeyFromKeyId($keyId);
        $signature = PeerSigningKey::base64UrlDecode($sig);
        if ($publicKey === null || $signature === null) {
            return false;
        }

        return PeerSigningKey::verify(self::peerSigningBytes($message), $signature, $publicKey);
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
        $structural = $this->validateStructure($message, $reputationCheck);
        if (! $structural['valid']) {
            return $structural;
        }

        $signed = $this->validateSignature($message);
        if (! $signed['valid']) {
            return $signed;
        }

        return $this->validatePostSignature($message, $duplicateCheck);
    }

    /**
     * Device-peer path (Xylem / Workstream S): same structural, witness,
     * and dedup rules as {@see validate()} but WITHOUT the shared-HMAC
     * `signature` requirement — device peers authenticate via `peer_sig`
     * only. Callers must run peer_sig verification themselves.
     *
     * @param  array<string, mixed>  $message
     * @return array{valid: bool, error: string|null}
     */
    public function validatePeerSigned(
        array $message,
        ?callable $reputationCheck = null,
        ?callable $duplicateCheck = null
    ): array {
        $structural = $this->validateStructure($message, $reputationCheck);
        if (! $structural['valid']) {
            return $structural;
        }

        return $this->validatePostSignature($message, $duplicateCheck);
    }

    /**
     * Non-signature envelope checks: required fields, known type,
     * per-class TTL, hop ceiling, reputation token.
     *
     * @param  array<string, mixed>  $message
     * @return array{valid: bool, error: string|null}
     */
    public function validateStructure(
        array $message,
        ?callable $reputationCheck = null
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

        // Per-class TTL: the envelope carries its own ttl (mailbox = 7d);
        // clamp to sane bounds so a forged huge ttl can't immortalize
        // replayable messages. Default remains GossipMessage::TTL.
        $ttl = max(60, min((int) ($message['ttl'] ?? GossipMessage::TTL), 2592000));
        $age = abs($this->clock->timestamp() - (int) $message['timestamp']);
        if ($age > $ttl) {
            return $fail("Message expired (age {$age}s > TTL {$ttl}s)");
        }

        if ((int) $message['hop_count'] >= GossipMessage::MAX_HOPS) {
            return $fail("Max hops reached ({$message['hop_count']}/".GossipMessage::MAX_HOPS.')');
        }

        if ($reputationCheck !== null && ! empty($message['reputation_token'])) {
            if (! $reputationCheck((string) $message['reputation_token'])) {
                return $fail('Insufficient sender reputation or invalid token.');
            }
        }

        return ['valid' => true, 'error' => null];
    }

    /**
     * Shared-HMAC `signature` check. Mandatory for node peers — an
     * unsigned gossip message is unauthenticated and must never be
     * processed.
     *
     * @param  array<string, mixed>  $message
     * @return array{valid: bool, error: string|null}
     */
    public function validateSignature(array $message): array
    {
        $fail = static fn (string $e): array => ['valid' => false, 'error' => $e];

        if (! is_string($message['signature'] ?? null) || $message['signature'] === ''
            || ! hash_equals($this->sign($message), $message['signature'])) {
            return $fail('Missing or invalid message signature.');
        }

        return ['valid' => true, 'error' => null];
    }

    /**
     * Post-authentication checks: reputation-update witness rule and
     * dedup. Shared by both the HMAC and peer-signed paths.
     *
     * @param  array<string, mixed>  $message
     * @return array{valid: bool, error: string|null}
     */
    private function validatePostSignature(
        array $message,
        ?callable $duplicateCheck = null
    ): array {
        $fail = static fn (string $e): array => ['valid' => false, 'error' => $e];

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
