<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Gossip;

/**
 * Value object + constants for gossip protocol messages.
 *
 * Pure data + protocol constants per docs/Specs/P2PProtocol.md. The transport
 * (fan-out over HTTP, dedup persistence) stays in the framework layer; this
 * class owns the message shape, the constants, and message-ID generation.
 */
final class GossipMessage
{
    public const TTL = 3600;
    public const MAX_HOPS = 3;
    public const FAN_OUT = 5;
    public const MIN_REPUTATION = 10.0;

    public const TYPE_PEER_DISCOVERY = 'peer_discovery';
    public const TYPE_RESOURCE_REQUEST = 'resource_request';
    public const TYPE_REPUTATION_UPDATE = 'reputation_update';
    public const TYPE_CONFIG_UPDATE = 'config_update';
    public const TYPE_MAILBOX = 'mailbox';
    public const TYPE_STATE_SYNC = 'state_sync';
    public const TYPE_WORKLOAD = 'workload';

    /** Store-and-forward application mail default TTL (MeshRuntime §4.2). */
    public const MAILBOX_TTL = 604800;

    /** State-sync batches are larger but still bounded — records carry
     *  their own expiry, so the envelope TTL only needs to cover
     *  store-and-forward across a partitioned mesh. */
    public const STATE_SYNC_TTL = 86400;

    /** Workload offers are lease-bounded by their payload deadline;
     *  the envelope TTL only needs to cover store-and-forward to the
     *  executing peer (MeshRuntime §4.2 workload class). */
    public const WORKLOAD_TTL = 86400;

    public const TYPES = [
        self::TYPE_PEER_DISCOVERY,
        self::TYPE_RESOURCE_REQUEST,
        self::TYPE_REPUTATION_UPDATE,
        self::TYPE_CONFIG_UPDATE,
        self::TYPE_MAILBOX,
        self::TYPE_STATE_SYNC,
        self::TYPE_WORKLOAD,
    ];

    /**
     * Build a message envelope (unsigned — sign via GossipSigner).
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    public static function create(
        string $type,
        string $fromPeerId,
        array $payload,
        int $timestamp,
        string $messageId,
        string $reputationToken = ''
    ): array {
        return [
            'type' => $type,
            'message_id' => $messageId,
            'timestamp' => $timestamp,
            'from_peer_id' => $fromPeerId,
            'hop_count' => 0,
            'ttl' => self::TTL,
            'reputation_token' => $reputationToken,
            'payload' => $payload,
        ];
    }

    /**
     * Generate a deterministic-ish message id from type/sender/timestamp + entropy.
     */
    public static function generateId(string $type, string $fromPeerId, int $timestamp, string $entropy): string
    {
        return hash('sha256', "{$type}:{$fromPeerId}:{$timestamp}:{$entropy}");
    }

    public static function isKnownType(string $type): bool
    {
        return in_array($type, self::TYPES, true);
    }
}
