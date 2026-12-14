<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Identity;

use RuntimeException;

/**
 * Signed peer attestation (Workstream W.1, contract Specs/MeshRuntime.md §5).
 *
 * A peer attestation is a portable, signed statement binding:
 *   peer_id (signing key id) → node_id → endpoint → capabilities → validity
 *
 * Issuers: 'self' (the peer attests its own binding — trust decision is
 * delegated to the receiver's peer-trust model) or a named issuer key id
 * (e.g. a future Control/CA key). Receivers MUST check the issuer against
 * their configured trusted issuers; self-attestations are accepted only
 * as unverified/TOFU evidence unless the peer is otherwise trusted.
 *
 * Wire format: canonical JSON document + detached ed25519 signature over
 * the canonical encoding of the document minus the `sig` field.
 */
final class PeerAttestation
{
    public const ALG = 'ed25519';

    /** Default validity window for self-issued attestations (30 days). */
    public const DEFAULT_TTL = 2592000;

    /**
     * Issue an attestation signed by $issuerKey.
     *
     * @param  array{peer_id: string, node_id: string, endpoint: string,
     *               caps?: array<int,string>, iat?: int, exp?: int,
     *               issuer?: array{kind: string, key_id: string}}  $claims
     * @return array<string, mixed> the signed attestation document
     */
    public static function issue(PeerSigningKey $issuerKey, array $claims): array
    {
        $now = time();
        $doc = [
            'v' => 1,
            'peer_id' => $claims['peer_id'],
            'node_id' => $claims['node_id'],
            'endpoint' => $claims['endpoint'],
            'caps' => array_values($claims['caps'] ?? []),
            'iat' => $claims['iat'] ?? $now,
            'exp' => $claims['exp'] ?? (($claims['iat'] ?? $now) + self::DEFAULT_TTL),
            'issuer' => $claims['issuer'] ?? ['kind' => 'self', 'key_id' => $issuerKey->keyId()],
        ];
        // Optional extra claims (e.g. rotation: prev_signing key id +
        // grace_until) are merged before signing so they're covered.
        if (isset($claims['extra']) && is_array($claims['extra'])) {
            $doc = array_merge($doc, $claims['extra']);
        }
        $doc['sig'] = [
            'alg' => self::ALG,
            'key_id' => $issuerKey->keyId(),
            'sig' => PeerSigningKey::base64UrlEncode($issuerKey->sign(self::signingBytes($doc))),
        ];

        return $doc;
    }

    /**
     * Verify structure, signature, and validity window.
     *
     * @param  callable(string): ?string|null  $keyResolver  key_id → raw pubkey
     * @return array{valid: bool, error: string|null, claims: array<string,mixed>|null}
     */
    public static function verify(array $attestation, ?callable $keyResolver = null, ?int $now = null): array
    {
        $fail = static fn (string $e): array => ['valid' => false, 'error' => $e, 'claims' => null];
        $now ??= time();

        foreach (['v', 'peer_id', 'node_id', 'endpoint', 'iat', 'exp', 'issuer', 'sig'] as $field) {
            if (! array_key_exists($field, $attestation)) {
                return $fail("Missing attestation field: {$field}");
            }
        }
        if ((int) $attestation['v'] !== 1) {
            return $fail('Unsupported attestation version');
        }

        $sig = $attestation['sig'];
        if (! is_array($sig) || ($sig['alg'] ?? null) !== self::ALG
            || ! is_string($sig['key_id'] ?? null) || ! is_string($sig['sig'] ?? null)) {
            return $fail('Malformed attestation signature block');
        }
        $signature = PeerSigningKey::base64UrlDecode($sig['sig']);
        if ($signature === null) {
            return $fail('Undecodable attestation signature');
        }

        $publicKey = $keyResolver !== null ? $keyResolver($sig['key_id']) : PeerSigningKey::publicKeyFromKeyId($sig['key_id']);
        if ($publicKey === null || ! PeerSigningKey::verify(self::signingBytes($attestation), $signature, $publicKey)) {
            return $fail('Attestation signature verification failed');
        }

        $iat = (int) $attestation['iat'];
        $exp = (int) $attestation['exp'];
        if ($now < $iat - 300 || $now > $exp) {
            return $fail('Attestation outside validity window');
        }

        // Self-issued attestations are structurally valid but carry no
        // third-party endorsement — callers decide trust policy.
        return ['valid' => true, 'error' => null, 'claims' => $attestation];
    }

    /**
     * Canonical bytes covered by the signature: the document without `sig`,
     * keys sorted, no whitespace.
     *
     * @param  array<string, mixed>  $attestation
     */
    public static function signingBytes(array $attestation): string
    {
        unset($attestation['sig']);

        return CanonicalJson::encode($attestation);
    }
}
