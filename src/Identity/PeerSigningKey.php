<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Identity;

use RuntimeException;

/**
 * Per-peer ed25519 signing identity (Workstream W.1).
 *
 * Signing and encryption are separate roles: this class owns only the
 * signing keypair. Payload encryption uses PeerBoxKey.
 *
 * Key material is raw sodium bytes; persistence/encoding is the caller's
 * concern (nodes store secret keys under storage/ with 0600 perms).
 */
final class PeerSigningKey
{
    private function __construct(
        private readonly string $secretKey, // 64 bytes: seed || public key
        private readonly string $publicKey, // 32 bytes
    ) {}

    public static function generate(): self
    {
        $keypair = sodium_crypto_sign_keypair();

        return new self(sodium_crypto_sign_secretkey($keypair), sodium_crypto_sign_publickey($keypair));
    }

    public static function fromSecretKey(string $secretKey): self
    {
        if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new RuntimeException('Invalid ed25519 secret key length');
        }

        return new self($secretKey, sodium_crypto_sign_publickey_from_secretkey($secretKey));
    }

    /** Wire/key-id form: 'pk:ed25519:' . base64url(raw public key). */
    public function keyId(): string
    {
        return 'pk:ed25519:'.self::base64UrlEncode($this->publicKey);
    }

    /** @return string raw 32-byte public key */
    public function publicKey(): string
    {
        return $this->publicKey;
    }

    /** Raw 64-byte secret key — handle as key material, never log. */
    public function secretKey(): string
    {
        return $this->secretKey;
    }

    /**
     * Sign arbitrary bytes; returns a raw 64-byte signature.
     */
    public function sign(string $message): string
    {
        return sodium_crypto_sign_detached($message, $this->secretKey);
    }

    /**
     * Verify a detached signature against a raw 32-byte public key.
     */
    public static function verify(string $message, string $signature, string $publicKey): bool
    {
        if (strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
    }

    /**
     * Resolve a 'pk:ed25519:...' key id to its raw public key, or null.
     */
    public static function publicKeyFromKeyId(string $keyId): ?string
    {
        if (! str_starts_with($keyId, 'pk:ed25519:')) {
            return null;
        }
        $raw = self::base64UrlDecode(substr($keyId, strlen('pk:ed25519:')));
        if ($raw === null || strlen($raw) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return null;
        }

        return $raw;
    }

    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $data): ?string
    {
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
