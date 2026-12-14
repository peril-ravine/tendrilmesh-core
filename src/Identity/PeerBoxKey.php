<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Identity;

use RuntimeException;

/**
 * Per-peer X25519 encryption key for recipient-only payload protection
 * (Workstream W.1). Uses libsodium sealed boxes: anyone can encrypt to
 * the public key; only the holder of the secret key can open. Sender
 * authenticity for payloads comes from signing the plaintext before
 * sealing (or from the enclosing signed envelope).
 */
final class PeerBoxKey
{
    private function __construct(
        private readonly string $secretKey, // 32 bytes
        private readonly string $publicKey, // 32 bytes
    ) {}

    public static function generate(): self
    {
        $keypair = sodium_crypto_box_keypair();

        return new self(sodium_crypto_box_secretkey($keypair), sodium_crypto_box_publickey($keypair));
    }

    public static function fromSecretKey(string $secretKey): self
    {
        if (strlen($secretKey) !== SODIUM_CRYPTO_BOX_SECRETKEYBYTES) {
            throw new RuntimeException('Invalid X25519 secret key length');
        }

        return new self($secretKey, sodium_crypto_box_publickey_from_secretkey($secretKey));
    }

    /** Wire/key-id form: 'x25519:' . base64url(raw public key). */
    public function keyId(): string
    {
        return 'x25519:'.PeerSigningKey::base64UrlEncode($this->publicKey);
    }

    /** @return string raw 32-byte public key */
    public function publicKey(): string
    {
        return $this->publicKey;
    }

    /** Raw 32-byte secret key — handle as key material, never log. */
    public function secretKey(): string
    {
        return $this->secretKey;
    }

    /**
     * Encrypt to this key's public half (sealed box — sender stays
     * anonymous at the crypto layer; sign payloads for origin proof).
     */
    public function seal(string $plaintext): string
    {
        return sodium_crypto_box_seal($plaintext, $this->publicKey);
    }

    /**
     * Seal to an arbitrary raw 32-byte X25519 public key — used when the
     * recipient's key is known by key id but we hold no keypair
     * (e.g. sealing a mailbox body to a peer we only gossiped with).
     */
    public static function sealTo(string $plaintext, string $publicKey): string
    {
        if (strlen($publicKey) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
            throw new RuntimeException('Invalid X25519 public key length');
        }

        return sodium_crypto_box_seal($plaintext, $publicKey);
    }

    /**
     * Open a sealed box addressed to this keypair.
     *
     * @throws RuntimeException on authentication failure
     */
    public function open(string $sealed): string
    {
        try {
            // seal_open needs the recipient's full keypair (pk+sk), not
            // just the secret half — reconstruct it from the stored parts.
            $keypair = sodium_crypto_box_keypair_from_secretkey_and_publickey(
                $this->secretKey, $this->publicKey
            );
            $opened = sodium_crypto_box_seal_open($sealed, $keypair);
        } catch (\SodiumException) {
            $opened = false;
        }
        if ($opened === false) {
            throw new RuntimeException('Sealed box authentication failed');
        }

        return $opened;
    }

    /**
     * Resolve an 'x25519:...' key id to its raw public key, or null.
     */
    public static function publicKeyFromKeyId(string $keyId): ?string
    {
        if (! str_starts_with($keyId, 'x25519:')) {
            return null;
        }
        $raw = PeerSigningKey::base64UrlDecode(substr($keyId, strlen('x25519:')));
        if ($raw === null || strlen($raw) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
            return null;
        }

        return $raw;
    }
}
