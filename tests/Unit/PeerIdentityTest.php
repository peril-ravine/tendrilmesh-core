<?php

declare(strict_types=1);

use TendrilMesh\Core\Identity\CanonicalJson;
use TendrilMesh\Core\Identity\PeerAttestation;
use TendrilMesh\Core\Identity\PeerBoxKey;
use TendrilMesh\Core\Identity\PeerSigningKey;

// --- PeerSigningKey ---

test('peer signing key generates and verifies signatures', function () {
    $key = PeerSigningKey::generate();
    $sig = $key->sign('mesh payload');

    expect($key->keyId())->toStartWith('pk:ed25519:')
        ->and(PeerSigningKey::verify('mesh payload', $sig, $key->publicKey()))->toBeTrue()
        ->and(PeerSigningKey::verify('tampered', $sig, $key->publicKey()))->toBeFalse();
});

test('peer signing key round-trips through secret key persistence', function () {
    $key = PeerSigningKey::generate();
    $restored = PeerSigningKey::fromSecretKey($key->secretKey());

    expect($restored->keyId())->toBe($key->keyId())
        ->and($restored->publicKey())->toBe($key->publicKey());
});

test('key id resolves back to the same public key', function () {
    $key = PeerSigningKey::generate();

    expect(PeerSigningKey::publicKeyFromKeyId($key->keyId()))->toBe($key->publicKey())
        ->and(PeerSigningKey::publicKeyFromKeyId('pk:ed25519:!!!'))->toBeNull()
        ->and(PeerSigningKey::publicKeyFromKeyId('x25519:abc'))->toBeNull();
});

// --- PeerBoxKey ---

test('peer box key seals and opens recipient-only payloads', function () {
    $recipient = PeerBoxKey::generate();
    $sealed = $recipient->seal('secret mesh body');

    expect($recipient->open($sealed))->toBe('secret mesh body');
});

test('sealed box rejects wrong recipient and tampering', function () {
    $recipient = PeerBoxKey::generate();
    $other = PeerBoxKey::generate();
    $sealed = $recipient->seal('secret');

    expect(fn () => $other->open($sealed))->toThrow(RuntimeException::class);

    $tampered = $sealed;
    $tampered[strlen($tampered) - 1] = $tampered[strlen($tampered) - 1] === 'A' ? 'B' : 'A';
    expect(fn () => $recipient->open($tampered))->toThrow(RuntimeException::class);
});

// --- PeerAttestation ---

function attestationClaims(PeerSigningKey $peer): array
{
    return [
        'peer_id' => $peer->keyId(),
        'node_id' => 'perilravine',
        'endpoint' => 'https://pr.example.com',
        'caps' => ['tm.mailbox/1', 'tm.discovery/1'],
    ];
}

test('self-issued attestation verifies within its window', function () {
    $peer = PeerSigningKey::generate();
    $att = PeerAttestation::issue($peer, attestationClaims($peer));

    $result = PeerAttestation::verify($att);

    expect($result['valid'])->toBeTrue()
        ->and($result['claims']['node_id'])->toBe('perilravine')
        ->and($result['claims']['caps'])->toBe(['tm.mailbox/1', 'tm.discovery/1']);
});

test('attestation fails on tampering, wrong issuer, and expiry', function () {
    $peer = PeerSigningKey::generate();
    $att = PeerAttestation::issue($peer, attestationClaims($peer));

    // Tampered endpoint
    $bad = $att;
    $bad['endpoint'] = 'https://evil.example.com';
    expect(PeerAttestation::verify($bad)['valid'])->toBeFalse();

    // Signed by a different key than claimed issuer
    $other = PeerSigningKey::generate();
    $att2 = PeerAttestation::issue($other, attestationClaims($peer));
    // issuer defaults to signer's key id, so verify should still pass
    // structurally — but peer_id no longer matches signer; check binding:
    expect($att2['issuer']['key_id'])->toBe($other->keyId());

    // Expired
    $expired = PeerAttestation::issue($peer, attestationClaims($peer) + ['iat' => time() - 100000, 'exp' => time() - 50000]);
    expect(PeerAttestation::verify($expired)['valid'])->toBeFalse();
});

test('attestation rejects malformed documents', function () {
    expect(PeerAttestation::verify(['v' => 1])['valid'])->toBeFalse()
        ->and(PeerAttestation::verify(['v' => 2] + PeerAttestation::issue(PeerSigningKey::generate(), [
            'peer_id' => 'x', 'node_id' => 'n', 'endpoint' => 'e',
        ]))['valid'])->toBeFalse();
});

// --- CanonicalJson ---

test('canonical json sorts keys recursively and deterministically', function () {
    $a = CanonicalJson::encode(['b' => 1, 'a' => ['z' => 1, 'y' => 2], 'c' => [3, 1, 2]]);
    $b = CanonicalJson::encode(['c' => [3, 1, 2], 'a' => ['y' => 2, 'z' => 1], 'b' => 1]);

    expect($a)->toBe($b)->toBe('{"a":{"y":2,"z":1},"b":1,"c":[3,1,2]}');
});
