<?php

declare(strict_types=1);

use TendrilMesh\Core\Gossip\GossipMessage;
use TendrilMesh\Core\Gossip\GossipValidator;
use TendrilMesh\Core\Identity\PeerSigningKey;
use TendrilMesh\Core\Reputation\ReputationToken;
use TendrilMesh\Core\Trust\TrustProof;

// --- Reputation token ---

test('reputation token round-trips', function () {
    $svc = new ReputationToken('test-key');
    $token = $svc->generate(42, 55.5);
    $result = $svc->validate($token);

    expect($result['valid'])->toBeTrue()
        ->and($result['score'])->toBe(55.5)
        ->and($result['user_id'])->toBe(42);
});

test('reputation token with tampered score fails', function () {
    $svc = new ReputationToken('test-key');
    $token = $svc->generate(42, 10.0);
    $decoded = json_decode(base64_decode($token), true);
    $decoded['score'] = 99.0;
    $tampered = base64_encode(json_encode($decoded));

    expect($svc->validate($tampered)['valid'])->toBeFalse();
});

test('reputation token signed with a different key fails', function () {
    $a = new ReputationToken('key-a');
    $b = new ReputationToken('key-b');

    expect($b->validate($a->generate(1, 20.0))['valid'])->toBeFalse();
});

// --- Trust proof ---

test('trust proof verifies regardless of peer order', function () {
    $tp = new TrustProof('trust-key');
    $sig = $tp->sign(5, 9, 30.0);

    expect($tp->verify(5, 9, 30.0, $sig))->toBeTrue()
        ->and($tp->verify(9, 5, 30.0, $sig))->toBeTrue(); // order-independent
});

test('trust proof rejects a tampered trust level', function () {
    $tp = new TrustProof('trust-key');
    $sig = $tp->sign(5, 9, 30.0);

    expect($tp->verify(5, 9, 99.0, $sig))->toBeFalse();
});

// --- Gossip validator ---

test('gossip validator accepts a well-formed signed message', function () {
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(
        GossipMessage::TYPE_PEER_DISCOVERY,
        'peer-1',
        ['known_peers' => []],
        time(),
        GossipMessage::generateId(GossipMessage::TYPE_PEER_DISCOVERY, 'peer-1', time(), 'abc')
    );
    $msg['signature'] = $v->sign($msg);

    expect($v->validate($msg)['valid'])->toBeTrue();
});

test('gossip validator rejects excessive hops', function () {
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(GossipMessage::TYPE_PEER_DISCOVERY, 'p1', [], time(), 'id1');
    $msg['hop_count'] = GossipMessage::MAX_HOPS;

    expect($v->validate($msg)['valid'])->toBeFalse();
});

test('gossip validator enforces witness rule for large reputation changes', function () {
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(
        GossipMessage::TYPE_REPUTATION_UPDATE,
        'p1',
        ['reputation_change' => 5.0, 'witness_peers' => []],
        time(),
        'id2'
    );

    expect($v->validate($msg)['valid'])->toBeFalse();
});

test('gossip validator invokes the duplicate callback', function () {
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(GossipMessage::TYPE_PEER_DISCOVERY, 'p1', [], time(), 'dup-id');
    $msg['signature'] = $v->sign($msg);

    $result = $v->validate($msg, null, fn (string $id) => $id === 'dup-id');
    expect($result['valid'])->toBeFalse()
        ->and($result['error'])->toContain('Duplicate');
});

// --- Peer (ed25519) envelope signatures ---

test('peer_sig verifies and survives relay hop increments', function () {
    $key = PeerSigningKey::generate();
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(GossipMessage::TYPE_PEER_DISCOVERY, 'p1', ['x' => 1], time(), 'id3');
    $msg['peer_sig'] = GossipValidator::signPeer($key, $msg);
    $msg['signature'] = $v->sign($msg);

    expect(GossipValidator::verifyPeer($msg))->toBeTrue();

    // Relay increments hop_count and re-signs only the shared HMAC —
    // the origin's peer_sig must still verify.
    $relayed = $msg;
    $relayed['hop_count'] = 1;
    $relayed['signature'] = $v->sign($relayed);
    expect(GossipValidator::verifyPeer($relayed))->toBeTrue()
        ->and($v->validate($relayed)['valid'])->toBeTrue();
});

test('tampering with peer_sig breaks both signature layers', function () {
    $key = PeerSigningKey::generate();
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(GossipMessage::TYPE_PEER_DISCOVERY, 'p1', [], time(), 'id4');
    $msg['peer_sig'] = GossipValidator::signPeer($key, $msg);
    $msg['signature'] = $v->sign($msg);

    $tampered = $msg;
    $tampered['peer_sig']['sig'] = PeerSigningKey::base64UrlEncode(str_repeat("\x00", 64));

    expect(GossipValidator::verifyPeer($tampered))->toBeFalse()
        ->and($v->validate($tampered)['valid'])->toBeFalse();
});

test('mailbox ttl allows multi-day store-and-forward but clamps forgery', function () {
    $v = new GossipValidator('gossip-key');

    // 2h-old message is dead under the default 1h TTL but alive under
    // the mailbox 7d TTL.
    $msg = GossipMessage::create(GossipMessage::TYPE_MAILBOX, 'p1', ['to' => 'x'], time() - 7200, 'mb1');
    $msg['ttl'] = GossipMessage::MAILBOX_TTL;
    $msg['signature'] = $v->sign($msg);
    expect($v->validate($msg)['valid'])->toBeTrue();

    // Same age under the default ttl is expired.
    $shortLived = GossipMessage::create(GossipMessage::TYPE_MAILBOX, 'p1', ['to' => 'x'], time() - 7200, 'mb1b');
    $shortLived['signature'] = $v->sign($shortLived);
    expect($v->validate($shortLived)['valid'])->toBeFalse();

    // A forged huge ttl is clamped to 30d — a 40-day-old message still dies.
    $ancient = GossipMessage::create(GossipMessage::TYPE_MAILBOX, 'p1', [], time() - 3456000, 'mb2');
    $ancient['ttl'] = 999999999;
    $ancient['signature'] = $v->sign($ancient);
    expect($v->validate($ancient)['valid'])->toBeFalse()
        ->and($v->validate($ancient)['error'])->toContain('expired');
});

test('peer_sig is covered by the shared HMAC signature', function () {
    $key = PeerSigningKey::generate();
    $v = new GossipValidator('gossip-key');
    $msg = GossipMessage::create(GossipMessage::TYPE_PEER_DISCOVERY, 'p1', [], time(), 'id5');
    $msg['peer_sig'] = GossipValidator::signPeer($key, $msg);
    $msg['signature'] = $v->sign($msg);

    // Swapping in a *valid* peer_sig from another key must still fail
    // HMAC validation — the shared signature covers the whole envelope.
    $other = PeerSigningKey::generate();
    $swapped = $msg;
    $swapped['peer_sig'] = GossipValidator::signPeer($other, $swapped);

    expect(GossipValidator::verifyPeer($swapped))->toBeTrue()
        ->and($v->validate($swapped)['valid'])->toBeFalse();
});
