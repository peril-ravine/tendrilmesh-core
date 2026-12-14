<?php

declare(strict_types=1);

use TendrilMesh\Core\Gossip\GossipMessage;
use TendrilMesh\Core\Gossip\GossipValidator;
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
