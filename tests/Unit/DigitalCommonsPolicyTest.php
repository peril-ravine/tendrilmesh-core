<?php

declare(strict_types=1);

use TendrilMesh\Core\Contracts\GrantRepositoryInterface;
use TendrilMesh\Core\Contracts\PermissionSubjectInterface;
use TendrilMesh\Core\Contracts\ResourceInterface;
use TendrilMesh\Core\Permissions\DigitalCommonsPolicy;

function fakeUser(int $id, bool $admin = false, bool $p2p = true): PermissionSubjectInterface
{
    return new class($id, $admin, $p2p) implements PermissionSubjectInterface
    {
        public function __construct(private int $id, private bool $admin, private bool $p2p) {}

        public function getId(): int|string
        {
            return $this->id;
        }

        public function isAdmin(): bool
        {
            return $this->admin;
        }

        public function isSuperAdmin(): bool
        {
            return $this->admin;
        }

        public function canAccessP2P(): bool
        {
            return $this->p2p;
        }
    };
}

function fakeResource(int $ownerId, string $level): ResourceInterface
{
    return new class($ownerId, $level) implements ResourceInterface
    {
        public function __construct(private int $ownerId, private string $level) {}

        public function getId(): int|string
        {
            return 100;
        }

        public function getOwnerId(): int|string|null
        {
            return $this->ownerId;
        }

        public function getPermissionLevel(): string
        {
            return $this->level;
        }
    };
}

function grantRepo(bool $grants = false): GrantRepositoryInterface
{
    return new class($grants) implements GrantRepositoryInterface
    {
        public function __construct(private bool $grants) {}

        public function hasActiveGrant(int|string $resourceId, int|string $userId, array $levels): bool
        {
            return $this->grants;
        }
    };
}

test('owner can do everything', function () {
    $policy = new DigitalCommonsPolicy(grantRepo(false));
    $owner = fakeUser(1);
    $res = fakeResource(1, 'private');

    expect($policy->canView($owner, $res))->toBeTrue()
        ->and($policy->canDownload($owner, $res))->toBeTrue()
        ->and($policy->canEdit($owner, $res))->toBeTrue()
        ->and($policy->canDelete($owner, $res))->toBeTrue()
        ->and($policy->canShare($owner, $res))->toBeTrue();
});

test('private resource is invisible to non-owner', function () {
    $policy = new DigitalCommonsPolicy(grantRepo(false));
    expect($policy->canView(fakeUser(2), fakeResource(1, 'private')))->toBeFalse();
});

test('public resource is viewable by any p2p-capable user', function () {
    $policy = new DigitalCommonsPolicy(grantRepo(false));
    expect($policy->canView(fakeUser(2), fakeResource(1, 'public')))->toBeTrue();
});

test('public resource is not viewable below the p2p threshold', function () {
    $policy = new DigitalCommonsPolicy(grantRepo(false));
    expect($policy->canView(fakeUser(2, admin: false, p2p: false), fakeResource(1, 'public')))->toBeFalse();
});

test('collaborative edit requires a grant', function () {
    $withGrant = new DigitalCommonsPolicy(grantRepo(true));
    $without = new DigitalCommonsPolicy(grantRepo(false));
    $res = fakeResource(1, 'collaborative');

    expect($withGrant->canEdit(fakeUser(2), $res))->toBeTrue()
        ->and($without->canEdit(fakeUser(2), $res))->toBeFalse();
});

test('only owner can delete a collaborative resource even with a grant', function () {
    $policy = new DigitalCommonsPolicy(grantRepo(true));
    expect($policy->canDelete(fakeUser(2), fakeResource(1, 'collaborative')))->toBeFalse();
});

test('admin can access anything', function () {
    $policy = new DigitalCommonsPolicy(grantRepo(false));
    $admin = fakeUser(99, admin: true);
    expect($policy->canDelete($admin, fakeResource(1, 'private')))->toBeTrue();
});
