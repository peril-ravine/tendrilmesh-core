<?php

declare(strict_types=1);

namespace Trellis\Core\Permissions;

use Trellis\Core\Contracts\GrantRepositoryInterface;
use Trellis\Core\Contracts\PermissionSubjectInterface;
use Trellis\Core\Contracts\ResourceInterface;

/**
 * Framework-agnostic Digital Commons permission matrix.
 *
 * | Level         | View        | Download | Edit  | Delete | Share |
 * |---------------|-------------|----------|-------|--------|-------|
 * | public        | rep ≥ 10    | rep ≥ 10 | owner | owner  | owner |
 * | private       | owner       | owner    | owner | owner  | owner |
 * | collaborative | grant       | grant    | grant | owner  | grant |
 *
 * Explicit grants (via GrantRepositoryInterface) are additive.
 */
final class DigitalCommonsPolicy
{
    public function __construct(private readonly GrantRepositoryInterface $grants) {}

    public function canView(PermissionSubjectInterface $user, ResourceInterface $resource): bool
    {
        if ($this->isOwnerOrAdmin($user, $resource)) {
            return true;
        }

        return match ($resource->getPermissionLevel()) {
            'public' => $user->canAccessP2P(),
            'collaborative' => $this->hasGrant($user, $resource, ['view', 'download', 'edit', 'share']),
            default => false,
        };
    }

    public function canDownload(PermissionSubjectInterface $user, ResourceInterface $resource): bool
    {
        if ($this->isOwnerOrAdmin($user, $resource)) {
            return true;
        }

        return match ($resource->getPermissionLevel()) {
            'public' => $user->canAccessP2P(),
            'collaborative' => $this->hasGrant($user, $resource, ['download', 'edit', 'share']),
            default => false,
        };
    }

    public function canEdit(PermissionSubjectInterface $user, ResourceInterface $resource): bool
    {
        if ($this->isOwnerOrAdmin($user, $resource)) {
            return true;
        }

        return $resource->getPermissionLevel() === 'collaborative'
            && $this->hasGrant($user, $resource, ['edit']);
    }

    public function canDelete(PermissionSubjectInterface $user, ResourceInterface $resource): bool
    {
        return $this->isOwnerOrAdmin($user, $resource);
    }

    public function canShare(PermissionSubjectInterface $user, ResourceInterface $resource): bool
    {
        if ($this->isOwnerOrAdmin($user, $resource)) {
            return true;
        }

        return $resource->getPermissionLevel() === 'collaborative'
            && $this->hasGrant($user, $resource, ['share']);
    }

    private function isOwnerOrAdmin(PermissionSubjectInterface $user, ResourceInterface $resource): bool
    {
        return (string) $resource->getOwnerId() === (string) $user->getId() || $user->isAdmin();
    }

    /**
     * @param  array<string>  $levels
     */
    private function hasGrant(PermissionSubjectInterface $user, ResourceInterface $resource, array $levels): bool
    {
        return $this->grants->hasActiveGrant($resource->getId(), $user->getId(), $levels);
    }
}
