<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Contracts;

/**
 * The actor (user) side of a permission decision.
 */
interface PermissionSubjectInterface
{
    public function getId(): int|string;

    public function isAdmin(): bool;

    public function isSuperAdmin(): bool;

    /**
     * Whether the subject meets the reputation threshold for P2P / Digital Commons access.
     */
    public function canAccessP2P(): bool;
}
