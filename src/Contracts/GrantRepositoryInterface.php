<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Contracts;

/**
 * Abstracts the persistence lookup for explicit Digital Commons permission grants.
 *
 * The framework-agnostic permission matrix asks this interface "does this user
 * hold an active grant at any of these levels for this resource?" — the
 * implementation (Eloquent in tendrilmesh-control) handles the actual query,
 * including group membership and expiry.
 */
interface GrantRepositoryInterface
{
    /**
     * @param  array<string>  $levels  e.g. ['view', 'download', 'edit', 'share']
     */
    public function hasActiveGrant(
        int|string $resourceId,
        int|string $userId,
        array $levels
    ): bool;
}
