<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Contracts;

/**
 * The resource side of a Digital Commons permission decision.
 */
interface ResourceInterface
{
    public function getId(): int|string;

    public function getOwnerId(): int|string|null;

    /**
     * One of: public, private, collaborative.
     */
    public function getPermissionLevel(): string;
}
