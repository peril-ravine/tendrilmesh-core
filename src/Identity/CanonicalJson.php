<?php

declare(strict_types=1);

namespace TendrilMesh\Core\Identity;

/**
 * Deterministic JSON canonicalization for signing.
 *
 * Signature payloads must serialize identically on every implementation,
 * so keys are sorted recursively and no insignificant whitespace is emitted.
 */
final class CanonicalJson
{
    /**
     * @param  array<string, mixed>  $data
     */
    public static function encode(array $data): string
    {
        return json_encode(self::sort($data), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    private static function sort(array $data): array
    {
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = array_is_list($value)
                    ? array_map(static fn ($v) => is_array($v) ? self::sort($v) : $v, $value)
                    : self::sort($value);
            }
        }
        ksort($data);

        return $data;
    }
}
