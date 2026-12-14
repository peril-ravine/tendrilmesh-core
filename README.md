# tendrilmesh-core
Framework-agnostic PHP library for TendrilMesh mesh trust and P2P behavior.
It contains reputation logic, trust proofs, gossip protocol types, permission
matrices, and passkey verification helpers.

## Requirements

- PHP 8.3+
- Composer
- PSR-3 logging and PSR-20 clock interfaces

## Installation

The package is normally consumed as a local path dependency by
`tendrilmesh-control` and `tendrilmesh-node`.

```bash
composer install
```

Laravel integration is optional. A `TendrilMeshServiceProvider` bridge is available
for Laravel 11, 12, and 13.

## Testing

```bash
composer test
```

The test suite uses Pest/PHPUnit.

## Documentation

- [`TendrilMesh-Code-Guide.md`](../../docs/Manuals/TendrilMesh-Code-Guide.md)
- [`P2PProtocol.md`](../../docs/Specs/P2PProtocol.md)
- [`TrustSystem.md`](../../docs/Specs/TrustSystem.md)
