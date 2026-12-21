# tendrilmesh-core

Framework-agnostic PHP library for [TendrilMesh](https://github.com/peril-ravine/tendrilmesh-node):
mesh trust and P2P behavior. It contains reputation logic, trust proofs,
gossip protocol types, permission matrices, and passkey verification
helpers.

## Requirements

- PHP 8.3+
- Composer
- PSR-3 logging and PSR-20 clock interfaces

## Installation

Available on GitHub — consume it as a Composer VCS dependency:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/peril-ravine/tendrilmesh-core.git" }
    ],
    "require": {
        "bramblebushlabs/tendrilmesh-core": "dev-dev"
    }
}
```

Laravel integration is optional. A `TendrilMeshServiceProvider` bridge is
available for Laravel 11, 12, and 13.

## Testing

```bash
composer install
composer test
```

The test suite uses Pest/PHPUnit.

## Documentation

Protocol and architecture specs live in the
[tendrilmesh-node](https://github.com/peril-ravine/tendrilmesh-node/tree/dev/docs/Specs)
repository:

- [`P2PProtocol.md`](https://github.com/peril-ravine/tendrilmesh-node/blob/dev/docs/Specs/P2PProtocol.md)
- [`TrustSystem.md`](https://github.com/peril-ravine/tendrilmesh-node/blob/dev/docs/Specs/TrustSystem.md)
- [`MeshRuntime.md`](https://github.com/peril-ravine/tendrilmesh-node/blob/dev/docs/Specs/MeshRuntime.md)
- [`DatabasePortability.md`](https://github.com/peril-ravine/tendrilmesh-node/blob/dev/docs/Specs/DatabasePortability.md)
- [`DigitalCommons.md`](https://github.com/peril-ravine/tendrilmesh-node/blob/dev/docs/Specs/DigitalCommons.md)
