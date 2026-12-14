# Releasing StateSet Sequencer

The automatic release publishes separate Linux x86-64 archives for
`stateset-sequencer` and the opt-in [development validator](COMMONWARE.md).
The container runs the standard server. Both binaries come from the same
successful CI run. Each archive has its own provenance and checksum in
`SHA256SUMS`. Check both downloads with `sha256sum --check SHA256SUMS` in
the directory containing the archives and checksum file.

CI runs the [Commonware checks](../.github/workflows/commonware.yml)
alongside the standard server checks. The validator build runs a four-voter
smoke test and checks the report against the executable digest before
upload. This archive uses Rust 1.99.0 and the `commonware` feature with
default features disabled. It excludes the optional STARK compliance
commands and PQC support. CI tests the full feature build separately.
To reproduce the validator build locally, run

```sh
CARGO_PROFILE_RELEASE_OPT_LEVEL=2 CARGO_PROFILE_RELEASE_LTO=false \
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.99.0 build --locked \
  --release --no-default-features --features commonware --bin ves-validator
python3 scripts/test_commonware_release_unit.py
```

For a new version, update `Cargo.toml`, `Cargo.lock`, `cli/package.json`,
`cli/package-lock.json`, `sdk/python/pyproject.toml`, both chart versions in
`charts/stateset-sequencer/Chart.yaml`, `docs/openapi.yaml`,
`cli/src/agent/mcp.js` and both version labels in `k8s/deployment.yaml`.
Move the release notes under a matching dated heading in `CHANGELOG.md`.
Merge the reviewed revision through the default branch. Let the release
workflow create the tag. A tag on a different commit prevents publication
of the new revision under that version.

The automatic release job requires a successful CI push run from this
repository's default branch. It checks both archives before creating
an annotated `v<version>` tag when one is absent and publishes
the GitHub release with checksums and provenance. SDK registry publication is
optional and requires a manual `release` workflow dispatch for that existing tag:

- `@stateset/sequencer-sdk` to npm from the protected `npm` environment.
- `stateset-sequencer-sdk` to PyPI from the protected `pypi` environment.

## Optional one-time registry setup

1. Create the GitHub environments `npm` and `pypi`; require reviewer approval
   for both.
2. On PyPI, create a pending trusted publisher for organization `stateset`,
   repository `stateset-sequencer`, workflow `release.yml`, environment
   `pypi`, and project name `stateset-sequencer-sdk`.
3. npm requires the package to exist before trusted publishing can be attached.
   Put a short-lived granular `NPM_TOKEN` in the `npm` environment for the first
   release only. Then configure the package's GitHub Actions trusted publisher
   for `stateset/stateset-sequencer`, workflow `release.yml`, environment
   `npm`, and allow `npm publish`.
4. Remove `NPM_TOKEN` after the first successful release and disallow token
   publishing in npm. Later releases authenticate only with short-lived OIDC
   credentials and automatically carry npm provenance.

Never publish a package locally from an unvalidated working tree.

## Publish or retry SDK packages

When registry publication is desired, configure the registries and manually
run the `release` workflow with the existing `v<version>` tag. If a publication
fails, correct the registry configuration and dispatch the same tag again.
The workflow checks each registry independently,
skips versions that are already present, and publishes only missing packages
from the commit referenced by that tag. It then verifies that both packages
can be resolved from their public registries.

Do not bump or reuse the version merely to recover from a registry outage or
configuration error. Package registry versions are immutable.
