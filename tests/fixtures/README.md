# Sample projects

Used by the integration tests (`tests/cli.rs`) and for trying the scanner by hand.

- `clean/`: small Python project with no findings. Every rating should be A.
- `suspicious-node/`: npm package with an install hook that collects machine data and
  sends it over the network, a hardcoded password, bugs and code smells. **The code is
  harmless on purpose** (`.example` addresses, nothing is executed by the scanner), but
  it mimics the patterns the rules look for.
- `multi/`: manifests for several stacks (Cargo, NuGet, Go, Maven, RubyGems, Composer,
  PyPI) and a `molosk.toml` with private libraries.
