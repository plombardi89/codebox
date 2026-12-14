# Contributing

## Building

You need Go 1.27 or later; the build fetches the exact toolchain it pins. To check changes, you also need [golangci-lint](https://golangci-lint.run) 2.15.0, the version the `Makefile` pins.

```sh
make codebox     # builds bin/codebox
```

## Checking changes

```sh
make check       # formatting, lint, spelling, race tests and the coverage floor
make test        # unit tests only, quicker
make fmt         # fix formatting and lint issues that can be fixed automatically
```

`make check` must pass before you commit. CI runs it too, and also builds codebox, checks that `go.mod` is tidy, validates the release configuration and scans for vulnerabilities. The coverage floor, `COVER_MIN` in the `Makefile`, only ever goes up.

The code is laid out as:

- `cmd/codebox`: the binary's entry point.
- `internal/`: everything else. `internal/cli` has the commands, and `internal/provider/{hetzner,azure,podman}` the providers.
- `hack/`: development tools and scratch space.

## Releasing

Push a version tag:

```sh
git tag v0.2.0
git push origin v0.2.0
```

The release workflow runs CI's checks, then [GoReleaser](https://goreleaser.com) builds the release, as `.goreleaser.yaml` says, and publishes it with notes listing the pull requests merged since the last release. A tag such as `v0.2.0-rc.1` makes a pre-release. If the workflow fails, run it again.

The newest push to `main` that passes CI also replaces the `edge` pre-release.

`make snapshot` builds a release locally into `dist/`, without publishing it. `make release-check` validates `.goreleaser.yaml`.
