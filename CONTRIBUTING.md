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

## Testing a real provider

Run one provider at a time with its usual credentials, [Tailscale setup](README.md#tailscale-setup), OpenSSH and Mutagen. Use a short-lived, reusable `TAILSCALE_AUTHKEY` for this test: the box joins once on creation and again on rebuild. Cloud runs create billable resources.

Optionally set `TAILSCALE_API_KEY` to an API access token that can list and delete devices on the same tailnet. The suite checks access before creating resources. Once it confirms the provider has removed the box, it deletes and verifies only machines matching the run's hostname, box tag and recorded SSH identities, including expired Podman machines. The token stays in the test process.

```sh
make integration PROVIDER=podman
make integration PROVIDER=azure
make integration PROVIDER=hetzner
```

The suite builds `bin/codebox` and uses a random `it-` name and a temporary codebox data directory. It interrupts creation, retries `up`, checks both `ls` formats, connects over SSH, checks OpenCode and Paseo, and syncs a file in both directions. It checks that the SSH identity and a file survive `down` and `up` without a key. Then it rebuilds with a profile that installs `tree` and checks for a new identity and a clean home directory.

The test attempts `rm --wait` even on failure. Cleanup has 30 minutes, followed by a separate two-minute check for leftovers. Azure can still be deleting network resources after the virtual machine is gone. If cleanup is unconfirmed, check the box name in the test output and retry `rm --wait` if needed.

Without an API token, or if setup failed before SSH recorded an identity, remove any leftover test machines from [Tailscale](https://login.tailscale.com/admin/machines) manually. Revoke the test keys when finished. `make test` and `make check` skip live runs.

## Releasing

Push a version tag:

```sh
git tag v0.2.0
git push origin v0.2.0
```

The release workflow runs CI's checks, then [GoReleaser](https://goreleaser.com) builds the release, as `.goreleaser.yaml` says, and publishes it with notes listing the pull requests merged since the last release. A tag such as `v0.2.0-rc.1` makes a pre-release. If the workflow fails, run it again.

The newest push to `main` that passes CI also replaces the `edge` pre-release.

`make snapshot` builds a release locally into `dist/`, without publishing it. `make release-check` validates `.goreleaser.yaml`.
