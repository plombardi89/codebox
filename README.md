# codebox

Create a Fedora development box on Azure, Hetzner Cloud or your own machine with Podman. Connect over [Tailscale](https://tailscale.com) from any of your devices.

Each box includes [OpenCode](https://opencode.ai), [Herdr](https://herdr.dev), [Paseo](https://paseo.sh) and the GitHub CLI. Setup also installs Go and zsh. Connect as `dev` through Tailscale SSH, with no public SSH port.

## Install

**Linux x86-64:** install the [latest stable release](https://github.com/plombardi89/codebox/releases/latest) in `~/.local/bin`.

These docs follow `main`. To try named providers before the next stable release, use [edge](https://github.com/plombardi89/codebox/releases/tag/edge): replace `releases/latest/download` below with `releases/download/edge`.

```sh
(
  set -eu
  base=https://github.com/plombardi89/codebox/releases/latest/download
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  cd "$dir"
  curl -fsSLO "$base/codebox_linux_amd64.tar.gz"
  curl -fsSLO "$base/checksums.txt"
  sha256sum --check checksums.txt
  tar -xzf codebox_linux_amd64.tar.gz codebox
  install -D -m 0755 codebox "$HOME/.local/bin/codebox"
)
export PATH="$HOME/.local/bin:$PATH"
codebox --version
```

**macOS or source builds:** with Go 1.27+ and Make installed, run `make codebox` from the repository root. The binary is `bin/codebox`.

## Quick start

### Tailscale setup

1. Connect this machine to Tailscale. Make sure `tailscale` and OpenSSH 8.5+ are on your `PATH`.
2. [Set up your tailnet policy and generate a key](docs/TAILSCALE.md). Export the key as `TAILSCALE_AUTHKEY`. Use a fresh, single-use key for each creation or rebuild.

### Providers

Choose one provider, export its environment variable or install Podman, then run the command in that row. Setup takes a few minutes.

| Provider | Setup | Create a box |
|---|---|---|
| Hetzner Cloud (default) | `HCLOUD_TOKEN` | `codebox up mybox` |
| Azure | `AZURE_SUBSCRIPTION_ID` | `codebox up mybox --provider azure` |
| Podman | Rootless Podman | `codebox up mybox --provider podman` |

Hetzner defaults to `cx33` in `hel1`. Azure defaults to `standard_d2ads_v6` in `canadacentral` with a 64 GiB disk. See [provider settings](docs/USAGE.md#provider-settings) to customize a VM.

To follow the Azure CLI's current subscription, run `codebox config provider add work --type azure --azure-subscription-id active`. Use a subscription ID instead of `active` to pin it. Once you [configure named providers](docs/USAGE.md#named-providers), codebox searches only those providers. You can also [choose a tailnet per provider](docs/USAGE.md#named-tailnets).

### Use your box

Run these commands on your local machine. Codebox finds existing cloud boxes using your provider credentials. Manage Podman boxes on the machine that runs them.

```sh
codebox ls                           # list boxes and connection status
codebox ssh mybox                    # open a shell
codebox auth github mybox            # sign in to GitHub on the box
codebox opencode mybox               # attach your local OpenCode client
codebox down mybox                   # stop the box
codebox up mybox                     # start it again
```

Install OpenCode locally for `codebox opencode` and [Mutagen](https://mutagen.io) 0.12+ for [file sync](docs/USAGE.md#file-sync). Agents on the box can use your [GitHub login](docs/USAGE.md#github).

## Before you delete or rebuild

- **Stopping a cloud box can still cost money.** Hetzner bills until deletion. On Azure, `down` stops compute charges, but disk and public IP charges continue.
- **`codebox rm mybox` and `codebox up mybox --recreate` erase box data.** Back up your work first. On Azure, `rm` deletes the entire resource group, including resources you added yourself.
- After deleting a cloud box, [remove its old Tailscale machine](docs/TAILSCALE.md#how-codebox-finds-a-box).

See the [usage guide](docs/USAGE.md) for profiles, provider settings and commands, and the [security guide](docs/SECURITY.md) for access and credentials.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
