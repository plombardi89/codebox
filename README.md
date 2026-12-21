# codebox

Create development boxes for coding agents with one command, and reach them from any of your machines over [Tailscale](https://tailscale.com).

A box is a Fedora VM on Hetzner Cloud or Azure, or a rootless podman container on your own machine. Every box comes with [OpenCode](https://opencode.ai), [Herdr](https://herdr.dev), [Paseo](https://paseo.sh), the GitHub CLI, Go and zsh, for the user `dev`.

- **Private.** Boxes are reachable only over your tailnet, with Tailscale SSH. Nothing reaches them from the internet.
- **Use from anywhere.** codebox keeps no local record of a cloud box: any machine with the same provider credentials, on the same tailnet, sees and manages the same boxes. A podman box is managed on the machine that runs it, and reached from anywhere on the tailnet.

## Install

Releases are built for Linux on x86-64:

```sh
(
  set -eu
  base=https://github.com/plombardi89/codebox/releases/latest/download
  cd "$(mktemp -d)"
  curl -fsSLO "$base/codebox_linux_amd64.tar.gz"
  curl -fsSLO "$base/checksums.txt"
  sha256sum --check checksums.txt
  tar -xzf codebox_linux_amd64.tar.gz codebox
  install -D -m 0755 codebox "$HOME/.local/bin/codebox"
)
codebox --version    # ~/.local/bin must be on your PATH
```

On macOS, or to build from source, install Go 1.27+ and run `make codebox`; the binary is `bin/codebox`.

To try the latest build of `main`, use `base=https://github.com/plombardi89/codebox/releases/download/edge`.

## Before you start

You need:

- **Tailscale** running on this machine, with the `tailscale` command available.
- **A Tailscale auth key** for your boxes, and a policy that lets you SSH into them. See [Tailscale setup](#tailscale-setup).
- **Credentials for a provider**: see [Providers](#providers).
- **OpenSSH 8.5 or later.**
- Optionally, [OpenCode](https://opencode.ai) for `codebox opencode`, and [mutagen](https://mutagen.io) 0.12 or later for `codebox filesync`.

### Tailscale setup

Add the box tag and access rules to your [tailnet policy](https://login.tailscale.com/admin/acls), using your own login:

```json
"tagOwners": { "tag:codebox": ["autogroup:admin"] },
"grants": [{ "src": ["you@example.com"], "dst": ["tag:codebox"], "ip": ["tcp:22"] }],
"ssh": [{ "action": "accept", "src": ["you@example.com"], "dst": ["tag:codebox"], "users": ["dev"] }]
```

Then [generate an auth key](https://login.tailscale.com/admin/settings/keys) that is **tagged `tag:codebox`, pre-approved, single-use, and not ephemeral**, and export it as `TAILSCALE_AUTHKEY`. Each box you create, or rebuild with `--recreate`, needs a fresh key; starting a stopped box needs none. codebox can't tell a spent key from a good one until the box tries to join.

[docs/TAILSCALE.md](docs/TAILSCALE.md) explains these settings and how to troubleshoot a box that can't be reached.

## Quick start

```sh
export HCLOUD_TOKEN=...              # your Hetzner Cloud API token
export TAILSCALE_AUTHKEY=tskey-...

codebox up mybox                     # create the box; takes a few minutes
codebox auth github mybox            # log the box in to GitHub, in your browser
codebox opencode mybox               # attach your local OpenCode to the box
codebox ssh mybox                    # or open a shell on it

codebox down mybox                   # stop it
codebox up mybox                     # start it again
codebox rm mybox                     # delete it, and everything on it
```

## Providers

| Provider | Credentials | Default size |
|---|---|---|
| `hetzner` (default) | `HCLOUD_TOKEN` | `cx33` in `hel1` |
| `azure` | `AZURE_SUBSCRIPTION_ID`, and `az login` | `standard_d2ads_v6` in `canadacentral` |
| `podman` | Rootless podman on this machine | — |

Pick a provider when you create a box. After that, codebox finds the box with whichever provider has it.

```sh
codebox up mybox --provider azure --azure-vm-size standard_d4ads_v6
codebox up mybox --provider hetzner --hetzner-server-type cx43 --hetzner-location fsn1
codebox up mybox --provider podman
```

An Azure box runs a Fedora image from the [Fedora project's community gallery](https://docs.fedoraproject.org/en-US/cloud/azure/), on a 64 GiB disk. `--azure-image` picks another image there by its name, such as `Fedora-Cloud-45-Arm64` for an Arm64 VM size. codebox checks that the VM size can run the image before it creates anything.

## Commands

| Command | What it does |
|---|---|
| `codebox up <name>` | Create a box, or start a stopped one |
| `codebox ls` | List your boxes and whether they are online |
| `codebox ssh <name>` | Open a shell on a box |
| `codebox opencode <name>` | Attach your local OpenCode to the OpenCode server on a box |
| `codebox auth github <name>` | Log the box's GitHub CLI in to GitHub |
| `codebox filesync start <name> <local>:<remote>` | Sync local files with a box |
| `codebox down <name>` | Stop a box |
| `codebox rm <name>` | Delete a box and its resources. On Azure, add `--wait` to wait for completion. |

Every command has `--help`. [docs/USAGE.md](docs/USAGE.md) covers each in more detail, along with file sync, Herdr, Paseo and shell completion.

## Profiles

A profile installs extra packages on a box. Create `~/.codebox/profiles/<name>.yaml`:

```yaml
packages:
  - python3
  - python3-pip
  - "@development-tools"
```

and use it when you create the box:

```sh
codebox up mybox --profile python
```

Packages that aren't available are skipped.

## Good to know

- **`--recreate` erases the box.** `codebox up <name> --recreate` rebuilds a box from scratch, including its disk. It asks first.
- **Stopped boxes may still cost money.** Hetzner bills a server until it is deleted. On Azure, `codebox down` deallocates the VM, which stops compute billing, but not for its disk and public IP; a VM shut down from inside is still billed. Use `codebox rm` when you're done.
- **On Azure, `codebox rm` deletes the box's whole resource group**, including anything you added to it yourself.
- **Deleting a cloud box leaves its machine on your tailnet.** Remove it in the [Tailscale admin console](https://login.tailscale.com/admin/machines); `codebox rm` lists the machines it finds with the box's name. Until then, creating a box with the same name needs `--new`.
- **Box names** use lowercase letters, digits and hyphens, up to 55 characters.
- **Local files** live in `~/.codebox`: profiles, and SSH settings codebox writes for your boxes. Use `--data-dir` or `CODEBOX_DATA_DIR` to put them elsewhere.

See [docs/SECURITY.md](docs/SECURITY.md) for what codebox protects, and what it relies on you to set up.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
