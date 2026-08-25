# codebox

CLI for managing remote development VMs on Hetzner Cloud or Azure. Spins up a Fedora VM with Go, OpenCode, zsh, and SSH key auth pre-configured via cloud-init.

Boxes join a Tailscale tailnet and are reached over it. The cloud firewall denies inbound SSH from the public internet by default.

Supported on Linux and macOS.

## Prerequisites

- Go 1.25+ (the build pins toolchain go1.26.7, which Go fetches automatically)
- A Hetzner API token (`HCLOUD_TOKEN`) or Azure credentials (`AZURE_SUBSCRIPTION_ID` + `az login`)
- A Tailscale auth key (`TAILSCALE_AUTHKEY`) — use an ephemeral, pre-authorized key
- [mutagen](https://mutagen.io/) 0.12+ installed locally (only for `filesync`)
- [opencode](https://opencode.ai/) installed locally (only for `codebox opencode`)

## Build

```
make codebox
```

## Development

```sh
make check    # lint + race tests + coverage gate (what CI runs)
make test     # fast unit tests
make fmt      # rewrite files with golangci-lint --fix and gofumpt
make cover    # coverage report, enforces the COVER_MIN floor
```

`make check` must pass before a change is committed. The coverage floor in the `Makefile` is a ratchet: raise it as coverage improves, never lower it.

## Quick start

```sh
export HCLOUD_TOKEN=your-token
export TAILSCALE_AUTHKEY=tskey-auth-...

# Create a box and wait for it to be ready
codebox up mybox

# SSH in over the tailnet
codebox ssh mybox

# Or run OpenCode remotely and attach the local TUI
codebox opencode mybox

# Stop the VM, keeping it for later
codebox down mybox

# Delete it permanently
codebox rm mybox
```

## Networking model

Every box joins your tailnet as `codebox-<name>` and is reached by that MagicDNS name. Its cloud firewall permits no inbound SSH at all, so the box has no publicly reachable SSH port.

This removes a class of exposure rather than narrowing it. There is no bootstrap window either: readiness is probed over the tailnet, so no public path is ever opened, not even temporarily.

**Without Tailscale.** `--no-tailscale` provisions a box reachable over its public IP. The firewall is then scoped to your machine's detected public address, or to `--ssh-allow-cidr` if you pass one. It is never opened to the internet implicitly.

**Break-glass.** When the tailnet is unavailable, `codebox firewall` temporarily opens public SSH:

```sh
codebox firewall ls mybox                      # what is currently allowed
codebox firewall allow mybox                   # allow this machine's address
codebox firewall allow mybox 203.0.113.0/24    # allow a specific range
codebox firewall allow mybox --ttl 1h          # auto-revoke after an hour
codebox firewall revoke mybox --all            # close it again
```

Opening a box to the entire internet requires an explicit `--allow-any`. With `--ttl`, codebox stays running and revokes the rule when the time expires or when you press Ctrl-C.

## Commands

### `codebox up <name>`

Create or start a codebox. If the box already exists, it resumes the existing VM.

```sh
codebox up mybox
codebox up mybox --provider azure --azure-vm-size standard_d4ads_v6
codebox up mybox --profile python
codebox up mybox --recreate              # destroy the VM and recreate with fresh cloud-init
codebox up mybox --no-tailscale          # public IP instead of a tailnet
codebox up mybox --wait 10m              # wait up to 10m for SSH
codebox up mybox --wait 0                # skip waiting for SSH
```

| Flag | Default | Description |
|------|---------|-------------|
| `--provider` | `hetzner` | Cloud provider (`hetzner` or `azure`) |
| `--profile` | | Box profile name (see [Profiles](#profiles)) |
| `--recreate` | `false` | Delete and recreate the VM with fresh cloud-init |
| `--no-tailscale` | `false` | Provision without Tailscale; reachable over public IP |
| `--ssh-allow-cidr` | | Source range for SSH when `--no-tailscale` is used |
| `--wait` | `5m` | Wait for SSH after the VM is ready (`0` to disable) |
| `--hetzner-server-type` | `cx33` | Hetzner server type |
| `--hetzner-location` | `hel1` | Hetzner datacenter location |
| `--hetzner-image` | `fedora-43` | Hetzner OS image |
| `--azure-vm-size` | `standard_d2ads_v6` | Azure VM size |
| `--azure-location` | `canadacentral` | Azure region |
| `--azure-subscription-id` | | Overrides `AZURE_SUBSCRIPTION_ID` |

Provider flags are contributed by the providers themselves and are available on every command that needs them.

### `codebox down <name>`

Stop a codebox. Cloud resources and local state are preserved, so `codebox up` can restart it.

### `codebox rm <name>`

Delete a codebox: stop the VM, destroy its cloud resources, and remove local state and SSH keys. Irreversible, and prompts before proceeding.

```sh
codebox rm mybox
codebox rm mybox --yes           # skip the prompt
codebox rm mybox --keep-local    # delete cloud resources, keep local state
```

Remote and local deletion happen together by default. Removing only the local state would leave a running, billed VM with no record of it — unrecoverable on providers that cannot enumerate boxes.

### `codebox ssh <name>`

SSH into a codebox.

```sh
codebox ssh mybox
codebox ssh mybox --wait 10m               # wait up to 10m for SSH to be ready
codebox ssh mybox --manual                 # print the ssh command instead of running it
```

### `codebox opencode <name>`

Attach to the OpenCode server running on a codebox.

The VM runs `opencode serve` as a systemd user service that starts on boot and survives SSH disconnects. This command sets up an SSH tunnel with local port forwarding and runs `opencode attach` locally. Exiting the TUI tears down only the tunnel; the remote server keeps running.

```sh
codebox opencode mybox
codebox opencode mybox --wait 5m                # wait for SSH first
codebox opencode mybox --port 8080              # different local port
codebox opencode mybox --dir /home/dev/project  # set the working directory
codebox opencode mybox -s <session-id>          # reconnect to a session
```

### `codebox ls`

List codeboxes and their last known state.

```sh
codebox ls
codebox ls --refresh    # query each provider for live status
codebox ls --json       # machine-readable output
```

State is read from the local data directory, so it can be stale if a box was changed from the cloud console. `--refresh` queries each provider and persists what it finds.

### `codebox firewall`

Inspect and adjust public SSH access. See [Networking model](#networking-model).

### `codebox filesync`

Manage bidirectional file sync between local and remote paths using [mutagen](https://mutagen.io/).

```sh
codebox filesync start mybox ./src:/home/dev/project/src ./config:/home/dev/project/config
codebox filesync status mybox
codebox filesync pause mybox
codebox filesync resume mybox
codebox filesync ls mybox
codebox filesync stop mybox
```

`start` accepts `--mode` (one of `two-way-safe`, `two-way-resolved`, `one-way-safe`, `one-way-replica`). All path pairs are validated before any session is created: local paths must exist and be directories, and remote paths must be absolute.

### `codebox sync`

Discover codeboxes that already exist in the cloud and adopt them on this machine, reconstructing local state and SSH keys.

```sh
codebox sync
codebox sync --provider azure
```

Only providers that can enumerate a user's boxes support this. Azure does so via resource group tags and Key Vault; Hetzner has no equivalent. Existing local state is never overwritten.

### Global flags

| Flag | Default | Description |
|------|---------|-------------|
| `--data-dir` | `~/.codebox` | Path to the data directory (or set `CODEBOX_DATA_DIR`) |
| `--timeout` | `0` | Abort if the command runs longer than this (`0` = no limit) |
| `-v, --verbose` | `false` | Enable debug logging |
| `--version` | | Print build metadata |

Ctrl-C cancels cleanly, unwinding in-flight work and persisting state. A second Ctrl-C exits immediately. Exit codes: `0` success, `1` failure, `130` interrupted.

### Shell completion

Box names complete on every command that takes one, annotated with each box's status.

```sh
codebox completion zsh > "${fpath[1]}/_codebox"
codebox completion bash > /etc/bash_completion.d/codebox
```

## Profiles

Profiles add extra OS packages to the cloud-init configuration. Create a YAML file at `~/.codebox/profiles/<name>.yaml`:

```yaml
# ~/.codebox/profiles/python.yaml
packages:
  - python3
  - python3-pip
  - python3-devel
```

```sh
codebox up mybox --profile python
```

Parsing is strict: an unknown key is an error rather than being silently ignored, so a typo such as `packagess:` is reported instead of yielding a box missing every tool you asked for.

The profile is persisted in the box state and reused on `--recreate` unless a different `--profile` is passed.

## VM setup

VMs are provisioned with cloud-init on Fedora:

- **User:** `dev` with passwordless sudo and SSH key auth
- **Shell:** zsh with Oh My Zsh and the Aphrodite theme
- **Prompt:** `[codebox:<name>]` prepended to the zsh prompt
- **Go:** installed to `/usr/local/go`
- **OpenCode:** runs as a systemd user service on port 4096 with linger enabled
- **SSH:** port 2222, root login disabled, password auth disabled
- **Firewall:** the cloud firewall denies inbound SSH; in-guest firewalld additionally opens 2222/tcp and removes the default ssh service
- **SELinux:** port 2222 allowed for sshd
- **fail2ban:** enabled, monitoring sshd on port 2222
- **Tailscale:** joins the tailnet as `codebox-<name>`

Profile packages are installed alongside the baseline set. The rendered document is size-checked against the 32 KiB provider limit before any cloud resource is created.

## Data directory

```
~/.codebox/
├── <box>/
│   ├── state.json          # 0600, atomic + fsync writes, schema-versioned
│   └── ssh/
│       ├── id_ed25519      # 0600
│       └── id_ed25519.pub  # 0644
├── profiles/<name>.yaml
├── ssh_config              # 0600, Include-d from ~/.ssh/config
└── .locks/<box>.lock       # advisory locks
```

Box names are restricted to lowercase letters, digits and hyphens, starting and ending with an alphanumeric, up to 55 characters. The name becomes a filesystem path, a cloud resource name, an SSH host alias, and a DNS label, so a single conservative charset is enforced everywhere.

Concurrent operations on a box are serialised with an advisory lock. `codebox up` records a provisioning state before calling the provider, so an interrupted creation still leaves the resource IDs needed to clean up.

The first time codebox modifies `~/.ssh/config` it saves a copy to `~/.ssh/config.codebox-backup`. All config writes are atomic.

## Security notes

- Secrets are typed and cannot be rendered by any formatting verb or log call. The logger additionally redacts attributes whose keys look sensitive.
- SSH private keys are per-box, ed25519, mode 0600, and never leave the machine except to Azure Key Vault, which exists so a box can be adopted from another machine.
- Cloud firewalls deny inbound SSH by default on both providers, and `codebox firewall` merges rather than replaces, so rules codebox did not create are left alone.

**Known gap.** Host key verification is not implemented: the readiness probe,
`codebox ssh`, `codebox opencode` and the generated `ssh_config` all accept any
host key. Inside the tailnet the exposure is small; on the break-glass public
path it is not. Trust-on-first-use pinning is tracked separately.

**Known gap.** `TAILSCALE_AUTHKEY` travels in cloud-init user-data, which Hetzner's metadata service serves unauthenticated to any process on the box, and which both providers return via their read APIs. Use ephemeral, pre-authorized, short-TTL keys.

## License

Apache License 2.0. See [LICENSE](LICENSE).
