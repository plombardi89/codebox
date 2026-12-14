# codebox

CLI for managing development boxes: Fedora VMs on Hetzner Cloud or Azure, provisioned with cloud-init, or rootless podman containers on your own machine. Every box has Go, OpenCode, [Herdr](https://herdr.dev), [Paseo](https://paseo.sh), the GitHub CLI and zsh set up, for the user `dev`.

Boxes join a Tailscale tailnet and are reached there alone, with Tailscale SSH: nothing reaches a cloud box from the internet, and a podman box has no public address at all.

codebox keeps no record of a box. Labels on the box's own resources say which box each belongs to and what it was created with, and the tailnet says where the box is. So every machine with the same credentials, on the same tailnet, sees the same boxes, with nothing to copy between them, and so does every data directory on a machine.

Supported on Linux and macOS. Releases are built for Linux on x86-64; elsewhere, [build it from source](#build).

## Prerequisites

- Go 1.27+, to [build codebox](#build) rather than [install a release](#install) (the build pins toolchain go1.27.5, which Go fetches automatically)
- For cloud boxes, a Hetzner API token (`HCLOUD_TOKEN`) or Azure credentials (`AZURE_SUBSCRIPTION_ID` + `az login`); for local boxes, rootless [podman](https://podman.io/) (tested with 5.8 under WSL 2, where SELinux is off: on a host enforcing SELinux, podman's documentation says a container running systemd may need the `container_manage_cgroup` boolean) — see [Local boxes](#local-boxes-podman)
- A Tailscale auth key (`TAILSCALE_AUTHKEY`) for creating boxes, which gives them the box tag, `tag:codebox` — see [Tailscale keys](#tailscale-keys)
- This machine connected to the same tailnet, with the `tailscale` command available: codebox reads the tailnet with it to find and reach a box, to check that no machine has a new box's hostname, to list boxes, and to complete box names
- OpenSSH 8.5+ for `codebox ssh`, `codebox opencode` and file sync: codebox's SSH configuration disables `KnownHostsCommand`, which 8.5 added, so that nothing but the tailnet supplies a box's host keys
- [mutagen](https://mutagen.io/) 0.12+ installed locally (only for `filesync`)
- [opencode](https://opencode.ai/) installed locally (only for `codebox opencode`)

## Install

Download the newest release, check it, and install `codebox` in `~/.local/bin`, which should be on your `PATH`. The steps stop at the first that fails:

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
codebox --version
```

To check too that the archive was built by this repository's workflows, add `gh attestation verify codebox_linux_amd64.tar.gz --repo plombardi89/codebox` after `sha256sum`: it needs the GitHub CLI.

Every push to `main` that passes CI is published too, as the `edge` pre-release, which the next one replaces: for it, set `base=https://github.com/plombardi89/codebox/releases/download/edge`. Its version is the next release's, with `-edge.` and the commit it was built from.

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

### Releasing

Pushing a version tag releases it:

```sh
git tag v0.1.0
git push origin v0.1.0
```

The release workflow runs CI's checks on the tag, and then [GoReleaser](https://goreleaser.com), as `.goreleaser.yaml` says, builds the archive and `checksums.txt` into a draft GitHub release, with notes listing the pull requests merged since the previous release. The archive is attested, as the `edge` one is, and only then is the draft published. If the workflow fails, run it again: it replaces the draft. A tag such as `v0.2.0-rc.1` is a pre-release. `make snapshot` builds the same into `dist/` without publishing anything, and `make release-check` validates `.goreleaser.yaml`.

## Quick start

```sh
export HCLOUD_TOKEN=your-token
export TAILSCALE_AUTHKEY=tskey-auth-...

# Create a box and wait for it to be ready
codebox up mybox

# Log its GitHub CLI in to GitHub, in your browser here
codebox auth github mybox

# SSH in over the tailnet
codebox ssh mybox

# Or run OpenCode remotely and attach the local TUI
codebox opencode mybox

# List your boxes, and where each is on the tailnet
codebox ls

# Stop the VM, keeping it for later
codebox down mybox

# Start it again; no auth key is needed for this
codebox up mybox

# Delete it permanently
codebox rm mybox
```

## Networking model

Every box joins your tailnet asking for the hostname `codebox-<name>`, with the box tag its auth key gives it, and nothing reaches it from the internet: a Hetzner box's firewall has no rules, so Hetzner drops everything inbound; an Azure box has no network security group, and its Standard public IP admits nothing inbound without one; a podman box has no public address. A VM's public address is for its own outbound traffic, and its sshd is stopped, disabled and masked: the only SSH server on a box is Tailscale SSH, on the tailnet. There is no bootstrap window either: readiness is probed over the tailnet, so no public path is ever opened, not even temporarily.

codebox finds a box by asking the local Tailscale client which machine is the box's: the one online machine that reports the hostname `codebox-<name>`, carries the box tag — `tag:codebox`, or the tag `CODEBOX_TAILSCALE_TAG` names, if your boxes' auth key gives them another — and has not expired. It connects to that machine's MagicDNS name, or its Tailscale IP on a tailnet without MagicDNS. This matters because the name a box asks for is not always the name it gets: a machine that has gone away keeps its name for a while (indefinitely, unless removed), so a box recreated under the same name typically joins as `codebox-<name>-1`. codebox follows it either way. Two online machines that claim the box are refused rather than guessed between: remove the stale one in the admin console. A machine with the box's hostname but not the tag is reported, and never taken for the box. What that trusts, and what it does not, is in [Security notes](#security-notes).

**Tailscale SSH.** A box runs Tailscale SSH: it answers SSH on port 22 of its tailnet address, and logs a machine in as `dev` by that machine's identity on the tailnet, as your tailnet policy's `ssh` rules allow, with no key (see [Tailscale keys](#tailscale-keys)). So any machine the policy lets in reaches the box, with a plain `ssh dev@codebox-<name>` too, and codebox offers it no key; its own connections to the box are made over IPv4.

**Host keys from the tailnet.** Every machine on a tailnet advertises its SSH host keys there, the keys Tailscale SSH presents, and a box must present one of those its machine advertises: codebox's own probes check the key directly, and ssh, as codebox runs it, checks it against codebox's `known_hosts`, which codebox writes from the tailnet before it runs ssh (see [Data directory](#data-directory)). A machine that advertises none is not connected to. Nothing is pinned, and nothing is trusted on first use.

**Ready once booted.** Tailscale SSH answers as soon as the box joins the tailnet, before it has finished booting, so `up` and `--wait` wait for `systemctl is-system-running --wait` on the box too. On a VM — any box without the file `/etc/codebox/podman`, which a podman box's image has; it is decided on the box, so a box only the tailnet knows of is waited for like any other — they then ask cloud-init how the box's setup went, once it is done — an answer that cannot be read is not taken for a setup that went well — and a setup that failed ends the wait, and fails `up`, naming the steps that failed, once the box's machine is recorded in codebox's `ssh_config`, so that you can look into it; `ssh`, `opencode` and `auth github` connect all the same, with a warning. Otherwise `degraded`, a box with a service that failed to start, counts as ready, with a warning. They then wait, while the wait lasts, for OpenCode and Paseo to answer on their health endpoints — Paseo takes some seconds after the box boots — and warn of one that has not, which may still be starting. A cloud box takes a few minutes to set up — two on Hetzner's smallest, `cx23` — so `up` waits for up to 10 by default.

### Tailscale keys

Use a **tagged, pre-authorized, non-ephemeral, single-use** auth key: the key is only used when a box first joins.

- **Tagged, with the box tag.** codebox takes a machine for a box only if it carries the box tag, `tag:codebox`, or the tag `CODEBOX_TAILSCALE_TAG` names. The tag also disables node-key expiry, which would otherwise drop a long-lived box off the tailnet after 180 days, and lets your tailnet policy grant access to boxes as a group. Boxes are reached with Tailscale SSH, on port 22, which needs an `ssh` rule letting you in as `dev`:

  ```json
  "tagOwners": { "tag:codebox": ["autogroup:admin"] },
  "grants": [{ "src": ["you@example.com"], "dst": ["tag:codebox"], "ip": ["tcp:22"] }],
  "ssh": [{ "action": "accept", "src": ["you@example.com"], "dst": ["tag:codebox"], "users": ["dev"] }]
  ```

  The policy, not a key, decides who logs in to a box: `dev` has passwordless sudo, so whoever an `ssh` rule lets in as `dev` has root on the box. Name yourself, or a group you trust, rather than `autogroup:member`, every user of your tailnet. `tagOwners` decides who may give a machine the tag, with an auth key or otherwise, and so who can make a machine that codebox takes for a box: keep it to people you trust with every box (see [Security notes](#security-notes)). Grant boxes no access to anything else: a box runs code an agent writes, and has no business reaching your machines.

- **Not ephemeral.** Tailscale deletes an ephemeral machine 30–60 minutes after it goes offline. A cloud box stopped with `codebox down` for longer than that comes back logged out of the tailnet, and can then be reached only as [a box that is not on the tailnet](#a-box-that-is-not-on-the-tailnet) is. A local box is joined again by `up`, given `TAILSCALE_AUTHKEY`, with everything on it kept.
- **Pre-authorized**, so a new box does not wait for approval in the admin console.
- **Single-use.** A cloud box's key stays readable on the box (see the known gap in [Security notes](#security-notes)): a reusable one would let whatever reads it add machines to your tailnet with the box tag — machines codebox takes for boxes. A single-use key is spent once the box has joined.

codebox passes the key to `tailscale up` unchanged, without checking its form. A key that is wrong in any way, including an OAuth client secret (`tskey-client-...`), which needs tags codebox does not pass, is only discovered when the box fails to join the tailnet: `codebox up` then reports it unreachable.

codebox does not log a cloud box out of the tailnet when it deletes it, nor its old VM when `up --recreate` replaces it: a VM that outlived a failed delete would then run, and bill, out of sight. The old machine stays in the [admin console](https://login.tailscale.com/admin/machines), offline, keeping its name, until you remove it there — unless it joined with an ephemeral key, which Tailscale removes 30–60 minutes after it goes offline. Until it is removed, `up` refuses to create a box of that name without `--new` (see [`codebox up`](#codebox-up-name)), and a box recreated meanwhile joins as `codebox-<name>-1`, which codebox finds all the same. A podman box that is running is logged out of the tailnet before it is deleted or recreated.

### A box that is not on the tailnet

codebox reaches a box over the tailnet alone. A box that never joined it — its auth key invalid, expired or awaiting approval, say — or that has dropped off it, has other ways in:

- **Hetzner.** Reset the server's root password, with `hcloud server reset-password <name>` or in the Hetzner console, which Hetzner does through the QEMU guest agent codebox installs on every Hetzner VM before it installs Tailscale, so that a failed or stalled tailnet join cannot keep it away; then log in as `root` on the server's web console. `/var/log/cloud-init-output.log` says how the setup went. A machine you join to the tailnet by hand is taken for the box only with its hostname, `codebox-<name>`, the box tag, and Tailscale SSH (`--ssh`). Lock the root password again (`passwd -l root`) once you are done. Or rebuild the box, destroying its disk: `codebox up <name> --recreate`.
- **Azure.** Rebuild the box, destroying its disk: `codebox up <name> --recreate`. The Azure portal's serial console may be a way in — the boot diagnostics it needs are on — but no user on the box has a password to log in with, and this path has not been tried.
- **podman.** `podman exec -it codebox-<name> su - dev`. `up` joins a box that is not on the tailnet again, given `TAILSCALE_AUTHKEY`, with everything on it kept.

## Local boxes (podman)

```sh
codebox up mybox --provider podman
```

A podman box is a rootless container on this machine, with systemd as PID 1: the same Fedora 45, `dev` user, shell, Go, OpenCode, Herdr, Paseo and GitHub CLI as a VM, set up by the same steps. It joins the tailnet as any box does, is reached with [Tailscale SSH](#networking-model) as a cloud box is, and `ssh`, `opencode`, `filesync`, `down`, `up`, `ls` and `rm` work on it as on a VM. It differs in a few ways:

- **An MTU of 1200.** The box runs Tailscale at an MTU of 1200, so that its packets, with WireGuard's overhead, fit a link of 1280 bytes, as WSL 2's is, and IPv6, which needs an MTU of at least 1280, does not work over it: codebox connects to it over IPv4, as to any box. If the box answers but the SSH key exchange stalls, codebox says it is an MTU problem.
- **Only over the tailnet.** It has no public address, and so no firewall. When the tailnet is unavailable, the way in is podman: `podman exec -it codebox-<name> su - dev`.
- **In this machine's podman.** Its container, volumes, network and image are in this machine's podman, as your user runs it, and only that podman sees them: another machine's podman box is not found here, nor stopped, started or deleted from here, and `codebox ls` lists it, if it is on the tailnet, as `elsewhere`. So every command that looks for boxes, `ls` included, first checks that podman runs containers rootless, and on this machine — on macOS, in a podman machine, whose connection must be podman's default — and refuses a rootful podman, whose containers' root is the machine's, a podman service elsewhere, and podman pointed elsewhere by `CONTAINER_HOST` or `CONTAINER_CONNECTION`. Wherever the `podman` command is found, podman is one of the providers codebox asks: one that fails these checks, or cannot answer — a podman machine that is not running, say — is a provider codebox could not search (see [`codebox up`](#codebox-up-name)).
- **Userspace networking.** Tailscale runs in userspace mode, which needs nothing from the host: no `/dev/net/tun`, no added capabilities. In that mode Tailscale hands a connection from the tailnet to whatever listens on that port on the box's loopback interface, OpenCode's 4096 and Paseo's 6767 included; your tailnet policy decides which ports other machines may connect to, so grant only `tcp:22`.
- **Off this machine's networks, and other boxes'.** A rootless container's connections leave through the host, so a box would otherwise reach whatever the host reaches: the host's own services, your LAN and router, and, through the host's own Tailscale, every machine on your tailnet, as the host rather than as the box, with no tailnet policy for boxes applying. So every box runs on a podman network of its own, `codebox-<name>`, in a `/24` of `10.89.128.0/17` that no other podman network has, whose routes send every private, shared (`100.64.0.0/10`, the tailnet's) and link-local range nowhere, and which has no IPv6: a box reaches the internet alone, as a cloud VM does — not even another box, which would share its subnet on a network of both — and a connection to anything local fails after a few seconds. Names are still looked up through podman's DNS, which asks the host's resolver: a box can resolve a local name, but not reach it. The box cannot change its routes: its container is created without `CAP_NET_ADMIN` and `CAP_NET_RAW`, whatever `containers.conf` adds, and checked for them, and for being on its own network alone, before it is started. Tailscale on the box joins the tailnet over the internet; your machine still reaches the box directly when your router sends traffic for your public address back in, and through Tailscale's relays, more slowly, when it does not. A box's network that no longer blocks all of this — another route, another gateway, IPv6 — is refused, with how to have codebox create it again.

A box is a container `codebox-<name>`, with two volumes, `codebox-<name>-home`, the dev user's home, and `codebox-<name>-tailscale`, the box's identity on the tailnet, on its network, `codebox-<name>`, built from an image of its own, tagged `localhost/codebox-<name>:<id>`, where `<id>` is the first 12 hex digits of the image's own ID. Each carries the box's labels, as a cloud box's resources do, and is checked before it is acted on (see [`codebox rm`](#codebox-rm-name)). An image is the box's only with both its labels and such a tag, naming the image's own ID: an image made from the box's — a `podman commit` of its container, or one built `FROM` its image — has its labels but no such tag, and is never touched, and a container made from one has the box's labels too, but is not taken for the box's. `down` stops the container, giving systemd 30 seconds to shut down, and `up` starts it again, back on the tailnet with no auth key. A container that is not on the tailnet — its create stopped before it joined, or Tailscale removed its machine, as it does an ephemeral one's once it has been offline a while — is joined again by `up`, with everything on it kept: `up` then needs `TAILSCALE_AUTHKEY`, as for a create. `up --recreate` removes the container and both volumes, everything in the home directory included, as a VM's disk, and builds it again; `rm` removes the image and the network too. Both log a running box out of the tailnet first, which, for a box that joined with an ephemeral key, frees its name for the next box of the name; any other keeps its machine, and its name, in the admin console until you remove it there, and codebox finds the new box as `codebox-<name>-1` meanwhile. Every container a box is created with is a new machine on the tailnet: a Tailscale volume an earlier container left — removed outside codebox, say — is removed and made afresh, and the home volume kept. A container that does not mount the box's own volumes, at their places — left by a create cut short as podman made a volume in place of one removed meanwhile, or one restored or copied by hand — is not started: `up` says how to remove it before running it again. Nor is a container logged out of the tailnet unless it mounts the box's Tailscale volume. A create cut short before the box's first image was built is finished with the profile its network records.

The image is built from what every box has, then the box's prompt and profile. podman builds the shared part once and reuses it, for every box and every rebuild, while any box's image is on the machine, until Fedora publishes a newer base image, when it is built afresh, with newer packages and tools. The first build takes a minute or more; later ones, seconds. The image a rebuild replaces is removed, by its ID, unless you have given it a tag of your own, as a backup, say: it is then only untagged, and kept. The image has a file, `/etc/codebox/podman`, by which the wait for a box to be ready tells a podman box, which cloud-init never sets up, from a VM.

Interrupting `up` while it builds the image — Ctrl-C, say — ends the step the build is running, and podman, which codebox runs in a process group of its own, out of Ctrl-C's reach, then removes the containers it builds in, as it does when a step fails; a second Ctrl-C leaves podman to finish the build, or fail it, on its own. A build that is killed outright leaves those containers. They are not in podman's own list of containers, but `podman ps --external` lists them, as `<image>-working-container`, and each keeps an image the build made. codebox cannot tell them from those of a build that is running, and leaves them: `rm`, and a rebuild that replaces the box's image, remove the box's own image all the same, and say what is left, which `podman rm --force <id>`, then `podman image prune`, removes. On macOS, where podman builds in its machine, an interrupted build is stopped by ending podman, as it always was.

The auth key is handed to the box on standard input, into a root-only file on tmpfs that `tailscale up` reads and that is then deleted: it is in no image, volume or command line. A box that cannot join the tailnet — the key invalid, expired or awaiting approval, say — fails `up` with Tailscale's reason, and keeps its container: once the key is fixed, `codebox up <name>` joins it again. Nothing else of your environment reaches the box: podman is run with only the variables it reads, and gives the box none of them, not even your proxy settings, which may hold a password; a box reaches the internet directly, as a cloud VM does.

## Commands

### `codebox up <name>`

Create a codebox, or start an existing one.

```sh
codebox up mybox
codebox up mybox --provider azure --azure-vm-size standard_d4ads_v6
codebox up mybox --profile python
codebox up mybox --recreate              # destroy the VM and recreate with fresh cloud-init
codebox up mybox --new                   # create it, though a machine on the tailnet has its hostname
codebox up mybox --wait 10m              # wait up to 10m for SSH
codebox up mybox --wait 0                # skip waiting for SSH
```

**Finding the box.** `up`, `down` and `rm` ask every provider configured on this machine, at once, whether it has the box: Hetzner when `HCLOUD_TOKEN` is set, Azure when a subscription is (`--azure-subscription-id`, or `AZURE_SUBSCRIPTION_ID`), and podman when the `podman` command is found. Each finds a box by the labels on its resources (see [`codebox rm`](#codebox-rm-name)). A box one provider has is that provider's, and `--provider` naming another is refused. A box two providers have is refused: codebox does not guess which is meant, so delete the other in its provider's console. So is a box one provider has while another configured here could not be searched — its credentials expired, say, or its API unreachable — since that one may have a box of the name too, unless `--provider` names the provider that has it. A box an earlier codebox created is refused, as `legacy`: delete it with that release, or in the console (see [MIGRATION](docs/MIGRATION.md)). So is a box that two resources of a kind claim — two servers, say — as a `conflict`.

**Creating a box.** A box no provider has is created with `--provider`, but only once every configured provider has been searched: while one could not be, `up` refuses, since that one may have the box, unless `--provider` is given explicitly and names a provider that could be searched; the box is then created there, with a warning. Should the other provider have a box of the name after all, its machine on the tailnet still refuses the create, as below, if it ever joined. And only once the tailnet shows no machine with the box's hostname, `codebox-<name>`, whatever its tags, online or offline, that has not expired: such a machine is a box of an account this machine has no credentials for, or a deleted box whose machine is still on the tailnet, and `up` refuses, naming it. Remove a deleted box's machine in the [admin console](https://login.tailscale.com/admin/machines); `--new` creates the box all the same. A tailnet that cannot be read refuses every create, `--new` included, since the box's new machine could not be told from another, and so does such a machine that reports no node ID: remove it in the admin console. The check sees only what is on the tailnet: a box of another account that has never joined it goes unseen, and should it join later, two machines claim the box while both are online, and codebox connects to neither. Every create — of a new box, of an incomplete one, or with `--recreate` — waits for a machine other than those that had the box's hostname before it began: none of them is the box's new one.

**Starting an existing box** needs nothing but the provider's credentials: its profile and settings are recorded in its resources' labels. `up` asks the provider to start the box's VM, even one that is running, and then waits for it. `--profile` applies only when a box's VM is created: for a box with a VM it is accepted if it names the profile the box was created with, so a failed `up` can simply be re-run, and refused otherwise; use `--recreate` to change it. The provider's settings — server type, location and image, VM size and region — likewise apply only when a VM is created: a server type, location or image, VM size or region given explicitly is refused when it is not the VM's, with how to rebuild the box with it.

**An incomplete box** — one with resources but no VM, because its create was cut short, or its VM destroyed for a rebuild that was cut short — is finished by `up`, with the profile and settings its labels record, unless flags choose others; it logs which it uses, and where they came from. That needs `TAILSCALE_AUTHKEY`, as any create does, and so does `up` of a box whose VM was deleted outside codebox, which creates a new one.

`--recreate` destroys the VM **and its boot disk** — anything on it that is not saved elsewhere is lost — and builds a new one. Everything the new VM needs is checked before anything is destroyed: the flags, including `--wait`, `TAILSCALE_AUTHKEY`, the profile, whose file must be on this machine (see [Profiles](#profiles)), the rendered cloud-init document, that the tailnet can be read, and what the provider can tell up front — on Hetzner, that the server type, location and image are set and exist, that the type is offered in the location and that the image is built for its architecture, that the box's firewall has no rules and protects nothing else, and that nothing else has a name the box needs; on Azure, that the VM size and region are set, that the box is not being moved to another region or subscription, and that the VM size is one Azure offers the subscription in the box's region, unrestricted (sizes compare whatever their case); on podman, what the create would refuse, a volume of the box's that another container uses, and a network that no longer keeps the box off the networks around it. Then it asks for confirmation; pass `--yes` in scripts. Hetzner and Azure check theirs again once you have confirmed, before the VM is destroyed, in case something changed while you were asked. As the old VM is destroyed, what survives of a cloud box is labeled with the new VM's settings and profile, so that a rebuild cut short once the VM is gone is finished with them; a podman box's network and images keep the labels they were made with, so one cut short is finished with the profile of its newest image, unless `--profile` says otherwise. `--recreate` of a box no provider has creates it, as `up` would.

`up` waits for the box without its lock, so other commands keep working meanwhile: whatever it reaches is checked against the tailnet. Once the box is ready, it records the box's machine in codebox's `ssh_config` and `known_hosts` (see [Data directory](#data-directory)), and prints the box's name, provider, status and host: its address on the tailnet, or `-` with `--wait 0`.

| Flag | Default | Description |
|------|---------|-------------|
| `--provider` | `hetzner` | Provider to create a box with: `hetzner` or `azure`, or `podman` for a [local box](#local-boxes-podman); for an existing box, the one that has it, when another could not be searched |
| `--profile` | | Box profile name (see [Profiles](#profiles)); applies when a VM is created |
| `--recreate` | `false` | Destroy and recreate the VM with fresh cloud-init |
| `--new` | `false` | Create the box even though a machine on the tailnet has its hostname |
| `--yes`, `-y` | `false` | Skip the `--recreate` confirmation |
| `--wait` | `10m` | Wait for the box to be ready once its VM is up (`0` to disable) |
| `--hetzner-server-type` | `cx33` | Hetzner server type; on a rebuild, an explicit value changes it |
| `--hetzner-location` | `hel1` | Hetzner datacenter location; on a rebuild, an explicit value moves the box |
| `--hetzner-image` | `fedora-45` | Hetzner OS image |
| `--azure-vm-size` | `standard_d2ads_v6` | Azure VM size, which must be one Azure offers the subscription in the region, checked before anything is created; on `--recreate`, an explicit value resizes the box |
| `--azure-location` | `canadacentral` | Azure region; fixed once a box exists |
| `--azure-subscription-id` | | The subscription to look for boxes in, and create them in; overrides `AZURE_SUBSCRIPTION_ID` |

Provider flags are contributed by the providers themselves and are available on every command that asks providers for boxes: `up`, `down`, `rm` and `ls`.

### `codebox down <name>`

Stop a codebox. Its resources are kept, so `codebox up` can start it again. On Hetzner the guest is asked to shut down and given two minutes from that request to stop, after which the VM is powered off; on Azure it is deallocated, which ends compute billing; a podman box's container is stopped, its systemd given 30 seconds to shut down. The provider is always asked to stop the VM, even one that is stopped already: an Azure VM shut down from inside the guest is stopped but still allocated, and billed, until it is deallocated. A provider that cannot be reached is an error, never "already stopped". `down` ends the box's file sync sessions too.

`down` finds the box as [`up`](#codebox-up-name) does; `--provider` names the provider whose box to stop, when another could not be searched.

### `codebox rm <name>`

Delete a codebox: its VM, and every resource its provider has of it. Irreversible, and prompts before proceeding, listing what it found.

```sh
codebox rm mybox
codebox rm mybox --yes                 # skip the prompt
codebox rm mybox --provider hetzner    # the Hetzner box, when another provider could not be searched
```

`rm` finds the box as [`up`](#codebox-up-name) does, and deletes what it found, and nothing found since. An Azure box's resource group is deleted, with everything in it at the time: a VM another machine's rebuild of the box made meanwhile goes with it. If the deletion fails partway, what is left is still labeled as the box's: `codebox ls` lists it, `incomplete` once its VM is gone, and `codebox rm <name>` again deletes it. `rm` then removes the box's entry from codebox's `ssh_config`, its host keys from `known_hosts`, and its file sync sessions.

`rm` does not log a cloud box out of the tailnet: a VM that survived a failed delete would then run, and bill, out of sight. If the tailnet still lists a machine with the box's hostname and tag once the box is deleted, `rm` says to remove it in the [admin console](https://login.tailscale.com/admin/machines), unless it is another account's box of the same name; until it is removed, `up` of the name creates a box only with `--new`. A podman box that is running is logged out of the tailnet, with `tailscale logout` in its container, before the container is removed.

codebox only touches resources marked as the box's, the same way on every provider. Everything it creates carries these labels — on Azure, tags, on the box's resource group and what codebox creates in it:

| Label | Value |
|-------|-------|
| `codebox-managed` | `true` |
| `codebox-box` | the box's name |
| `codebox-schema` | `2` |
| `codebox-profile` | the box's profile, if it was created with one |
| `codebox-server-type`, `codebox-location` | Hetzner: what the server is created with |
| `codebox-vm-size` | Azure: the VM's size; its region is its resource group's |

They are a box's only record. Every resource carries the settings, not just the VM, so that a box whose VM is gone, after a rebuild cut short, say, still records them; a rebuild with other settings or another profile relabels what survives of a cloud box as it destroys the VM, keeping any labels that are not codebox's. They are checked:

- **What was found, and nothing else.** A command acts on the resources it found, by their IDs, after checking each is still labeled as the box's, and refuses one that is not. One that is gone since is gone: it is never looked for again, nor something else taken in its place. Only a create looks further, for a resource with a name the box needs — a Hetzner server named `<name>`, or a firewall or SSH key named `codebox-<name>`; a podman container, volume or network of one of the box's names — and refuses one that is not the box's: choose another name, or delete it if it is unused.
- **Legacy.** Resources labeled `codebox-managed=true` and `codebox-box=<name>` with no `codebox-schema` are an earlier codebox's. `up`, `down` and `rm` refuse them, and `ls` lists them as `legacy`: delete them with the earlier release, or in the console (see [MIGRATION](docs/MIGRATION.md)).
- **Conflict.** Two resources of a kind that claim one box — two servers, say, as two machines creating the box at once could leave, or a label copied by hand — are refused, and listed as `conflict`: which is the box's is not for codebox to say. Delete the one that is not the box's in the console.

On each provider:

- **Hetzner.** A box is a server named `<name>`, and a firewall and an SSH key named `codebox-<name>`. The firewall has no rules, and is attached as the server is created. `up` warns if the server's firewalls are not as codebox made them — another firewall applied, the box's own missing, or rules added — and starts it all the same; it checks a server it creates too, which the project may give a firewall of its own, by a label selector, say. A rebuild relabels the box's firewall and SSH key, and keeps any labels on them that are not codebox's. `--recreate`, and finishing an incomplete box, refuse to create a server while the box's firewall has rules or protects something else: fix it in the Hetzner console, and run the command again. `rm` deletes the box's firewall, rules and all, unless it protects something else besides the box's server, which it leaves, saying why. The SSH key is a throwaway, a public key whose private half is never kept, uploaded only so that Hetzner sets no root password on the server, and mails none. An SSH key named `codebox-<name>` that is not labeled for the box is never used, nor deleted.
- **Azure.** A box is a resource group, named afresh for each box, `codebox-<name>-<12 hex digits>`, which holds its VM, named afresh each time it is created, `codebox-<12 hex digits>`, and created only if no VM has the name, so that it never replaces one; and the VM's disk, deleted with the VM, and its network interface, public IP and virtual network, each named `codebox`. A create in the box's existing group — finishing an incomplete box, or a rebuild — refuses, before anything is destroyed, a network interface, public IP or virtual network there that is not tagged as the box's, and updates the box's own, keeping tags on them that are not codebox's. Azure reads tag names whatever their case, and so does codebox. `up` of a box with a VM refuses an `--azure-vm-size` or `--azure-location` that is not the VM's, saying how to rebuild it with them. The VM is given a throwaway public key, which Azure requires, whose private half is never kept. `rm` deletes the group with everything in it, which its prompt says.
- **podman.** See [Local boxes](#local-boxes-podman).

### `codebox ssh <name>`

SSH into a codebox.

```sh
codebox ssh mybox
codebox ssh mybox --wait 10m               # wait up to 10m for SSH to be ready
codebox ssh mybox --manual                 # print the ssh command instead of running it
codebox ssh mybox --user-ssh-config        # through your own ~/.ssh/config, which then includes the box
```

`ssh`, like `opencode`, `auth github` and `filesync start`, needs the tailnet alone, and no provider's credentials: it finds the box's machine there (see [Networking model](#networking-model)), writes the box's entry in codebox's `ssh_config`, and the host keys the tailnet says the machine has in codebox's `known_hosts` (see [Data directory](#data-directory)), and runs

```
ssh -F <data dir>/ssh_config -o HostName=<address> -o UserKnownHostsFile=<data dir>/known_hosts \
    -o GlobalKnownHostsFile=/dev/null -o HostKeyAlias=codebox-<name>.<node> -o StrictHostKeyChecking=yes \
    codebox-<name>.<node>
```

ssh reads codebox's own config file and no other, so neither your `~/.ssh/config` nor the system's `ssh_config` applies, and codebox leaves both alone. `codebox-<name>.<node>` is the alias of the box's machine, where `<node>` is 12 hex digits of a hash of the machine's stable node ID, which a rebuilt box's new machine does not share. The address, and the host keys the machine may present, are on the command line as well as in the entry, and win there: another codebox command may rewrite the box's entry meanwhile, for another machine of the box's, and ssh is kept to this one. ssh checks the host key strictly, against the keys codebox wrote for the machine, and records none itself.

`--user-ssh-config` connects through your own SSH configuration instead. It first adds `Include "<data dir>/ssh_config"` at the top of `~/.ssh/config` if there is none, so that afterward a plain `ssh codebox-<name>` works from anywhere, and then runs ssh without `-F`, to the machine's alias, `codebox-<name>.<node>`. Your settings for every host apply to the box, but every option of its entry is passed on the command line as well, where it wins wherever your configuration sets it: your settings can add to how ssh reaches the box, not change where it connects, as whom, or which host key the box must present. A plain `ssh codebox-<name>` reaches the machine codebox last wrote the box's entry for, in the first included data directory that has one: once the box is rebuilt — from another machine, say — it fails the host key check until a codebox command connects to the box from here again. `--manual` prints the command either way, once it has found the box's machine and written its entry and keys, and with `--user-ssh-config` adds the Include too; a box whose machine is not online on the tailnet fails it, as it fails `codebox ssh`.

### `codebox opencode <name>`

Attach to the OpenCode server running on a codebox.

The VM runs `opencode serve` as a systemd user service that starts on boot and survives SSH disconnects. This command sets up an SSH tunnel with local port forwarding and runs `opencode attach` locally. Exiting the TUI tears down only the tunnel; the remote server keeps running.

The tunnel's ssh reads codebox's own `ssh_config` alone, as `codebox ssh` does, and listens on `127.0.0.1` only, so OpenCode is never exposed to your network. A `--port` that something already listens on is refused before the tunnel starts, rather than risk attaching to whatever holds it.

```sh
codebox opencode mybox
codebox opencode mybox --wait 5m                # wait for SSH first
codebox opencode mybox --port 8080              # a specific local port (default: a free one)
codebox opencode mybox --dir /home/dev/project  # set the working directory
codebox opencode mybox -s <session-id>          # reconnect to a session
```

### `codebox auth github <name>`

Log the GitHub CLI on a box, `gh`, in to GitHub, and set git on the box up to use that login when it pushes over HTTPS. The `auth` group is for logging boxes in to the services their agents use; GitHub is the first.

```sh
codebox auth github mybox                                   # in your browser, here
codebox auth github mybox --with-token < token.txt          # with a token of your own
codebox auth github mybox --with-token                      # asks for the token, without echo
codebox auth github mybox --wait 5m                         # wait for SSH first
```

By default `gh` logs in with GitHub's device flow. codebox runs `gh auth login` on the box, without a terminal, through its own `ssh_config` as `codebox ssh` does, and shows its output as plain text: control sequences from the box are shown as escapes such as `\x1b`, not acted on, so the box cannot rewrite what codebox says or set your clipboard through the terminal. When `gh` prints its one-time code, codebox tries to open `https://github.com/login/device` in your browser here and copies the code to your clipboard (with `wl-copy`, `xclip` or `xsel` on Linux, `pbcopy` on macOS), and names both, so you can go there and enter it yourself if no browser opened. It opens that address and no other, whatever the box prints. Approve, and `gh` on the box receives a token of its own from GitHub, which never passes through your machine. That token has `gh`'s standard scopes, `repo`, `read:org` and `gist`, so it reaches every repository you can. It does not expire, unless `gh` on the box is set to use expiring credentials (`gh config set expiring_credentials enabled`, from `gh` 2.103 on), which `gh` then refreshes itself. To sign a box out, run `gh auth logout` on it: from `gh` 2.106 on, that also revokes the box's token on GitHub. An older `gh` only removes the box's copy, and the token stays valid until you revoke GitHub CLI's access in your GitHub settings, which signs out every `gh`, this machine's included.

`--with-token` logs in with a token of your own instead: a fine-grained personal access token can be limited to the repositories the box works on, with an expiry. The token is read from standard input, or asked for without echo when that is a terminal, and checked with GitHub before anything else: a token GitHub refuses is reported, and nothing is sent to the box. A program that pipes the token in and keeps the pipe open is waited for only until an interrupt or `--timeout`. codebox says whose token it is and, when GitHub gives one, its expiry date, and warns when that is in less than 7 days. It reaches `gh` on the box on ssh's standard input, never on a command line, and is not written anywhere by codebox; the box's output is shown as plain text here too. A token does not renew itself: when it expires, make a new one and run the command again with it.

Either way the login is stored by `gh` on the box, under `~/.config/gh`. It survives `down` and `up`, but not `up --recreate`, which replaces the disk. Anything running on the box as `dev`, every agent included, can use it.

### `codebox ls`

List codeboxes, as they are now, and where each is on the tailnet.

```sh
codebox ls
codebox ls --json       # machine-readable output
```

`ls` asks every provider configured on this machine (see [`codebox up`](#codebox-up-name)) for its boxes, and the tailnet for their machines: there is no record to read, so what it shows is always live. Its columns are each box's name, status, provider and profile; `TAILNET`, whether a machine with the box's hostname and tag is `online` or `offline` on the tailnet, or `-` if none is; and `HOST`, the address of its machine, when exactly one is online, and the box's name is not one two providers each have a box of, which either machine could be.

A box's status is `up` or `down`; `incomplete`, for a box with resources but no VM, which `up` finishes and `rm` deletes; `legacy`, for an earlier codebox's resources, which this one does not act on; `conflict`, for a box that two resources of a kind claim; or, while it changes, its provider's own, such as `starting`. A machine on the tailnet with the box tag and a box's hostname that no provider here has is listed too: as `elsewhere` when every configured provider was searched — a box of an account this machine has no credentials for, another machine's podman box, or a deleted box whose machine was not removed from the tailnet — and otherwise as `on the tailnet`, since a provider that could not be searched may have it.

`ls` warns, on standard error, of each provider that could not be searched, of a tailnet that could not be read (no host is then shown), and of each box directory an earlier codebox left in the data directory, `<data dir>/<name>/` with a `state.json`, which can be removed once its box is deleted (see [MIGRATION](docs/MIGRATION.md)). `--json` prints a list of objects with `name`, `provider`, `status`, `profile`, `tailnet` and `host`, each an empty string where the table shows `-`, and `[]` when there are no boxes.

### `codebox filesync`

Manage bidirectional file sync between local and remote paths using [mutagen](https://mutagen.io/).

```sh
codebox filesync start mybox ./src:/home/dev/project/src ./config:/home/dev/project/config
codebox filesync ls mybox
codebox filesync pause mybox
codebox filesync resume mybox
codebox filesync stop mybox
```

`start` accepts `--mode` (one of `two-way-safe`, `two-way-resolved`, `one-way-safe`, `one-way-replica`). Every path pair is parsed before any session is created, and remote paths must be absolute. A local path that does not exist is reported by mutagen; sessions for the pairs before it will already have been started.

`start` finds the box's machine on the tailnet, as `codebox ssh` does, and writes the box's entry in codebox's `ssh_config` and the machine's host keys in `known_hosts`, which mutagen's ssh checks strictly, before creating sessions. Sessions connect through the machine's own alias, `codebox-<name>.<node>`, so a session that outlives the machine — the box rebuilt, or deleted and created again — reaches no box rather than the new one: stop it, and start file sync again. They are labeled `codebox=true` and `codebox-box=<name>`.

`ls` shows each session and its status, for the named box or, with no name, every session of the data directory's daemon. `status` is another name for it. `ls`, `stop`, `pause` and `resume` ask that daemon alone, and neither a provider nor the tailnet.

**A mutagen daemon of codebox's own.** Every data directory has a mutagen daemon of its own, which only codebox talks to: every mutagen command codebox runs sets `MUTAGEN_DATA_DIRECTORY` to the data directory's `mutagen` directory, and the first one starts the daemon there. So the sessions are not in your own mutagen daemon, and do not appear in a plain `mutagen sync list`; nor do two data directories see each other's sessions. To look at them with mutagen itself:

```sh
MUTAGEN_DATA_DIRECTORY=~/.codebox/mutagen mutagen sync list
```

mutagen runs the system's `ssh` and `scp`, with options of its own, and has no way to give them a config file. So codebox points the daemon, with `MUTAGEN_SSH_PATH`, at an `ssh` and an `scp` of its own, in `mutagen/bin`: tiny scripts that run the real ones, as found on your `PATH`, with `-F <data dir>/ssh_config` — so file sync, too, reaches boxes through their entries there and nothing else — with `StrictHostKeyChecking=yes`, `UserKnownHostsFile=<data dir>/known_hosts` and `GlobalKnownHostsFile=/dev/null`, so that a session whose alias no longer has an entry or host keys there connects to nothing, and with `ServerAliveCountMax=3` ahead of mutagen's own `ServerAliveCountMax=1`. ssh takes the first value it is given, and with mutagen's keepalive every 10 seconds, a connection that was silent for about 20 seconds, as one over Tailscale can be while it falls back to a relay, ended the sync; now it takes about 40. codebox writes the scripts again, before any command that may start the daemon, if they are not as they should be: after the real `ssh` has moved, say.

Once `filesync stop`, `down` or `rm` has ended a box's sessions, codebox stops the daemon if it has none left; `down` and `rm` run no mutagen command at all until file sync has been used from the data directory. Nothing starts the daemon again when your machine restarts: run any `codebox filesync` command, `codebox filesync ls` say, to start it and resume syncing. After upgrading mutagen, stop the daemon — `MUTAGEN_DATA_DIRECTORY=~/.codebox/mutagen mutagen daemon stop` — so that the next command starts the new version, since mutagen refuses a daemon of another version. The daemon's socket is in the data directory, at `mutagen/daemon/daemon.sock`, and a Unix socket's path can have at most 107 bytes on Linux and 103 on macOS: a data directory whose path is too long for it is refused, with a suggestion to choose a shorter one with `--data-dir`.

### Global flags

| Flag | Default | Description |
|------|---------|-------------|
| `--data-dir` | `~/.codebox` | Path to the data directory (or set `CODEBOX_DATA_DIR`) |
| `--timeout` | `0` | Abort if the command runs longer than this (`0` = no limit) |
| `-v, --verbose` | `false` | Enable debug logging |
| `--version` | | Print build metadata |

Ctrl-C, closing the terminal, and SIGTERM cancel cleanly, unwinding in-flight work: a cloud API call, a podman build. A second signal exits immediately. An `up` interrupted while it creates a box can leave it `incomplete`: `up` again finishes it, and `rm` deletes it. Exit codes: `0` success, `1` failure, and `128` plus the signal number when interrupted (`130` for Ctrl-C, `129` for a closed terminal, `143` for SIGTERM). An error that happens after an interrupt — such as failing to stop a podman build — is still printed. Writing to a closed pipe (`codebox ... | head`) fails the command like any other error instead of killing it, so its cleanup still runs.

### Shell completion

Box names complete on every command that takes one, from the tailnet: the machines with the box tag and a box's hostname, each annotated `online` or `offline`. The tailnet is read locally, and quickly, where asking every provider would not be; if it cannot be read, nothing is completed.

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
  - "@development-tools"
```

```sh
codebox up mybox --profile python
```

Parsing is strict: an unknown key is an error rather than being silently ignored, so a typo such as `packagess:` is reported instead of yielding a box missing every tool you asked for. Package names are validated too — letters, digits and `@._+:-`, not starting with `-` — since they are installed by a command run as root. A profile's name has letters, digits, `.`, `_` and `-`, starts and ends with a letter or digit, and has at most 63 characters: it is recorded in a label on every resource of a box created with it.

The profile's name is recorded with the box, not its packages. It is reused on `--recreate`, and when an incomplete box is finished, unless a different `--profile` is passed, and its file must then be on the machine that rebuilds the box: profiles are local files, which codebox copies nowhere. A rebuild checks that it is there before it destroys anything.

## VM setup

VMs run Fedora 45 (Hetzner image `fedora-45`, Azure image `Fedora-Cloud-45-x64`) and are provisioned with cloud-init. What every box has — the `dev` user's shell, prompt and Go, OpenCode, Herdr, Paseo and the GitHub CLI — is defined once, in `internal/boxsetup`, and a [local box](#local-boxes-podman)'s image is built from the same steps.

- **Tailscale:** installed and joined first — on Hetzner, right after the guest agent — as `codebox-<name>`, with retries and a timeout, and with Tailscale SSH. The system's SSH host keys are made before it is installed, so that Tailscale SSH presents them rather than keys of its own. The auth key is written to a root-only file on tmpfs for `tailscale up --auth-key=file:...` and deleted afterward
- **sshd:** stopped, disabled and masked, with its socket: nothing listens for SSH but Tailscale SSH, on the tailnet
- **Network:** codebox sets up no firewall in the guest: the cloud admits nothing inbound, as a Hetzner box's firewall has no rules, and an Azure box has no network security group
- **Packages:** the baseline set is installed after the tailnet join, then the GitHub CLI in a transaction of its own, so that a failure to fetch it cannot cost the base set. Profile packages are installed last, once OpenCode, Herdr and Paseo are set up, so a large profile delays none of them; a profile package that is not available is skipped rather than failing the rest
- **QEMU guest agent:** on Hetzner, installed and enabled first, before Tailscale, in a step of its own: Hetzner resets the root password through it, for the web console, the way in to a box that is not on the tailnet (see [A box that is not on the tailnet](#a-box-that-is-not-on-the-tailnet))
- **User:** `dev` with passwordless sudo and no password, logged in to with Tailscale SSH over the tailnet
- **Shell:** zsh with Oh My Zsh and the Aphrodite theme, with `~/.local/bin` on the PATH of login shells
- **Prompt:** `[codebox:<name>]` prepended to the zsh prompt
- **Go:** installed to `/usr/local/go`, for the box's architecture
- **OpenCode:** runs as a systemd user service, `opencode-serve`, on `127.0.0.1:4096`, enabled for `dev` and started at boot, since `dev` lingers
- **Herdr:** installed to `~/.local/bin`, with its OpenCode integration (see [Herdr and Paseo](#herdr-and-paseo))
- **Paseo:** Node.js from Fedora, the Paseo CLI in `~/.local/bin`, and its daemon as a systemd user service on `127.0.0.1:6767`, enabled as OpenCode's is (see [Herdr and Paseo](#herdr-and-paseo))
- **GitHub CLI:** `gh`, installed but not logged in; see [`codebox auth github`](#codebox-auth-github-name)
- **Upgrades:** a full `dnf upgrade` runs in the background once setup is done. It may restart `tailscaled` early in your first session, which drops the session, and a new kernel takes effect only after you reboot the box yourself

The rendered document is size-checked against the 32 KiB provider limit before any cloud resource is created.

A failed setup step does not stop the ones after it. The steps codebox needs are tracked: the SSH host keys (`ssh-host-keys`), the Tailscale install and join (`tailscale-install`, `tailscale-join`), turning sshd off (`sshd-off`), the base packages (`base-packages`), the guest agent on Hetzner (`guest-agent`), the GitHub CLI (`gh-install`), the OpenCode install and service (`opencode-install`, `opencode-unit`), the Herdr install and its OpenCode integration (`herdr-install`, `herdr-opencode`), Node.js (`paseo-node`), the Paseo install and its service (`paseo-install`, `paseo-unit`), and the lingering of `dev` (`linger`), which keeps both services running. Starting a service succeeds whether or not its daemon then comes up, so OpenCode and Paseo must also answer on their health endpoints, asked 30 times, 2 seconds apart, each time for an answer within 5 seconds (`opencode-service`, `opencode-health`, `paseo-service`, `paseo-health`). If any of them fails, the setup script names the failed steps on its standard error, for example `codebox setup failed: tailscale-join; see /var/log/cloud-init-output.log`, and exits non-zero, so cloud-init finishes with an error. cloud-init itself names only what ran the script — its `scripts_user` module, with `Runparts: 1 failures (runcmd)` — not codebox's steps: those, and the output of every step, are in `/var/log/cloud-init-output.log`. Go, the zsh setup and profile packages are best effort. `up` asks cloud-init once the box has booted, and fails, naming the failed steps (see [Networking model](#networking-model)). On the box:

```sh
sudo cloud-init status --long     # "done", or "error" naming the scripts_user module
sudo cloud-init status --wait     # wait for setup to finish; non-zero if it failed
sudo grep 'codebox setup failed' /var/log/cloud-init-output.log   # the failed steps
```

## Herdr and Paseo

Every box comes with two tools for running several coding agents at once: [Herdr](https://herdr.dev), a terminal multiplexer that tracks which agent is working, blocked or idle, and [Paseo](https://paseo.sh), which runs agents on the box and lets you drive them from its desktop, phone, web and command-line apps. Both connect through your own SSH configuration, so first make a plain `ssh codebox-<name>` work, once (see [`codebox ssh`](#codebox-ssh-name)):

```sh
codebox ssh mybox --user-ssh-config
```

The examples below use the box's short alias, `codebox-mybox`, which follows the box to its current machine whenever a codebox command connects to it from here. The machine's own alias, `codebox-mybox.<node>`, which `codebox ssh mybox --user-ssh-config --manual` prints, names one machine, and stops working once the box is rebuilt. After a rebuild — from another machine, say — run `codebox ssh mybox` once, or any command that connects to the box, before the short alias works again.

**Herdr.** Add the box as a machine in your local Herdr. It finds the Herdr installed on the box and starts its server there, which keeps your agents running when you disconnect:

```sh
herdr machine add codebox-mybox
```

Herdr's OpenCode integration is installed as well, so that Herdr can resume OpenCode sessions after its server restarts. Its plugin does nothing outside a Herdr pane, the box's `opencode serve` included.

**Paseo.** The daemon runs as a systemd user service, `paseo`, that starts on every boot and listens on `127.0.0.1:6767` only: the service sets that address, so a `listen` setting in `~/.paseo/config.json` does not apply. Connect to it over SSH, from the desktop app with **Settings → Add host → Remote SSH**, or from the command line:

```sh
paseo --host ssh://dev@codebox-mybox:22 ls
```

To use the phone app, run `paseo daemon pair` on the box. It turns on Paseo's end-to-end encrypted relay, which the daemon connects out to, so no port needs opening. Paseo's direct Tailscale connection does not work: the daemon listens on the box's loopback interface alone, and your tailnet policy lets you reach a box on port 22 alone.

Paseo runs the agents installed on the box, as `dev`, with their own credentials: OpenCode is installed, and uses the same sign-in as the box's `opencode serve`. npm installs `dev`'s global packages into `~/.local`, so `npm install -g @getpaseo/cli` updates Paseo without sudo (then `systemctl --user restart paseo`), and an agent's CLI installed with npm is on the PATH of both your shell and the daemon.

## Data directory

```
~/.codebox/
├── profiles/<name>.yaml
├── ssh_config              # 0600, every box's SSH options: Host codebox-<name> codebox-<name>.<node>
├── known_hosts             # 0600, the host keys of each box's machine, as the tailnet advertises them
├── mutagen/                # 0700, file sync's own mutagen daemon: its socket, sessions and other data
│   └── bin/                # 0700, the ssh and scp the daemon runs (0700), which read ssh_config alone
└── .locks/                 # advisory locks: ssh_config.lock, mutagen_daemon.lock

~/.cache/codebox/locks/<name>.lock   # each box's lock, which every data directory on the machine shares
```

The data directory holds no box. A box's record is the labels on its resources, and its machine on the tailnet: `ssh_config` and `known_hosts` are a cache of the tailnet, which codebox writes whenever it connects to a box, and which another data directory, or another machine, writes for itself. Deleting them loses nothing the next command to connect to a box does not write again.

Box names are restricted to lowercase letters, digits and hyphens, starting and ending with an alphanumeric, up to 55 characters. The name becomes a cloud resource name and label, an SSH host alias, a DNS label and a lock file's name, so a single conservative charset is enforced everywhere. `profiles`, `ssh` and `mutagen` are reserved.

Each box's entry in `ssh_config` is `Host codebox-<name> codebox-<name>.<node>`, for its machine on the tailnet, `<node>` being 12 hex digits of the SHA-256 of the machine's stable node ID, and holds:

```
HostName <the machine's MagicDNS name, or its Tailscale IP>
Port 22
User dev
PubkeyAuthentication no
AddressFamily inet
IdentitiesOnly yes
UserKnownHostsFile "<data dir>/known_hosts"
GlobalKnownHostsFile /dev/null
HostKeyAlias codebox-<name>.<node>
StrictHostKeyChecking yes
CheckHostIP no
UpdateHostKeys no
ControlMaster no
ControlPath none
```

`known_hosts` holds the keys the box's machine advertises on the tailnet, under `codebox-<name>.<node>`, and nothing of the box's earlier machines: when the box's machine changes, its lines are replaced, so ssh connects to its current machine or to none. The file is codebox's alone: a line it did not write — a wildcard, a hashed host, a `@cert-authority` line, which ssh could match to a box's alias — makes codebox refuse to add keys to it, and so to connect to any box, until you remove that line; `rm` still removes the deleted box's lines, and keeps it. Comments are kept. ssh checks the key strictly, against that file alone, and records nothing in it: neither your `~/.ssh/known_hosts` nor the system's (`GlobalKnownHostsFile /dev/null`) is used for boxes, and connection sharing is off (`ControlMaster no`, `ControlPath none`), since a session over a shared connection makes no host key check of its own. These options are defined once, for the entry and for the command line: ssh as codebox runs it reads that file alone, and is given the host key options on its command line too; file sync's ssh is given the strict check and the `known_hosts` paths; and `codebox ssh --user-ssh-config`, which reads your own configuration, passes every option on the command line, ahead of anything that configuration sets. No key is taken from DNS (`VerifyHostKeyDNS no`), nor from a command (`KnownHostsCommand none`), on the command line, and in the entry, where a plain `ssh codebox-<name>` reads it ahead of your own settings as long as the `Include` comes before them — as `--user-ssh-config` puts it, at the top of `~/.ssh/config`; one you have moved below a `Host *` that sets them lets that win. Both files are written atomically, together, under the `ssh_config` lock, whenever codebox connects to a box — `ssh`, `opencode`, `auth github`, `filesync start`, and `up` once the box is ready — and `rm` removes the box's entry and lines.

A box's lock is per user and machine-wide, in `~/.cache/codebox/locks`, since every data directory on the machine sees the same boxes. `up`, `down` and `rm` take it, and a second such command on the box fails at once rather than queueing; `up` releases it before it waits for the box to be ready. The data directory's `ssh_config` and `known_hosts` are written under a lock of their own, which a command waits for a while. So is the data directory's mutagen daemon: `filesync start` holds its lock while it creates sessions, and the daemon is stopped for having none left only by a command that can take it at once.

There is no lock across machines. A command acts only on the resources it found, never on something found since (see [`codebox rm`](#codebox-rm-name)), so concurrent commands on one box from two machines can fail, or leave the box incomplete, but not delete the wrong thing — but for `rm` of an Azure box, which deletes the box's resource group with whatever is in it at the time, a VM the other machine's rebuild made included.

codebox modifies `~/.ssh/config` only for `codebox ssh --user-ssh-config`, and only to add its Include. The first time it does, it saves a copy to `~/.ssh/config.codebox-backup`. Every data directory may edit that file, so it is read, backed up and written under an advisory lock on `~/.ssh/config.codebox-lock`, beside it. All config writes are atomic, follow symlinks (including dangling ones), and keep the file's owner. Paths into the data directory are written absolute and quoted, so a data directory with spaces works; one whose path contains a control character or something OpenSSH would expand in a config file (`%`, `${`, `*`, `?`, `[`, `"`, `\`) is refused.

This codebox does not act on boxes an earlier one created, nor read the box directories an earlier one kept in the data directory: delete every box with the release that created it before upgrading (see [MIGRATION](docs/MIGRATION.md#before-you-upgrade-delete-every-box)).

## Security notes

- Secrets are typed and cannot be rendered by any formatting verb or log call. The logger additionally redacts attributes whose keys look sensitive.
- Nothing reaches a box from the internet. A Hetzner box's firewall has no rules, and `up` warns if the server's firewalls are no longer as codebox made them; an Azure box has no network security group, which its Standard public IP needs to admit anything inbound; a VM's sshd is masked. A podman box has no public address.
- Who can log in to a box is your tailnet policy's decision: an `ssh` rule that lets a user in as `dev`, who has passwordless sudo, gives them root on the box, with no key (see [Tailscale keys](#tailscale-keys)).
- codebox offers a box no key (`PubkeyAuthentication no`, `IdentitiesOnly yes`), so a box learns none of your public keys. With `--user-ssh-config`, your own settings for every host apply to boxes, `ForwardAgent` included: an agent forwarded to a box can be used by anything running there as `dev`.
- A box's host keys are the ones its machine advertises on the tailnet. Every connection checks them — the readiness probe in `up`, the probes of `ssh --wait`, `opencode --wait` and `auth github --wait`, and ssh as `codebox ssh`, the OpenCode tunnel and file sync run it, and as a plain `ssh codebox-<name>` runs it once `--user-ssh-config` has included codebox's `ssh_config` — and a box presenting another key is refused. That makes sure whatever answers at the machine's address is the machine the tailnet describes. It does not make sure the machine is the box: nothing but its hostname and tag does.

**A box's machine is trusted by its hostname and tag alone.** codebox takes for box `<name>` the one online, unexpired machine on the tailnet with the hostname `codebox-<name>` and the box tag, and records no machine ID anywhere, so nothing else tells a box's machine from another. Anyone who can get a machine the tag — whoever your policy's `tagOwners` lets give it, and whoever holds an auth key that gives it, a reusable key read off a box included (see the known gap below) — can make a machine that codebox takes for a box: one that joins as `codebox-<name>` while the box is offline, or while it does not exist. `codebox ssh`, `opencode`, `auth github` and file sync then connect to it, and whatever you send the box goes to it: what you type, a token passed to `auth github --with-token` — and a device-flow login you approve gives it a GitHub token of yours — and file sync's files, which, in a two-way session, it can also change in your local directories. While the box is online too, two machines claim it, and codebox connects to neither. So keep `tagOwners` to people you trust with every box, give the tag to nothing but boxes, and use single-use keys. Nor is there a first use to trust, or a key that outlives a machine: a rebuilt box's new machine is trusted as soon as the tailnet lists it with the hostname and tag, and its old machine's keys are dropped from codebox's `known_hosts`.

**Known gap.** For a cloud box, `TAILSCALE_AUTHKEY` travels in the cloud-init document. On Hetzner it is user-data, which any process on the box can read, unauthenticated, from Hetzner's metadata service, for as long as the VM exists. On Azure it is custom data, which the VM is given on its first boot alone, on its provisioning media, readable by root, and which the instance metadata service does not serve. cloud-init also keeps a root-only copy under `/var/lib/cloud` on the box — and an agent with `dev`'s sudo can read whatever root can — and the provider's API or console may show the document to anyone with access to the account. Use single-use keys, so a key read from it after the box has joined cannot add another machine to your tailnet: one with the box tag, which codebox would take for a box. A local box is given the key on standard input instead, and keeps no copy. One that joins the tailnet again, though, is given it while whatever has run on it is running, an agent with `dev`'s sudo included, which could read it: join a box again with a single-use key, or one that expires soon.

## License

Apache License 2.0. See [LICENSE](LICENSE).
