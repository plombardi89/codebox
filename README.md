# codebox

CLI for managing development boxes: Fedora VMs on Hetzner Cloud or Azure, provisioned with cloud-init, or rootless podman containers on your own machine. Every box has Go, OpenCode, [Herdr](https://herdr.dev), [Paseo](https://paseo.sh), the GitHub CLI and zsh set up, for the user `dev`.

Boxes join a Tailscale tailnet and are reached over it. A cloud box's firewall denies inbound SSH from the public internet by default; a podman box has no public address at all.

Supported on Linux and macOS.

## Prerequisites

- Go 1.27+ (the build pins toolchain go1.27.4, which Go fetches automatically)
- For cloud boxes, a Hetzner API token (`HCLOUD_TOKEN`) or Azure credentials (`AZURE_SUBSCRIPTION_ID` + `az login`); for local boxes, rootless [podman](https://podman.io/) (tested with 5.8 under WSL 2, where SELinux is off: on a host enforcing SELinux, podman's documentation says a container running systemd may need the `container_manage_cgroup` boolean) — see [Local boxes](#local-boxes-podman)
- A Tailscale auth key (`TAILSCALE_AUTHKEY`) for creating boxes — see [Tailscale keys](#tailscale-keys)
- This machine connected to the same tailnet, with MagicDNS enabled and the `tailscale` command available (it is how codebox finds its boxes)
- OpenSSH 7.3+ for `codebox ssh`, `codebox opencode` and file sync: 7.3 added the `Include` that `codebox ssh --user-ssh-config` puts in `~/.ssh/config`, and nothing else codebox writes or passes to ssh needs more than 6.8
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

# Log its GitHub CLI in to GitHub, in your browser here
codebox auth github mybox

# SSH in over the tailnet
codebox ssh mybox

# Or run OpenCode remotely and attach the local TUI
codebox opencode mybox

# Stop the VM, keeping it for later
codebox down mybox

# Start it again; no auth key is needed for this
codebox up mybox

# Delete it permanently
codebox rm mybox
```

## Networking model

Every box joins your tailnet asking for the hostname `codebox-<name>`, and its cloud firewall permits no inbound SSH at all, so the box has no publicly reachable SSH port. There is no bootstrap window either: readiness is probed over the tailnet, so no public path is ever opened, not even temporarily.

codebox finds a box by asking the local Tailscale client which online machine reports that hostname, and connects to its MagicDNS name. This matters because the name a box asks for is not always the name it gets: a machine that has gone away keeps its name for a while (indefinitely, unless removed), so a box recreated under the same name typically joins as `codebox-<name>-1`. codebox follows it either way, and records the name it was reached at. Any machine can report the hostname, so what identifies the box is its SSH host key, pinned when it is first reached (see [Security notes](#security-notes)).

**Tailscale SSH.** A tailnet box runs Tailscale SSH: it answers SSH on port 22 of its tailnet address, and logs a machine in as `dev` by that machine's identity on the tailnet, as your tailnet policy's `ssh` rules allow, with no key (see [Tailscale keys](#tailscale-keys)). So any machine the policy lets in reaches the box, with a plain `ssh dev@codebox-<name>` too, and codebox offers it no key; its own connections to the box are made over IPv4. A cloud box created by an earlier codebox is reached with its key, by sshd on port 2222, over the tailnet, until a new VM is made for it: by `up --recreate`, or by `up` when its VM was deleted outside codebox.

**Ready once booted.** Tailscale SSH answers as soon as the box joins the tailnet, before it has finished booting, so `up` and `--wait` wait for `systemctl is-system-running --wait` on the box too. On a VM they then ask cloud-init how the box's setup went, once it is done — an answer that cannot be read is not taken for a setup that went well — and a setup that failed ends the wait, and fails `up`, naming the steps that failed, once the box is recorded and its host key pinned, so that you can look into it; `ssh`, `opencode` and `auth github` connect all the same, with a warning. Otherwise `degraded`, a box with a service that failed to start, counts as ready, with a warning. They then wait, while the wait lasts, for OpenCode and Paseo to answer on their health endpoints — Paseo takes some seconds after the box boots — and warn of one that has not, which may still be starting. A cloud box takes a few minutes to set up — two on Hetzner's smallest, `cx23` — so `up` waits for up to 10 by default.

**Without Tailscale.** `codebox up --no-tailscale` creates a box reachable over its public IP. The firewall is then scoped to your machine's detected public IPv4 address, or to `--ssh-allow-cidr` if you pass one. It is never opened to the internet implicitly: an `--ssh-allow-cidr` that covers an entire address family (`0.0.0.0/0`, `::/0`) asks for confirmation whenever a VM is created with it, as `firewall allow` does; pass `--yes` in scripts. A box keeps the network mode it was created with; `--recreate --no-tailscale` changes it.

**Break-glass.** When the tailnet is unavailable, open public SSH, connect to the public IP, and close it again. A cloud box reached with Tailscale SSH keeps sshd, behind its cloud firewall, on port 2222, which takes the box's key, and `--public` connects there, with it: so the break-glass path works only from the machine that created the box. sshd presents the same host key as Tailscale SSH, so the key pinned over the tailnet is checked there too.

```sh
codebox firewall allow mybox                   # allow this machine's address
codebox ssh mybox --public                     # connect to the public IP
codebox firewall revoke mybox --all            # close it again

codebox firewall ls mybox                      # what codebox currently allows
codebox firewall allow mybox 203.0.113.0/24    # allow a specific range
codebox firewall allow mybox --ttl 1h          # auto-revoke after an hour
```

Opening a box to an entire address family (`0.0.0.0/0`, `::/0`) requires confirmation, and `--allow-any` is the explicit way to ask for it. An IPv4-mapped IPv6 range is treated as the IPv4 range it denotes, so `::ffff:0.0.0.0/96` is `0.0.0.0/0` and needs the same confirmation. With `--ttl`, codebox stays running and revokes the rule when the time expires, when you press Ctrl-C, or when it can no longer write its output (a closed pipe), whichever comes first. A negative `--ttl` is refused; `0`, the default, means no time limit. It only ever revokes a rule it added: if the allow itself fails, the range is revoked at once if, and only if, the allow got as far as sending the rule, which may then have taken effect; a range that was already allowed is left alone. It does not hold the box's lock while it waits, so `firewall revoke` and other commands keep working.

Each `--ttl` grant is recorded with the box, and revoked only while that record is there. Anything that takes the range over removes it, and the waiting command then leaves the range alone, even if it has been granted again: `firewall revoke` of the range (or `--all`), a permanent `firewall allow` of the same range (which says the grant is now permanent), `up --recreate` and `rm --keep-local`. The waiting command reads the box's state every 15 seconds. A box forgotten with `rm --forget` during the wait keeps its cloud resources, rule included, and the command revokes the rule, from the record the grant was made with, if the grant was still recorded when it last read the state; not if it had been taken over before. `firewall ls` shows when each `--ttl` grant expires, and flags one past its expiry, whose command stopped without revoking it.

### Tailscale keys

Use a **tagged, pre-authorized, non-ephemeral** auth key. Single-use is fine: the key is only used when a box first joins.

- **Not ephemeral.** Tailscale deletes an ephemeral machine 30–60 minutes after it goes offline. A cloud box stopped with `codebox down` for longer than that comes back logged out of the tailnet, and since its firewall denies public SSH it cannot be reached except through the break-glass path. A local box is joined again by `up`, given `TAILSCALE_AUTHKEY`, with everything on it kept.
- **Tagged.** A tag (for example `tag:codebox`) disables node-key expiry, which would otherwise drop a long-lived box off the tailnet after 180 days, and lets your tailnet policy grant access to boxes as a group. Boxes are reached with Tailscale SSH, on port 22, which needs an `ssh` rule letting you in as `dev`:

  ```json
  "tagOwners": { "tag:codebox": ["autogroup:admin"] },
  "grants": [{ "src": ["you@example.com"], "dst": ["tag:codebox"], "ip": ["tcp:22"] }],
  "ssh": [{ "action": "accept", "src": ["you@example.com"], "dst": ["tag:codebox"], "users": ["dev"] }]
  ```

  The policy, not the box's key, decides who logs in to a box: `dev` has passwordless sudo, so whoever an `ssh` rule lets in as `dev` has root on the box. Name yourself, or a group you trust, rather than `autogroup:member`, every user of your tailnet. While you have cloud boxes created by an earlier codebox, which are reached with their key on port 2222, add `tcp:2222` to the grant; it lets whoever it names reach sshd on any box, the newer ones' break-glass sshd included, over the tailnet, with the box's key, so drop it once those boxes are rebuilt. Grant boxes no access to anything else: a box runs code an agent writes, and has no business reaching your machines.

- **Pre-authorized**, so a new box does not wait for approval in the admin console.

codebox passes the key to `tailscale up` unchanged, without checking its form. A key that is wrong in any way, including an OAuth client secret (`tskey-client-...`), which needs tags codebox does not pass, is only discovered when the box fails to join the tailnet: `codebox up` then reports it unreachable.

A deleted or recreated box's old machine stays in the [admin console](https://login.tailscale.com/admin/machines), keeping its name, until you remove it there — unless it joined with an ephemeral key, which Tailscale removes once it is logged out, as a local box is when it is deleted or recreated, or 30–60 minutes after it goes offline; codebox finds the replacement regardless, as `codebox-<name>-1` while the old machine keeps the name.

## Local boxes (podman)

```sh
codebox up mybox --provider podman
```

A podman box is a rootless container on this machine, with systemd as PID 1: the same Fedora 45, `dev` user, shell, Go, OpenCode, Herdr, Paseo and GitHub CLI as a VM, set up by the same steps. It joins the tailnet as any box does, is reached with [Tailscale SSH](#networking-model) as a cloud box is, and `ssh`, `opencode`, `filesync`, `down`, `up`, `ls` and `rm` work on it as on a VM. It differs in a few ways:

- **An MTU of 1200.** The box runs Tailscale at an MTU of 1200, so that its packets, with WireGuard's overhead, fit a link of 1280 bytes, as WSL 2's is, and IPv6, which needs an MTU of at least 1280, does not work over it: codebox connects to it over IPv4, as to any box reached with Tailscale SSH. If the box answers but the SSH key exchange stalls, codebox says it is an MTU problem.
- **Only over the tailnet.** It has no public address, and so no firewall: `--no-tailscale`, `--public` and `codebox firewall` are refused. When the tailnet is unavailable, the way in is podman: `podman exec -it codebox-<name> su - dev`.
- **On this machine.** Its container, volumes and image are on the machine that created it, which its state records; elsewhere, every command that would act on them refuses, naming that machine. So every command that acts on a box first checks that podman runs containers rootless, and on this machine — on macOS, in a podman machine, whose connection must be podman's default — and refuses a rootful podman, whose containers' root is the machine's, a podman service elsewhere, and podman pointed elsewhere by `CONTAINER_HOST` or `CONTAINER_CONNECTION`.
- **Userspace networking.** Tailscale runs in userspace mode, which needs nothing from the host: no `/dev/net/tun`, no added capabilities. In that mode Tailscale hands a connection from the tailnet to whatever listens on that port on the box's loopback interface, OpenCode's 4096 and Paseo's 6767 included; your tailnet policy decides which ports other machines may connect to, so grant only `tcp:22`.
- **Off this machine's networks, and other boxes'.** A rootless container's connections leave through the host, so a box would otherwise reach whatever the host reaches: the host's own services, your LAN and router, and, through the host's own Tailscale, every machine on your tailnet, as the host rather than as the box, with no tailnet policy for boxes applying. So every box runs on a podman network of its own, `codebox-<name>`, in a `/24` of `10.89.128.0/17` that no other podman network has, whose routes send every private, shared (`100.64.0.0/10`, the tailnet's) and link-local range nowhere, and which has no IPv6: a box reaches the internet alone, as a cloud VM does — not even another box, which would share its subnet on a network of both — and a connection to anything local fails after a few seconds. Names are still looked up through podman's DNS, which asks the host's resolver: a box can resolve a local name, but not reach it. The box cannot change its routes: its container is created without `CAP_NET_ADMIN` and `CAP_NET_RAW`, whatever `containers.conf` adds, and checked for them, and for being on its own network alone, before it is started. Tailscale on the box joins the tailnet over the internet; your machine still reaches the box directly when your router sends traffic for your public address back in, and through Tailscale's relays, more slowly, when it does not. A box's network that no longer blocks all of this — another route, another gateway, IPv6 — is refused, with how to have codebox create it again.

A box is a container `codebox-<name>`, built from an image of its own, `localhost/codebox-<name>:<keyid>`, with two volumes, `codebox-<name>-home`, the dev user's home, and `codebox-<name>-tailscale`, the box's identity on the tailnet, on its network, `codebox-<name>`. Each carries the box's labels, as a cloud box's resources do, and is checked before it is acted on (see [`codebox rm`](#codebox-rm-name)); a container made from a `podman commit` of the box's has its labels too, but is not taken for it. `down` stops the container, giving systemd 30 seconds to shut down, and `up` starts it again, back on the tailnet with no auth key. A container that is not on the tailnet — its create stopped before it joined, or Tailscale removed its machine, as it does an ephemeral one's once it has been offline a while — is joined again by `up`, with everything on it kept, and its pinned host key: `up` then needs `TAILSCALE_AUTHKEY`, as for a create. `up --recreate` removes the container and both volumes, everything in the home directory included, as a VM's disk, and builds it again; `rm` removes the image and the network too. Both log a running box out of the tailnet first, which, for a box that joined with an ephemeral key, frees its name for the next box of the name; any other keeps its machine, and its name, in the admin console until you remove it there, and codebox finds the new box as `codebox-<name>-1` meanwhile.

The image is built from what every box has, then the box's prompt and profile. podman builds the shared part once and reuses it, for every box and every rebuild, while any box's image is on the machine, until Fedora publishes a newer base image, when it is built afresh, with newer packages and tools. The first build takes a minute or more; later ones, seconds. The image a rebuild replaces is removed, unless you have given it a tag of your own, as a backup, say, which keeps it.

Interrupting `up` while it builds the image — Ctrl-C, say — ends the step the build is running, and podman, which codebox runs in a process group of its own, out of Ctrl-C's reach, then removes the containers it builds in, as it does when a step fails; a second Ctrl-C leaves podman to finish the build, or fail it, on its own. A build that is killed outright leaves those containers. They are not in podman's own list of containers, but `podman ps --external` lists them, as `<image>-working-container`, and each keeps an image the build made. codebox cannot tell them from those of a build that is running, and leaves them: `rm`, and a rebuild that replaces the box's image, remove the box's own image all the same, and say what is left, which `podman rm --force <id>`, then `podman image prune`, removes. On macOS, where podman builds in its machine, an interrupted build is stopped by ending podman, as it always was.

The auth key is handed to the box on standard input, into a root-only file on tmpfs that `tailscale up` reads and that is then deleted: it is in no image, volume or command line. A box that cannot join the tailnet — the key invalid, expired or awaiting approval, say — fails `up` with Tailscale's reason, and keeps its container: once the key is fixed, `codebox up <name>` joins it again. Nothing else of your environment reaches the box: podman is run with only the variables it reads, and gives the box none of them, not even your proxy settings, which may hold a password; a box reaches the internet directly, as a cloud VM does.

## Several machines

The boxes of a data directory can be shared with your other machines through a private git repository: each box's state, the public half of its key pair and its pinned host key, and the profiles. A box's private key never leaves the machine that created it.

```sh
# On the machine with your boxes: publish them, to an empty repository
codebox state init git@github.com:you/codebox-state.git

# On each other machine, with no boxes of its own: join
codebox state init git@github.com:you/codebox-state.git
```

**Upgrade codebox on every machine first.** A codebox that predates sharing takes a shared data directory for an ordinary one, and syncs nothing: it would act on boxes another machine has changed since. This version writes state as `schema_version` 3, which an older codebox refuses.

**The repository.** Keep it private: a box's state holds no credential, but it does hold the IDs and addresses of its cloud resources. codebox runs `git` with your own git setup, without a prompt, since there is no terminal for one: use an SSH URL whose key is in your ssh-agent, or HTTPS with a credential helper. Any URL git takes works, a bare repository on a drive your machines share included. The data directory becomes the repository's work tree, and a `.gitignore` codebox writes keeps everything but the shared files out of it.

`state init` publishes only to an empty repository — one with no branch or tag at all — and joins one only from a data directory with no boxes of its own — not even a box's key — which it lists if there are any. A data directory with a `.gitignore` of its own is refused. A joining machine's profiles are kept, and shared, unless the repository has a different one of the same name. A `state init` that is refused, or fails, leaves the data directory as it was, not shared, and one cut short is started over by the next.

**Every command syncs.** A command first brings the state up to date: it commits whatever an interrupted command left, merges what the repository has, and sends what this machine has that the repository does not. When it is done, however it ended, it commits what it changed, with a message naming the command, and sends it. That takes a round trip to the repository on every command. Completion and `--help` sync nothing. `ssh` sends before it hands over to ssh, `opencode` before it attaches, and `firewall allow --ttl` as soon as its grant is made.

**When the repository cannot be reached.** `ls`, `ssh`, `opencode`, `filesync` and `firewall ls` warn, and go on with this machine's copy of the state. Commands that change a box — `up`, `down`, `rm`, `firewall allow` and `revoke`, `auth github` — refuse: a copy that is behind another machine's could have them create a second VM for a box, or forget one another machine created. With `--offline` they go on with this machine's copy, and what they change is committed here and sent by the next command that reaches the repository. They refuse the same way when what the repository has would change a box another command on this machine is working on: wait for it, or pass `--offline`. `--offline` never gets past state that is not sound, as below, nor past a repository that no longer has the branch. A command cut short while it brought the state up to date leaves it to the next to finish; until one does, every command refuses, since a box's files may be some from before and some from after. A box a command changed meanwhile is not overwritten: its version is set aside, as below.

**A box changed on two machines.** Changes to different boxes merge, and so do the same changes made to a box on both. A box changed differently on two machines — one stopped it while the other, which could not reach the repository, started it, say — is not merged: the version that reached the repository first stays, the other is set aside with it in `.conflicts/`, every file of the box together, and the box is *blocked* on every machine until you choose one. Other boxes go on syncing. No command changes a blocked box, which is checked again once the command holds the box's lock; `ls` marks it `(blocked)`; `ssh`, `opencode` and `filesync start` connect to it as this machine has it, only if its host key is pinned here, and pin none for it. A `firewall allow --ttl` whose box is blocked while it waits revokes its grant all the same.

```sh
codebox state status                       # how the state stands, and each blocked box's versions
codebox state resolve mybox current        # keep the version the box's files hold
codebox state resolve mybox 3f2a9c1b7d04   # or one set aside, by its ID
```

`state status` shows each version's status, VM and cloud resources. `state resolve` shows what it keeps and what it discards, on every machine, and asks first; pass `--yes` in scripts. A discarded version's cloud resources are no longer tracked by codebox: if a VM one recorded still exists, remove it by hand. A profile changed differently on two machines is blocked the same way, and resolved as `profile:<name>`.

**A box deleted on another machine** is removed here by the next command: its files, its private key included, its `ssh_config` entry, and its file sync sessions, and its directory, unless that holds files codebox did not make, which are left. A box deleted and created afresh on another machine, under the same name, since this one last synced, has its `ssh_config` entry and file sync sessions removed too, and its private key, if this machine has one, which pairs with the box that was. `rm --forget` forgets a box on every machine, and says so before it does.

**From a machine other than the one that created it,** a box is used as from that one, except for what takes its private key. A box reached with Tailscale SSH — a tailnet box, unless it was created by an earlier codebox — needs none, but the break-glass path, `--public`, does, as does a box created with `--no-tailscale`. `up` of a box with no VM creates one from another machine only if Tailscale SSH reaches it, and keeps the box's public key. A [podman box](#local-boxes-podman) runs on the machine that created it: other machines reach it over the tailnet with `ssh`, `opencode` and `filesync`, `up`, `down` and `rm` refuse, naming that machine, and `ls --refresh` lists it as recorded.

**What is not shared, nor guarded.** Commands on two machines at once are not kept from changing the same box: one's change is then set aside, and the box blocked, for you to choose. codebox refuses to send or take anything but the shared files: a file it does not share, a link, a file over a megabyte, a box's state naming another box, a public key file holding anything but one key, or anything that looks like a private key, in any commit, whether it is the last one or not; and the repository's own files only as codebox writes them. It checks every commit it takes before it changes a file, and every one of its own before it fetches, and one that would change the repository's own files differently on two machines is refused. If codebox refuses the repository's history, or the repository was rewritten, `state status` says how the state stands; with nothing of this machine's left to send, moving the data directory aside and joining afresh starts over.

## Commands

### `codebox up <name>`

Create a codebox, or start an existing one.

```sh
codebox up mybox
codebox up mybox --provider azure --azure-vm-size standard_d4ads_v6
codebox up mybox --profile python
codebox up mybox --no-tailscale          # public IP instead of a tailnet
codebox up mybox --recreate              # destroy the VM and recreate with fresh cloud-init
codebox up mybox --wait 10m              # wait up to 10m for SSH
codebox up mybox --wait 0                # skip waiting for SSH
```

Starting an existing box needs only the provider's credentials: its network mode, profile, an explicit `--ssh-allow-cidr`, region and size were recorded when it was created, and are reused whenever its VM is rebuilt. `--no-tailscale`, `--ssh-allow-cidr` and `--profile` apply only when a box is created: for an existing box they are accepted if they match what it was created with, so a failed `up` can simply be re-run, and refused otherwise; use `--recreate` to change them.

`--recreate` destroys the VM **and its boot disk** — anything on it that is not saved elsewhere is lost — and builds a new one. Everything the new VM needs is checked before anything is destroyed: the flags, including `--wait`, the box's key pair, and what the provider can tell up front — on Hetzner, that the server type, location and image are set and exist, that the type is offered in the location and that the image is built for its architecture; on Azure, that the VM size and region are set, that the box is not being moved to another region or subscription, and that the VM size is one Azure offers the subscription in the box's region, unrestricted (sizes compare whatever their case); and on both, that the box's firewall is not shared (see [`codebox firewall`](#codebox-firewall)). Then it asks for confirmation; pass `--yes` in scripts. Once the old VM is destroyed, its pinned host key is forgotten, and the new VM's is pinned when it is first reached. If none of the box's recorded cloud resources exist (see [`codebox rm`](#codebox-rm-name)), `--recreate` warns and creates the box afresh.

If a box's VM has been deleted outside codebox, but other resources of the box remain, `up` creates a new one, and only then needs `TAILSCALE_AUTHKEY`. It forgets the old VM's pinned host key too. Starting a stopped box keeps it.

`up` waits for SSH without the box's lock. If another command deletes, stops or rebuilds the box meanwhile, `up` says so and records nothing about the VM that answered: not where it answered, nor its host key. `ssh --wait` and `opencode --wait` fail in that case instead of connecting; run the command again.

| Flag | Default | Description |
|------|---------|-------------|
| `--provider` | `hetzner` | Provider: `hetzner` or `azure`, or `podman` for a [local box](#local-boxes-podman) |
| `--profile` | | Box profile name (see [Profiles](#profiles)); creation only |
| `--recreate` | `false` | Destroy and recreate the VM with fresh cloud-init |
| `--yes`, `-y` | `false` | Skip confirmations: `--recreate`, and SSH open to the entire internet |
| `--no-tailscale` | `false` | Reach the box over its public IP; creation only |
| `--ssh-allow-cidr` | | Source range for SSH with `--no-tailscale`; creation only |
| `--wait` | `10m` | Wait for the box to be ready once its VM is up (`0` to disable) |
| `--hetzner-server-type` | `cx33` | Hetzner server type; on a rebuild, an explicit value changes it |
| `--hetzner-location` | `hel1` | Hetzner datacenter location; on a rebuild, an explicit value moves the box |
| `--hetzner-image` | `fedora-45` | Hetzner OS image |
| `--azure-vm-size` | `standard_d2ads_v6` | Azure VM size, which must be one Azure offers the subscription in the region, checked before anything is created; on `--recreate`, an explicit value resizes the box |
| `--azure-location` | `canadacentral` | Azure region; fixed once a box exists |
| `--azure-subscription-id` | | Overrides `AZURE_SUBSCRIPTION_ID` for new boxes; must match an existing box's subscription |

Provider flags are contributed by the providers themselves and are available on every command that needs them.

### `codebox down <name>`

Stop a codebox. Cloud resources and local state are preserved, so `codebox up` can restart it. On Hetzner the guest is asked to shut down and given two minutes from that request to stop, after which the VM is powered off; on Azure it is deallocated, which ends compute billing; a podman box's container is stopped, its systemd given 30 seconds to shut down. The provider is always asked to stop the VM, even one recorded as stopped: the record can be stale (a box started from the cloud console), and an Azure VM shut down from inside the guest is stopped but still allocated and billed until it is deallocated. A provider that cannot be reached is an error, never "already stopped".

### `codebox rm <name>`

Delete a codebox: stop the VM, destroy its cloud resources, and remove local state and SSH keys. Irreversible, and prompts before proceeding.

```sh
codebox rm mybox
codebox rm mybox --yes           # skip the prompt
codebox rm mybox --keep-local    # delete cloud resources, keep local state
codebox rm mybox --forget        # remove local state only, for a box codebox can no longer manage
```

Remote and local deletion happen together by default. Removing only the local state would leave a running, billed VM with no record of it — unrecoverable on providers that cannot enumerate boxes. If the cloud deletion fails partway, the local state is kept and records what is left, so `rm` can be retried.

`--keep-local` marks the box `deleted` and forgets its pinned host key; `codebox up` creates it again with the same key pair.

`--forget` is the escape hatch for a box whose state is unreadable, whose key pair is lost, whose provider is gone, or whose cloud account no longer exists. It makes no cloud calls: it lists the resources codebox had recorded, so you can find and remove them yourself, asks for confirmation, and removes the local state. It removes the box's directory only if something in it shows it is a box's — its `state.json`, even one that cannot be read, or its key pair, or either half of it — so a directory of the box's name in a mistaken `--data-dir`, a project's `src` say, is refused, and left as it is.

codebox only touches cloud resources marked as the box's, the same way on both providers. Everything it creates carries three labels on Hetzner, or tags on Azure's resource group: `codebox-managed=true`, `codebox-box=<name>` and `codebox-key=<keyid>`, where `<keyid>` identifies the box's key pair. Box names are unique only within a data directory, so it is the key pair that tells a box's resources from those of a box of the same name on another machine. Every command that acts on a box's cloud resources checks them first:

- **The key pair.** Every command that touches the cloud needs the box's public key, which marks its resources as its own, or its private key, from which a missing or unreadable public key is derived; with neither, the command stops before calling the provider and points at `codebox rm <name> --forget`, and the box's cloud resources must then be removed by hand. Creating a VM that is logged in to with the box's key also needs the private key, and one that pairs with the public key the VM will trust; a VM reached with Tailscale SSH, which offers no key, does not.
- **Not the box's.** A recorded resource that is not marked as the box's — another box's that took its name, or one with no marks — is never acted on: every command refuses, `rm` included, and points at `codebox rm <name> --forget` to drop a stale local record.
- **Nothing found.** If none of the resources the box recorded exist, `up`, `down`, `rm` and `firewall` refuse rather than conclude the box was deleted: the usual cause is credentials for another Hetzner project or Azure subscription, and acting on it would create a duplicate VM or forget a running one. Switch the credentials, or deliberately run `codebox up <name> --recreate` to create the box afresh, or `codebox rm <name> --forget` to drop the local record. `ls --refresh` shows such a box as `unknown`.
- **Unrecorded resources.** A resource a forced exit during creation left unrecorded is found by its marks, and recorded, by every command, so `down`, `up`, `firewall` and `rm` act on it.

On Hetzner, `rm` deletes the box's SSH key only if it is labeled for the box. A key already in the project with the same public key, which codebox reuses since Hetzner allows a public key only once per project, is left in place.

### `codebox ssh <name>`

SSH into a codebox.

```sh
codebox ssh mybox
codebox ssh mybox --wait 10m               # wait up to 10m for SSH to be ready
codebox ssh mybox --manual                 # print the ssh command instead of running it
codebox ssh mybox --public                 # connect to the public IP (break-glass)
codebox ssh mybox --user-ssh-config        # through your own ~/.ssh/config, which then includes the box
```

ssh reads codebox's own config file, `ssh_config` in the data directory, and no other: codebox runs `ssh -F ~/.codebox/ssh_config -o HostName=<address> codebox-<name>`, so neither your `~/.ssh/config` nor the system's `ssh_config` applies, and codebox leaves both alone. The box's entry in that file holds everything ssh needs to reach the box: its address, port and user, its key, and its pinned host key (see [Data directory](#data-directory)). codebox points the entry at where it has just found the box before running ssh, and passes the address on the command line as well, where it wins: with `--public`, the public IP, while the entry keeps the box's tailnet address, which file sync goes on using. A box reached with Tailscale SSH is reached at its public IP by sshd, on port 2222, with its key, which its entry, for the tailnet, does not offer: those options are on the command line too.

`--user-ssh-config` connects through your own SSH configuration instead. It first adds `Include "<data dir>/ssh_config"` at the top of `~/.ssh/config` if there is none, so that afterward a plain `ssh codebox-<name>` works from anywhere, and then runs ssh without `-F`, to the box's alias `codebox-<name>.<keyid>`, which no box of the same name in another data directory has. Your settings for every host apply to the box, but every option of its entry is passed on the command line as well, where it wins wherever your configuration sets it: your settings can add to how ssh reaches the box, not change where it connects, as whom, or which host key the box must present, and the box's key is the first ssh offers. If several data directories that each have a box of the same name are included, a plain `ssh codebox-<name>` reaches the first one's. `--manual` prints the command either way, and with `--user-ssh-config` adds the Include too.

ssh checks the box's host key strictly against the one pinned for it, whichever address it connects to, and connects to no box whose key is not pinned. So if none is pinned yet, codebox first reaches the box itself and pins the key it presents, then runs ssh. `--manual` pins the key the same way before printing the command; if the box cannot be reached, it prints the command anyway and says that the key is not pinned yet, which the command needs to connect. See [Security notes](#security-notes).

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
codebox opencode mybox --public                 # tunnel over the public IP (break-glass)
```

### `codebox auth github <name>`

Log the GitHub CLI on a box, `gh`, in to GitHub, and set git on the box up to use that login when it pushes over HTTPS. The `auth` group is for logging boxes in to the services their agents use; GitHub is the first.

```sh
codebox auth github mybox                                   # in your browser, here
codebox auth github mybox --with-token < token.txt          # with a token of your own
codebox auth github mybox --with-token                      # asks for the token, without echo
codebox auth github mybox --wait 5m                         # wait for SSH first
codebox auth github mybox --public                          # over the public IP (break-glass)
```

By default `gh` logs in with GitHub's device flow. codebox runs `gh auth login` on the box, without a terminal, through its own `ssh_config` as `codebox ssh` does, and shows its output as plain text: control sequences from the box are shown as escapes such as `\x1b`, not acted on, so the box cannot rewrite what codebox says or set your clipboard through the terminal. When `gh` prints its one-time code, codebox tries to open `https://github.com/login/device` in your browser here and copies the code to your clipboard (with `wl-copy`, `xclip` or `xsel` on Linux, `pbcopy` on macOS), and names both, so you can go there and enter it yourself if no browser opened. It opens that address and no other, whatever the box prints. Approve, and `gh` on the box receives a token of its own from GitHub, which never passes through your machine. That token has `gh`'s standard scopes, `repo`, `read:org` and `gist`, so it reaches every repository you can. It does not expire, unless `gh` on the box is set to use expiring credentials (`gh config set expiring_credentials enabled`, from `gh` 2.103 on), which `gh` then refreshes itself. To sign a box out, run `gh auth logout` on it: from `gh` 2.106 on, that also revokes the box's token on GitHub. An older `gh` only removes the box's copy, and the token stays valid until you revoke GitHub CLI's access in your GitHub settings, which signs out every `gh`, this machine's included.

`--with-token` logs in with a token of your own instead: a fine-grained personal access token can be limited to the repositories the box works on, with an expiry. The token is read from standard input, or asked for without echo when that is a terminal, and checked with GitHub before anything else: a token GitHub refuses is reported, and nothing is sent to the box. A program that pipes the token in and keeps the pipe open is waited for only until an interrupt or `--timeout`. codebox says whose token it is and, when GitHub gives one, its expiry date, and warns when that is in less than 7 days. It reaches `gh` on the box on ssh's standard input, never on a command line, and is not written anywhere by codebox; the box's output is shown as plain text here too. A token does not renew itself: when it expires, make a new one and run the command again with it.

Either way the login is stored by `gh` on the box, under `~/.config/gh`. It survives `down` and `up`, but not `up --recreate`, which replaces the disk. Anything running on the box as `dev`, every agent included, can use it.

### `codebox ls`

List codeboxes and their last known state.

```sh
codebox ls
codebox ls --refresh    # query each provider for live status
codebox ls --json       # machine-readable output
```

State is read from the local data directory, so it can be stale if a box was changed from the cloud console. `--refresh` queries each provider and persists what it finds; a box another codebox command is working on is shown as `busy` and left alone. A box found as recorded is not saved, and one found changed keeps the time it was last updated, so that machines sharing state do not each record a version of their own. A [blocked](#several-machines) box is not refreshed, nor a podman box on another machine. A box whose provider cannot be reached, whose resources codebox will not act on, or that has no usable key pair, is shown as `unknown`, with a warning that says why.

### `codebox firewall`

Inspect and adjust public SSH access. See [Networking model](#networking-model).

`codebox firewall ls` lists the ranges codebox's own rule, in the firewall it made for the box, allows ("codebox allows public SSH to mybox from: ..."), or says that codebox allows none. If that firewall is not attached to the box, no longer exists, or is shared — attached to something besides the box, or the box goes through another firewall in its place — `ls` says so, and what it means on the provider: a VM with no firewall attached accepts inbound traffic on every port on Hetzner, and none on Azure, whose Standard public IPs admit only what a network security group allows. That is all it checks: rules made outside codebox, and anything else between the box and the internet, are not examined, so it is not a verdict on whether the box is reachable.

`allow` and `revoke` change only codebox's rule. They refuse a shared firewall, on both providers, since changing it would change who can reach something else; so does creating a box's VM, which rewrites codebox's rule to admit what the VM is created with and attaches the firewall to it, as `up --recreate` and `up` of a box whose VM was deleted do, and `up --recreate` refuses before it destroys anything. `allow` attaches the box's firewall if it is not attached, creating one if it is gone; `revoke` changes a detached firewall too, and on Hetzner attaches it, whether or not there was anything to remove, since a server with no firewall attached accepts everything: a `revoke` that cannot attach it fails, and running it again attaches it. The firewall commands need the box to have a VM: without one there is nothing to protect, and they refuse.

- **Hetzner.** codebox's rule is the one described `codebox ssh`. Other rules, even ones for TCP port 2222, are left alone by `allow`, `revoke` and rebuilds, and are not listed. A firewall applied to the server through a label selector counts as shared.
- **Azure.** codebox's rule is the security rule named `allow-ssh` in the box's network security group; other rules are left alone, and not listed. A group also attached to a subnet or another network interface counts as shared.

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

`start` looks up where the box can be reached now, as `codebox ssh` does, pins the box's host key if none is pinned yet, since mutagen's ssh checks it strictly, and points the box's entry in codebox's `ssh_config` there before creating sessions. Sessions connect through the box's own alias, `codebox-<name>.<keyid>`, where `<keyid>` identifies the box's key pair, so a session that outlives its box reaches no box rather than one created since under the same name. They are labeled `codebox=true` and `codebox-box=<name>`.

`ls` shows each session and its status, for the named box or, with no name, for every box in the data directory. `status` is another name for it.

**A mutagen daemon of codebox's own.** Every data directory has a mutagen daemon of its own, which only codebox talks to: every mutagen command codebox runs sets `MUTAGEN_DATA_DIRECTORY` to the data directory's `mutagen` directory, and the first one starts the daemon there. So the sessions are not in your own mutagen daemon, and do not appear in a plain `mutagen sync list`; nor do two data directories that each have a box called `dev` see each other's. To look at them with mutagen itself:

```sh
MUTAGEN_DATA_DIRECTORY=~/.codebox/mutagen mutagen sync list
```

mutagen runs the system's `ssh` and `scp`, with options of its own, and has no way to give them a config file. So codebox points the daemon, with `MUTAGEN_SSH_PATH`, at an `ssh` and an `scp` of its own, in `mutagen/bin`: tiny scripts that run the real ones, as found on your `PATH`, with `-F <data dir>/ssh_config` — so file sync, too, reaches boxes through their entries there and nothing else — and with `ServerAliveCountMax=3` ahead of mutagen's own `ServerAliveCountMax=1`. ssh takes the first value it is given, and with mutagen's keepalive every 10 seconds, a connection that was silent for about 20 seconds, as one over Tailscale can be while it falls back to a relay, ended the sync; now it takes about 40. codebox writes the scripts again, before any command that may start the daemon, if they are not as they should be: after the real `ssh` has moved, say.

Once `filesync stop`, `down` or `rm` has ended a box's sessions, codebox stops the daemon if it has none left; `down` and `rm` run no mutagen command at all until file sync has been used from the data directory. Nothing starts the daemon again when your machine restarts: run any `codebox filesync` command, `codebox filesync ls` say, to start it and resume syncing. After upgrading mutagen, stop the daemon — `MUTAGEN_DATA_DIRECTORY=~/.codebox/mutagen mutagen daemon stop` — so that the next command starts the new version, since mutagen refuses a daemon of another version. The daemon's socket is in the data directory, at `mutagen/daemon/daemon.sock`, and a Unix socket's path can have at most 107 bytes on Linux and 103 on macOS: a data directory whose path is too long for it is refused, with a suggestion to choose a shorter one with `--data-dir`.

### `codebox state`

Share the state of this data directory's boxes with other machines, through a git repository; see [Several machines](#several-machines).

```sh
codebox state init <url>                   # publish to an empty repository, or join one
codebox state status                       # how the shared state stands, and what is blocked
codebox state resolve <box> <version>      # unblock a box, keeping one version: current, or an ID
codebox state resolve profile:<name> <version>
```

`status` changes nothing: it fetches, and says how this machine's state compares with the repository's, or that the repository cannot be reached, and how it compared when it last could.

### Global flags

| Flag | Default | Description |
|------|---------|-------------|
| `--data-dir` | `~/.codebox` | Path to the data directory (or set `CODEBOX_DATA_DIR`) |
| `--offline` | `false` | With [shared state](#several-machines), go on with this machine's copy when the repository cannot be reached |
| `--timeout` | `0` | Abort if the command runs longer than this (`0` = no limit) |
| `-v, --verbose` | `false` | Enable debug logging |
| `--version` | | Print build metadata |

Ctrl-C, closing the terminal, and SIGTERM cancel cleanly, unwinding in-flight work and persisting state. A second signal exits immediately. Exit codes: `0` success, `1` failure, and `128` plus the signal number when interrupted (`130` for Ctrl-C, `129` for a closed terminal, `143` for SIGTERM). That holds even when the interrupt is the expected way to end a command: Ctrl-C during a `firewall allow --ttl` wait revokes the rule and then exits `130`, with nothing printed if the revoke succeeded. An error that happens after an interrupt — such as failing to revoke a temporary firewall rule — is still printed. Writing to a closed pipe (`codebox ... | head`) fails the command like any other error instead of killing it, so its cleanup still runs.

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
  - "@development-tools"
```

```sh
codebox up mybox --profile python
```

A profile's name is made of letters, digits, `.`, `_` and `-`, starting with a letter or digit. Parsing is strict: an unknown key is an error rather than being silently ignored, so a typo such as `packagess:` is reported instead of yielding a box missing every tool you asked for. Package names are validated too — letters, digits and `@._+:-`, not starting with `-` — since they are installed by a command run as root.

The profile is recorded with the box and reused on `--recreate` unless a different `--profile` is passed.

## VM setup

VMs run Fedora 45 (Hetzner image `fedora-45`, Azure image `Fedora-Cloud-45-x64`) and are provisioned with cloud-init. What every box has — the `dev` user's shell, prompt and Go, OpenCode, Herdr, Paseo and the GitHub CLI — is defined once, in `internal/boxsetup`, and a [local box](#local-boxes-podman)'s image is built from the same steps; it has none of the SSH, firewall, SELinux and fail2ban setup, which guard a public address it does not have.

- **Tailscale:** installed and joined first, as `codebox-<name>`, with retries and a timeout, and with Tailscale SSH. The system's SSH host keys are made before it is installed, so that Tailscale SSH presents them, as sshd does, rather than keys of its own. The auth key is written to a root-only file on tmpfs for `tailscale up --auth-key=file:...` and deleted afterward
- **Packages:** the baseline set is installed after the tailnet join, then the GitHub CLI in a transaction of its own, so that a failure to fetch it cannot hold up the SSH setup. Profile packages are installed last, once SSH, OpenCode, Herdr and Paseo are set up, so a large profile delays none of them; a profile package that is not available is skipped rather than failing the rest
- **User:** `dev` with passwordless sudo, logged in to with Tailscale SSH over the tailnet, and with the box's key by sshd
- **Shell:** zsh with Oh My Zsh and the Aphrodite theme, with `~/.local/bin` on the PATH of login shells
- **Prompt:** `[codebox:<name>]` prepended to the zsh prompt
- **Go:** installed to `/usr/local/go`, for the box's architecture
- **OpenCode:** runs as a systemd user service, `opencode-serve`, on `127.0.0.1:4096`, enabled for `dev` and started at boot, since `dev` lingers
- **Herdr:** installed to `~/.local/bin`, with its OpenCode integration (see [Herdr and Paseo](#herdr-and-paseo))
- **Paseo:** Node.js from Fedora, the Paseo CLI in `~/.local/bin`, and its daemon as a systemd user service on `127.0.0.1:6767`, enabled as OpenCode's is (see [Herdr and Paseo](#herdr-and-paseo))
- **GitHub CLI:** `gh`, installed but not logged in; see [`codebox auth github`](#codebox-auth-github-name)
- **sshd:** port 2222, root login disabled, password auth disabled: the break-glass path of a tailnet box, and the way in to a `--no-tailscale` one
- **Firewall:** the cloud firewall denies inbound SSH; in-guest firewalld additionally opens 2222/tcp and removes the default ssh service
- **SELinux:** port 2222 allowed for sshd
- **fail2ban:** enabled, monitoring sshd on port 2222
- **Upgrades:** a full `dnf upgrade` runs in the background once setup is done. It may restart `sshd` or `tailscaled` early in your first session, and a new kernel takes effect only after you reboot the box yourself

The rendered document is size-checked against the 32 KiB provider limit before any cloud resource is created.

A failed setup step does not stop the ones after it: the SSH setup on port 2222 still happens if the tailnet join fails. The steps codebox needs are tracked: the SSH host keys, the Tailscale install and join, the base packages and the GitHub CLI, the firewalld, SELinux, sshd and fail2ban setup, the OpenCode install and service, the Herdr install and its OpenCode integration, Node.js, the Paseo install and its service, and the lingering of `dev`, which keeps both services running. Starting a service succeeds whether or not its daemon then comes up, so OpenCode and Paseo must also answer on their health endpoints within a minute. If any of them fails, the setup script names the failed steps on its standard error, for example `codebox setup failed: tailscale-join; see /var/log/cloud-init-output.log`, and exits non-zero, so cloud-init finishes with an error. cloud-init itself names only what ran the script — its `scripts_user` module, with `Runparts: 1 failures (runcmd)` — not codebox's steps: those, and the output of every step, are in `/var/log/cloud-init-output.log`. Go, the zsh setup and profile packages are best effort. `up` asks cloud-init once the box has booted, and fails, naming the failed steps (see [Networking model](#networking-model)). On the box:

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

The examples below use the box's short alias, `codebox-mybox`. If more than one data directory included in `~/.ssh/config` has a box named `mybox`, that alias reaches the first one's: use the box's own alias instead, `codebox-mybox.<keyid>`, which `codebox ssh mybox --user-ssh-config --manual` prints.

**Herdr.** Add the box as a machine in your local Herdr. It finds the Herdr installed on the box and starts its server there, which keeps your agents running when you disconnect:

```sh
herdr machine add codebox-mybox
```

Herdr's OpenCode integration is installed as well, so that Herdr can resume OpenCode sessions after its server restarts. Its plugin does nothing outside a Herdr pane, the box's `opencode serve` included.

**Paseo.** The daemon runs as a systemd user service, `paseo`, that starts on every boot and listens on `127.0.0.1:6767` only: the service sets that address, so a `listen` setting in `~/.paseo/config.json` does not apply. Connect to it over SSH, from the desktop app with **Settings → Add host → Remote SSH**, or from the command line:

```sh
paseo --host ssh://dev@codebox-mybox:22 ls     # :2222 for a cloud box created by an earlier codebox
```

To use the phone app, run `paseo daemon pair` on the box. It turns on Paseo's end-to-end encrypted relay, which the daemon connects out to, so no port needs opening. Paseo's direct Tailscale connection does not work: the box's firewall admits SSH alone.

Paseo runs the agents installed on the box, as `dev`, with their own credentials: OpenCode is installed, and uses the same sign-in as the box's `opencode serve`. npm installs `dev`'s global packages into `~/.local`, so `npm install -g @getpaseo/cli` updates Paseo without sudo (then `systemctl --user restart paseo`), and an agent's CLI installed with npm is on the PATH of both your shell and the daemon.

**Boxes created earlier.** cloud-init runs only when a box is created, so a box made before Herdr and Paseo were added gets them from `up --recreate`, which also replaces its disk, or by hand, on the box:

```sh
sudo dnf install -y gh nodejs npm
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
curl -fsSL https://herdr.dev/install.sh | sh
mkdir -p ~/.config/opencode && ~/.local/bin/herdr integration install opencode
npm config set prefix ~/.local && npm install -g @getpaseo/cli
mkdir -p ~/.config/systemd/user && cat > ~/.config/systemd/user/paseo.service <<'EOF'
[Unit]
Description=Paseo daemon
After=network-online.target

[Service]
Environment=PATH=/home/dev/.local/bin:/home/dev/.opencode/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin
Environment=PASEO_LISTEN=127.0.0.1:6767
ExecStart=/home/dev/.local/bin/paseo daemon run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload && systemctl --user enable --now paseo.service
```

## Data directory

```
~/.codebox/
├── <box>/
│   ├── state.json          # 0600, atomic + fsync writes, schema-versioned
│   └── ssh/
│       ├── id_ed25519      # 0600
│       ├── id_ed25519.pub  # 0644
│       └── known_hosts     # 0600, the box's pinned SSH host key, as codebox-<name>
├── profiles/<name>.yaml
├── ssh_config              # 0600, every box's SSH options: Host codebox-<name> codebox-<name>.<keyid>
├── mutagen/                # 0700, file sync's own mutagen daemon: its socket, sessions and other data
│   └── bin/                # 0700, the ssh and scp the daemon runs (0700), which read ssh_config alone
├── .locks/                 # advisory locks: <box>.lock, ssh_config.lock, mutagen_daemon.lock, state_sync.lock
│
│   # With shared state (see Several machines):
├── .git/                   # the repository: state.json, id_ed25519.pub, known_hosts and profiles alone
├── .gitignore              # written by codebox: everything but the shared files is ignored
├── .codebox-state          # marks the state as shared, and on which branch
└── .conflicts/             # 0600 each: the versions set aside of what is blocked
```

Box names are restricted to lowercase letters, digits and hyphens, starting and ending with an alphanumeric, up to 55 characters. The name becomes a filesystem path, a cloud resource name, an SSH host alias, and a DNS label, so a single conservative charset is enforced everywhere. `profiles`, `ssh` and `mutagen` are taken by the data directory itself.

A box's `state.json` must record the name of the directory it is in. One that names another box — a box directory copied under a new name, say — is refused, since commands on one box would otherwise act on the other's keys and state; `codebox rm <name> --forget` removes it.

Concurrent operations on a box are rejected with an advisory lock: a second command fails at once rather than queueing. `codebox up` records each cloud resource's ID as soon as the resource exists, and saves it in the box's state before it creates anything more — on Azure, the subscription and resource group before the group is created — so an interrupted or failed creation, even one killed outright (`SIGKILL`), leaves on disk what `codebox rm` needs to find what was made, in the account it was made in. It waits for SSH without the lock, so other commands keep working meanwhile, and then pins the box's host key, records where it reached the box, and updates its SSH alias, only if the box is still the VM it brought up: not if it was deleted, stopped or rebuilt during the wait. `ssh --wait` and `opencode --wait` pin the key the same way; without `--wait`, `ssh`, `opencode` and `filesync start` reach a box whose key is not pinned once, without the lock, and pin the key under it. Then they point the box's `ssh_config` entry at where they found it, under the lock, which they wait a while for, and only if the box is still the VM they found. Edits to the shared `ssh_config` take a lock of their own. So does the data directory's mutagen daemon: `filesync start` holds it while it creates sessions, and the daemon is stopped for having none left only by a command that can take it at once.

A box's `known_hosts` file is its own, and codebox, under the box's lock, is the only writer. ssh reads it through `UserKnownHostsFile` and `HostKeyAlias codebox-<name>`, with `StrictHostKeyChecking yes`, `CheckHostIP no` and `UpdateHostKeys no`, so it connects to no box whose key is not pinned, and records nothing there itself. Nothing else vouches for a box: neither your `~/.ssh/known_hosts` nor the system's (`GlobalKnownHostsFile /dev/null`) is used for boxes, and connection sharing is off (`ControlMaster no`, `ControlPath none`), since a session over a shared connection makes no host key check of its own. These options are in the box's `ssh_config` entry, and are defined once, for it and for the command line: ssh as codebox runs it, file sync's included, reads that file alone, and `codebox ssh --user-ssh-config`, which reads your own configuration, passes them on the command line as well, ahead of anything that configuration sets.

codebox modifies `~/.ssh/config` only for `codebox ssh --user-ssh-config`, and only to add its Include. The first time it does, it saves a copy to `~/.ssh/config.codebox-backup`. Every data directory may edit that file, so it is read, backed up and written under an advisory lock on `~/.ssh/config.codebox-lock`, beside it. All config writes are atomic, follow symlinks (including dangling ones), and keep the file's owner. Paths into the data directory are written absolute and quoted, so a data directory with spaces works; one whose path contains a control character or something OpenSSH would expand in a config file (`%`, `${`, `*`, `?`, `[`, `"`, `\`) is refused.

Do not run an older codebox against a data directory used by this one: older versions cannot read the current state format and may lose recorded resource IDs. Nor does this version read the state the previous release wrote; delete boxes created by it with that release before upgrading (see [MIGRATION](docs/MIGRATION.md#before-you-upgrade-retire-existing-boxes)).

## Security notes

- Secrets are typed and cannot be rendered by any formatting verb or log call. The logger additionally redacts attributes whose keys look sensitive.
- SSH private keys are per-box, ed25519, mode 0600, and never leave the machine that created the box: [shared state](#several-machines) carries the public key alone, and codebox refuses to send anything that looks like a private key. An Azure box created while codebox kept a copy in a Key Vault of the box's own still has it there, in its resource group, until `codebox rm` deletes the group.
- Cloud firewalls deny inbound SSH by default on both providers, and `codebox firewall` merges rather than replaces, so rules codebox did not create are left alone.
- codebox connects with `IdentitiesOnly`, offering only the box's key rather than every key in your agent; to a box reached with Tailscale SSH, it offers none, but on the break-glass path.
- Who can log in to a box reached with Tailscale SSH is your tailnet policy's decision: an `ssh` rule that lets a user in as `dev`, who has passwordless sudo, gives them root on the box, with no key (see [Tailscale keys](#tailscale-keys)). The box's key guards only sshd, on the break-glass path.
- A box's SSH host key is pinned by codebox the first time it reaches the box, in the box's own `known_hosts` file, under the alias `codebox-<name>` rather than an address: tailnet names and IPs change, and `--public` connects to the public IP. From then on every connection checks it — the readiness probe in `up`, the probes of `ssh --wait` and `opencode --wait`, and ssh as `codebox ssh`, the OpenCode tunnel and file sync run it, and as a plain `ssh codebox-<name>` runs it once `--user-ssh-config` has included codebox's `ssh_config` — and a box presenting a different key is refused. ssh checks the key strictly and pins none itself: codebox pins it before running ssh, so a plain `ssh codebox-<name>` before then fails with `Host key verification failed`. `codebox ssh <name>` or `codebox up <name>` pins it.

**Host keys are trusted on first use.** The first connection to a box is not verified: whatever answers then is pinned. For a tailnet box, that first connection relies on the tailnet. codebox connects to whichever online machine on the tailnet reports the box's hostname, so until a key is pinned, a member of your tailnet could stand in for a box that is offline; once one is, it cannot. For a box created with `--no-tailscale`, the first connection crosses the internet. `codebox up` reaches a new box as soon as it is ready, which keeps the window short; with `--wait 0` the key is pinned by the first `codebox ssh`, `codebox opencode` or file sync instead.

The pinned key is forgotten whenever the box gets a new VM: `up --recreate` once the old VM is destroyed, `up` when it creates a VM that was deleted outside codebox, and `rm --keep-local`. Stopping and starting a box keeps it.

If a box presents a different key, codebox stops with an error naming the box and its `known_hosts` file, and ssh with `REMOTE HOST IDENTIFICATION HAS CHANGED`. Either the box's VM was rebuilt outside codebox — from the cloud console, say — or someone is intercepting the connection; codebox does not connect either way. If you trust the change, `codebox up <name> --recreate` rebuilds the box, destroying its disk, and resets the key; or delete `~/.codebox/<name>/ssh/known_hosts` to accept the box's new key the next time codebox reaches it.

**Known gap.** For a cloud box, `TAILSCALE_AUTHKEY` travels in cloud-init user-data. On both providers any process on the box can read it, unauthenticated, from the instance metadata service: Hetzner's metadata service, and Azure's IMDS, which serves the VM's `userData`. cloud-init also keeps a root-only copy under `/var/lib/cloud` on the box, and both providers return user-data through their APIs to anyone with access to the account. Use single-use keys, so a key read from user-data after the box has joined cannot add another machine to your tailnet. A local box is given the key on standard input instead, and keeps no copy. One that joins the tailnet again, though, is given it while whatever has run on it is running, an agent with `dev`'s sudo included, which could read it: join a box again with a single-use key, or one that expires soon.

## License

Apache License 2.0. See [LICENSE](LICENSE).
