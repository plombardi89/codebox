# Migrating

This release changes the command surface and the default network posture.

What applies to your boxes depends on the state codebox wrote for them, in
each box's `state.json`:

- **No `schema_version`**, written by the previous release: retire those
  boxes before you upgrade, as the next section says.
- **A `schema_version`**, written by a codebox since: nothing needs to be
  retired or rebuilt. Read the sections below for what changed.

## Before you upgrade: retire existing boxes

`state.json` now carries a `schema_version` and snake_case keys, and this
version does not read the state files the previous release wrote: they have
no `schema_version`, and every command refuses them. It cannot start, stop or
delete a box created by the previous release.

So, **before installing this version**, delete every box with the previous
release, first copying off anything on it you want to keep:

```sh
codebox down <name> --delete --delete-local-storage   # with the previous release
```

Then install this version and create the boxes you still need with
`codebox up`.

Do not use `codebox rm --forget` as a migration. It removes only the local
state, without touching the cloud: a box forgotten that way keeps running
and billing, and codebox no longer knows it exists. It is meant for a box
whose cloud resources are already gone or out of reach.

The same goes for a previous release's Azure box. Its resource group lacks
the ownership tags this version requires before acting on a box's
resources — `codebox-managed`, `codebox-box` and `codebox-key` — so every
command refuses its resources: delete it with the previous release first.

## `codebox sync` and Key Vault are gone

`codebox sync`, which adopted Azure boxes on another machine, is removed,
and so is the Key Vault each Azure box kept its SSH private key in for it.
A new box's private key never leaves the machine that created it, as was
always so for Hetzner: use a box from that machine.

- A box adopted on another machine with `sync` keeps working there: that
  machine has its key and its state. Each machine still manages it
  separately: `--ttl` firewall grants are tracked per machine, so one does
  not see another take a range over, and its waiting command still revokes
  the range.
- An Azure box created before this change keeps its Key Vault, with its
  private key, in its resource group, until `codebox rm` deletes the group;
  `up --recreate` keeps the group, and the box's key pair. Azure then keeps
  the vault soft-deleted for its retention period, as before, and purges it.
- Creating an Azure box no longer needs permission to create Key Vaults or
  write their secrets.

## Cloud boxes are reached with Tailscale SSH

A Hetzner or Azure box on the tailnet now runs Tailscale SSH: it is
reached on port 22 of its tailnet address, with no key, by any machine
your tailnet policy lets in as `dev`. sshd stays, on port 2222 behind the
box's cloud firewall, with the box's key, for the break-glass path:
`--public` connects there, from the machine that created the box.

- **Before creating or rebuilding a box**, add an `ssh` rule letting you
  in as `dev`, and a grant of `tcp:22`, to your tailnet policy (see the
  README's Tailscale keys). Without the `ssh` rule, the box refuses the
  login, and codebox gives its reason; without the grant, nothing reaches
  the box's port 22 over the tailnet, and the wait for it times out. Name
  yourself, or a group you trust: `dev` has passwordless sudo.
- **An existing cloud box** keeps being reached with its key, on port
  2222, until a new VM is made for it: by `up --recreate`, or by `up` when
  its VM was deleted outside codebox. Keep the policy's `tcp:2222` grant
  while you have such boxes.
- **`up` waits for up to 10 minutes**, not 5, by default: a cloud box is
  ready once cloud-init has set it up. A setup that failed now fails
  `up`, naming the steps that failed, rather than being reported as a
  box with a service that failed to start.

### State schema version 2

This version writes each box's state as `schema_version` 2, and reads
version 1 as it is. Once it has saved a box's state, an older codebox
refuses it, as written by a newer version, rather than misreading how
the box is reached.

Before upgrading, let any `codebox firewall allow --ttl` that is waiting
finish, or interrupt it, which revokes its range: an older codebox's
waiting command cannot read the box's state once this version has saved
it, and leaves the range open, saying so. If one did, `codebox firewall ls <name>`
shows the range, and `codebox firewall revoke <name> <range>` closes it.

## State can be shared between machines

`codebox state init <url>` shares a data directory's boxes with your other
machines, through a private git repository; see the README's
[Several machines](../README.md#several-machines). Nothing changes until
you run it: a data directory that is not shared runs no git.

**Upgrade codebox on every machine before you share state.** A codebox
that predates sharing takes a shared data directory for an ordinary one: it
neither brings a box's state up to date before acting on it nor sends what
it changed, and would act on a box another machine has changed since.

### State schema version 3

This version writes each box's state as `schema_version` 3, and reads
versions 1 and 2 as they are. Once it has saved a box's state, an older
codebox refuses it, as written by a newer version. As with version 2, let
any `codebox firewall allow --ttl` that is waiting finish before
upgrading, or interrupt it.

### Profile names

A profile's name must now be made of letters, digits, `.`, `_` and `-`,
starting with a letter or digit, up to 63 characters: `--profile` refuses
any other, and so does `up` when it creates a VM for a box created with
one. Rename such a profile's file in `profiles/`, and pass its new name
with `--profile` when that box's VM is next created.

### `ls --refresh`

`ls --refresh` no longer saves a box it finds as recorded, and keeps the
time a box it finds changed was last updated: `updated_at` in
`ls --json` is when codebox last changed the box, not when it last looked.

## Command changes

| Before | Now |
|--------|-----|
| `codebox down <name> --delete` | `codebox rm <name>` |
| `codebox down <name> --delete --delete-local-storage` | `codebox rm <name>` |
| `codebox down <name> --delete-local-storage` | no longer possible (see below) |
| `codebox down <name>` | unchanged — stops the VM only |
| `codebox up <name> --tailscale` | Tailscale is the default; `--tailscale` is gone |
| `codebox up <name> --recreate` | now asks for confirmation; add `--yes` in scripts |
| `codebox ssh <name> --wait` | `--wait` needs a value, e.g. `--wait 5m` |

`down` now only stops a box. Deletion moved to `rm`, which removes the cloud
resources and the local state together and prompts before doing so. Pass
`--yes` to skip the prompt in scripts, or `--keep-local` to delete only the
cloud resources.

`--delete-local-storage` on its own has no direct replacement, and that is
deliberate: it removed the only local record of a box while its cloud
resources kept running and billing, which is unrecoverable on providers that
cannot enumerate boxes. For a box codebox can no longer manage at all — its
cloud account is gone, or its resources were deleted by hand — use
`codebox rm --forget`, which lists the resources codebox recorded before
forgetting the box. It is not a way to migrate a box from the previous
release: see [Before you upgrade](#before-you-upgrade-retire-existing-boxes).

## `--wait`

`--wait` now always takes a value:

```sh
codebox ssh mybox --wait 10m     # works (previously failed)
codebox ssh mybox --wait=10m     # works
codebox ssh mybox --wait         # error: flag needs an argument
```

Previously a bare `--wait` meant "5m" and `--wait 10m` failed with
`accepts 1 arg(s), received 2`, even though that form was documented. If you
relied on a bare `--wait`, pass `--wait 5m` explicitly.

## Networking

Boxes join a Tailscale tailnet and their cloud firewall denies inbound SSH
from the public internet. Creating a box now requires `TAILSCALE_AUTHKEY`;
starting an existing one does not. See the README's
[Tailscale keys](../README.md#tailscale-keys) section for the kind of key to use —
in short, tagged, pre-authorized and **not** ephemeral.

To create a publicly reachable box instead:

```sh
codebox up mybox --no-tailscale
```

The firewall is then scoped to your machine's detected public address rather
than being open to the internet. Override with `--ssh-allow-cidr`.

A box keeps the network mode it was created with. `--no-tailscale`,
`--ssh-allow-cidr` and `--profile` are refused when starting an existing box
with different values; rebuild it with `codebox up <name> --recreate` to
change them.

If you need temporary public access to a tailnet box, use
`codebox firewall allow <name>` and connect with `codebox ssh <name> --public`.

## State and downgrades

A state file written by a newer codebox is rejected rather than silently
downgraded.

**Do not run an older codebox against a data directory used by this
version.** Older versions read these files without understanding them and can
lose the recorded cloud resource IDs on their next write.

## `~/.ssh/config`

Earlier versions added an `Include` of codebox's `ssh_config` to the top of
your `~/.ssh/config` themselves, on every `codebox up` and
`codebox filesync start`. This version leaves `~/.ssh/config` alone:
`codebox ssh`, `codebox opencode` and file sync run ssh with codebox's own
`ssh_config` and no other file. You can remove the `Include` line; codebox
adds it again only when you run `codebox ssh <name> --user-ssh-config`,
which you need only for a plain `ssh codebox-<name>` to work.

For the same reason, `codebox ssh` and the OpenCode tunnel no longer read
your `~/.ssh/config` or the system's `ssh_config`: settings you made there
for every host, such as `ForwardAgent`, no longer apply to them. With
`codebox ssh <name> --user-ssh-config` they do, except where they would
change where ssh connects, as whom, or which host key the box must
present.

## File sync

File sync sessions now run in a mutagen daemon of each data directory's
own, not in your default mutagen daemon; see the README's
[`codebox filesync`](../README.md#codebox-filesync). Sessions created by an
earlier version are still in your default daemon, where codebox no longer
looks: no `codebox filesync` command, `down` or `rm` sees or ends them. End
them with mutagen itself, without `MUTAGEN_DATA_DIRECTORY` set, so that it
reaches your default daemon, and start them again with codebox:

```sh
mutagen sync list --label-selector codebox=true
mutagen sync terminate --label-selector codebox=true
codebox filesync start <name> <local>:<remote> ...
```

`mutagen` is now a reserved box name: the data directory's `mutagen`
directory holds the daemon.

## Host keys

codebox now pins each box's SSH host key the first time it reaches the box,
and refuses a different key from then on; see the README's
[Security notes](../README.md#security-notes). Previously no host key was ever
checked.

ssh, as codebox runs it and through the box's `ssh codebox-<name>` alias
(which needs `codebox ssh <name> --user-ssh-config` now; see
[`~/.ssh/config`](#sshconfig)), checks the key against the same pin,
strictly: it connects to no box whose key is not pinned, and pins none
itself. codebox pins the key before it runs ssh, so `codebox ssh`,
`codebox opencode` and `codebox filesync start` work as before, but a plain
`ssh codebox-<name>` fails with `Host key verification failed` until the
key is pinned. `codebox up <name>` or `codebox ssh <name>` pins it.

## Provider interface

If you have written code against `internal/provider`, the interface changed
substantially: methods take a `provider.Request` instead of loose arguments,
options are typed per provider rather than a `map[string]string`, secrets are
wrapped in `provider.Secret`, `Up` returns `provider.ErrNeedsCreate` when a
resume finds no VM, and the `Discoverer` and `KeyEscrower` interfaces and
`Request.SSHPrivateKey` are gone. Every request carries the box's `KeyID`, which a provider requires;
every operation first checks the box's resources, marked with
`provider.OwnerLabels`, and refuses with `provider.ErrNotOwned` or
`provider.ErrNothingFound`; and `CheckRebuild` is part of the interface. A
provider whose boxes have a cloud firewall implements `provider.FirewallStore`
rather than `Firewaller`: the firewall operations are written once, as
`provider.AllowSSH`, `RevokeSSH`, `RevokeAllSSH` and `ListSSHRules`.
`FirewallStore` is optional, since a provider whose boxes are reachable only
over the tailnet has no public address to protect: codebox refuses the
firewall commands, and `--no-tailscale`, for its boxes, and the suite skips
its firewall scenarios. A provider whose tailnet boxes run Tailscale SSH
implements `provider.TailscaleSSH`, and codebox reaches them on port 22 with
no key; the cloud-init document of such a box enables it, and keeps sshd,
on port 2222, which `--public` reaches with the box's key. A provider that sets a box up itself, rather than with cloud-init,
reads the auth key and the profile's packages from the request's
`TailscaleAuthKey` and `ExtraPackages`, builds the box from
`internal/boxsetup`, as cloud-init does -- returning
`provider.ErrNeedsJoin` from `Up` for a box whose VM is not on the tailnet,
so that codebox calls it again with the key alone -- and implements
`provider.SelfProvisioner`, so that the cloud-init document, which only
tells it a request creates the box, is not held to a cloud's size limit. See `internal/provider/provider.go`,
`internal/provider/labels.go` and `internal/provider/sshaccess.go`, and
`internal/provider/providertest`, the suite every provider runs. A provider
whose box's resources are on another machine than this one, as a podman
box's are, refuses to act on them with `provider.ErrOtherMachine`, which
`ls --refresh` takes as no news of the box rather than as a failure.
