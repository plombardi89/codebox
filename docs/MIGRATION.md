# Migrating

This release changes the command surface and the default network posture.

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

The same goes for adopting a previous release's Azure box with
`codebox sync`. Its resource group lacks the `codebox-key` tag that this
version requires before acting on a group, so `rm`, `up` and `firewall`
refuse it: delete it with the previous release first.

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

## File sync

File sync sessions are now labelled with the ID of their box's key pair as
well as its name, and every `codebox filesync` command selects them by both,
so boxes of the same name in different data directories no longer share
sessions. Sessions created by an earlier version carry no such label and are
not matched: list them with
`mutagen sync list --label-selector codebox=true`, terminate them with
`mutagen sync terminate --label-selector codebox=true`, and start them again
with `codebox filesync start`.

## Host keys

codebox now pins each box's SSH host key the first time it reaches the box,
and refuses a different key from then on; see the README's
[Security notes](../README.md#security-notes). Previously no host key was ever
checked, so nothing is pinned for a box created before this change: its key
is pinned on its next connection, by codebox or by ssh, and that connection,
like every one before it, is not verified.

The SSH config entry for such a box still tells ssh not to check host keys
until codebox rewrites it, which `codebox up <name>` and
`codebox filesync start <name>` do. Until then, `ssh codebox-<name>` and the
box's file sync sessions check nothing. Running `codebox up <name>` on each
running box rewrites its entry and pins its key.

## Provider interface

If you have written code against `internal/provider`, the interface changed
substantially: methods take a `provider.Request` instead of loose arguments,
options are typed per provider rather than a `map[string]string`, secrets are
wrapped in `provider.Secret`, `Up` returns `provider.ErrNeedsCreate` when a
resume finds no VM, `Discoverer.Discover` returns keys instead of writing them,
and the `Firewaller` methods report what they changed. See
`internal/provider/provider.go` and `internal/provider/firewall.go`.
