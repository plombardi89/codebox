# Migrating

This release changes the command surface, the on-disk state format, and the
default network posture. Existing boxes keep working, but some commands have
moved and new boxes are provisioned differently.

## Command changes

| Before | Now |
|--------|-----|
| `codebox down <name> --delete` | `codebox rm <name>` |
| `codebox down <name> --delete --delete-local-storage` | `codebox rm <name>` |
| `codebox down <name> --delete-local-storage` | no longer possible (see below) |
| `codebox down <name>` | unchanged — stops the VM only |

`down` now only stops a box. Deletion moved to `rm`, which removes the cloud
resources and the local state together and prompts before doing so. Pass
`--yes` to skip the prompt in scripts, or `--keep-local` to delete only the
cloud resources.

`--delete-local-storage` on its own has no replacement, and that is deliberate.
It removed the only local record of a box while its cloud resources kept
running and billing, which is unrecoverable on providers that cannot enumerate
boxes. If you want that behaviour, use `codebox rm --keep-local` and then
delete the directory yourself.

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

New boxes join a Tailscale tailnet and their cloud firewall denies inbound SSH
from the public internet. `codebox up` now requires `TAILSCALE_AUTHKEY`.

To keep the previous behaviour of a publicly reachable box:

```sh
codebox up mybox --no-tailscale
```

The firewall is then scoped to your machine's detected public address rather
than being open to the internet. Override with `--ssh-allow-cidr`.

**Existing boxes keep the firewall rules they were created with.** An Azure box
created before this change carries an NSG rule whose source is the wildcard
`*`, which means every address on the internet. It stays that way until you act.

Check what is currently allowed:

```sh
codebox firewall ls <name>
```

A legacy box reports `0.0.0.0/0`. Close it without recreating the box:

```sh
codebox firewall revoke <name> --all
```

That leaves the box reachable over the tailnet only. Recreating it with
`codebox up <name> --recreate` achieves the same and also adopts the current
cloud-init configuration.

If you need temporary public access to any box, use `codebox firewall allow`
rather than reverting to `--no-tailscale`.

## State format

`state.json` gained a `schema_version` field and its keys are now snake_case.
Files written by earlier versions are detected by the absence of that field and
decoded through the old layout, so nothing is lost. No action is needed.

This matters more than it sounds. `encoding/json` accepts a case-insensitive
key match but not one across a separator, so `ProviderData` does not bind to
`provider_data`. Decoding a pre-versioning file through the current struct
would silently produce an empty `ProviderData` — discarding the cloud resource
identifiers that are the only way to find and delete a running VM — and the
next write would make that permanent.

One behavioural change: a file written by a *newer* codebox is now rejected
rather than silently downgraded, which previously dropped unknown fields on the
next write.

Lock files moved from `<dataDir>/<box>/.lock` to `<dataDir>/.locks/<box>.lock`.
Stale files at the old path are harmless and can be deleted.

## Azure Key Vault names

Vault names are derived from a hash of the resource group ID, and that hash was
widened from 32 to 64 bits because Key Vault names are globally unique across
all of Azure.

Existing vaults are found automatically: read paths try the current name and
fall back to the legacy one, logging a warning when the legacy name is used.
Recreating a box migrates it to the new name. No action is required, but a box
that is never recreated keeps using its legacy vault.

## Provider interface

If you have written code against `internal/provider`, the interface changed
substantially: methods take a `provider.Request` instead of loose arguments,
options are typed per provider rather than a `map[string]string`, and secrets
are wrapped in `provider.Secret`. See `internal/provider/provider.go`.
