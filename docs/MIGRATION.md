# Migrating

This release keeps no record of a box on your machine. A box's only record
is the labels on its own cloud resources (or podman's), and its machine on
the tailnet: every machine with the same credentials sees the same boxes,
and nothing is copied between them. Every box is reached over the tailnet,
with Tailscale SSH, and nothing else: the ways in from the public internet
are gone.

This release neither reads the state earlier releases kept for their boxes
nor acts on the boxes they created. Delete every box with the previous
release before you install it.

## Before you upgrade: delete every box

With the **previous** release still installed:

1. Copy off anything on your boxes that you want to keep.
2. Delete every box, on each machine that created boxes: `codebox rm <name>`
   for each box `codebox ls` lists there.
3. Remove the deleted boxes' machines in the Tailscale
   [admin console](https://login.tailscale.com/admin/machines). The previous
   release's `rm` did not log a cloud box out of the tailnet, and a machine
   left there keeps the box's hostname: this release refuses to create a box
   of that name while a machine has it, unless given `--new`.
4. Drop the `tcp:2222` grant from your tailnet policy, if it has one: boxes
   are reached with Tailscale SSH, on port 22, alone.
5. Make sure the auth key your boxes join with gives them `tag:codebox`, or
   set `CODEBOX_TAILSCALE_TAG` to the tag it gives them: this release takes
   a machine on the tailnet for a box only if it carries that tag. See the
   README's [Tailscale keys](../README.md#tailscale-keys).

Then install this release, and create the boxes you need with `codebox up`.

## What this release does with leftovers

- **An earlier release's resources** — labeled `codebox-managed=true` and
  `codebox-box=<name>`, with no `codebox-schema` — are listed by
  `codebox ls` as `legacy`, and refused by `up`, `down` and `rm`, which
  name them. `up` does not create a box of that name either while they
  exist. Delete them with the earlier release, or in the Hetzner console,
  the Azure portal, or with podman.
- **Box directories** an earlier release kept in the data directory —
  `<data dir>/<name>/`, with its `state.json`, and its `ssh/`, which held
  the box's key pair and pinned host key — are not read. `codebox ls` warns
  of each one; delete it once its box is gone. The data directory's
  `.locks/<name>.lock` files, the earlier box locks, are no longer used
  either: a box's lock is now in `~/.cache/codebox/locks`.
- **The data directory's `ssh_config`** is kept, and so is the Include of it
  in your `~/.ssh/config`. A box's entry is written anew whenever codebox
  connects to the box; an earlier release's entry for a box of the same
  name is replaced then.

## What is gone

| Before | Now |
|--------|-----|
| `codebox firewall allow`, `revoke`, `ls` (`--ttl`, `--allow-any`) | Gone: nothing reaches a box from the internet, and nothing can open it |
| `codebox ssh`, `opencode`, `auth github` `--public` | Gone: the tailnet is the only way in |
| `codebox up --no-tailscale`, `--ssh-allow-cidr` | Gone: every box joins the tailnet |
| `codebox rm --keep-local` | Gone: there is no local state to keep; `rm` deletes what the provider has |
| `codebox rm --forget` | Gone: there is no local state to forget. An `rm` that fails partway leaves what is left labeled as the box's, and `rm` again deletes it |
| `codebox ls --refresh` | `codebox ls`, which is always live |
| A box's SSH key pair | Gone: nothing logs in to a box with a key |
| A host key pinned on first use, per box | The host keys the box's machine advertises on the tailnet, in `<data dir>/known_hosts` |

There is no replacement for the firewall commands or `--public`. When a box
cannot be reached over the tailnet, the ways in are: on Hetzner, a root
password reset through the API or the console, which works through the
QEMU guest agent every Hetzner box now has, and the server's web console;
on Azure, `codebox up <name> --recreate`; on podman,
`podman exec -it codebox-<name> su - dev`. See the README's
[A box that is not on the tailnet](../README.md#a-box-that-is-not-on-the-tailnet).

A VM no longer runs sshd: cloud-init stops, disables and masks it, and no
longer sets up sshd on port 2222, firewalld, the SELinux port or fail2ban.
A Hetzner box's firewall has no rules at all, and an Azure box has no
network security group.

## What is new

- **Every machine sees the same boxes.** `up`, `down` and `rm` ask every
  provider configured on the machine — Hetzner when `HCLOUD_TOKEN` is set,
  Azure when a subscription is, podman when the `podman` command is found —
  at once. A box two providers have is refused, and so is one that one
  provider has while another could not be searched, unless `--provider`
  names the one that has it: `down` and `rm` now take `--provider` too. A
  box no provider has is created while one could not be searched only with
  `--provider` given explicitly, naming one that could be. See the README's
  [`codebox up`](../README.md#codebox-up-name).
- **`up --new`.** Before it creates a box, `up` checks the tailnet: a
  machine there with the box's hostname, with any tag, online or offline,
  refuses the create. It is a box of an account this machine has no
  credentials for, or a deleted box whose machine was not removed. `--new`
  creates the box all the same, unless that machine reports no node ID.
- **Incomplete boxes.** A box with resources but no VM — its create cut
  short, or its VM destroyed for a rebuild that was cut short — is listed
  as `incomplete`; `up` finishes it, with the settings and profile its
  labels record, and `rm` deletes it.
- **The box tag.** A box's machine is the one online machine on the
  tailnet with the hostname `codebox-<name>` and the box tag. No machine ID
  is recorded anywhere, so anyone who can give a machine the tag can make
  one that codebox takes for a box: read the README's
  [Security notes](../README.md#security-notes).
- **`ls`** lists each configured provider's boxes, as they are now, with
  `PROFILE`, `TAILNET` and `HOST` columns, and the tagged machines on the
  tailnet no provider here has, as `elsewhere`. Its JSON has `name`,
  `provider`, `status`, `profile`, `tailnet` and `host`.
- **Completion** of box names reads the tailnet, and needs no provider.
- **`ssh`, `opencode`, `auth github` and `filesync`** need the tailnet
  alone, and no provider's credentials.
- **Profile names** must be letters, digits, `.`, `_` and `-`, starting and
  ending with a letter or digit, up to 63 characters: the name is recorded
  in a label. A profile's file must be on whichever machine rebuilds a box
  with it.
- **Azure.** A box's resource group is named `codebox-<name>-<12 hex
  digits>`, and its VM `codebox-<12 hex digits>`, new each time it is
  created. The cloud-init document goes in the VM's custom data, which it
  is given on its first boot alone, rather than its user data, which the
  instance metadata service served for the VM's life.
- **`up` prints** the box's name, provider, status and host, without an
  SSH port.

## Provider interface

If you have written code against `internal/provider`: a box has no state
but what `Find` returns, an in-memory `provider.Box` with the IDs of the
resources it found; `List` returns every box in an account. `Up`, `Down`,
`Delete`, `DestroyVM` and `CheckRebuild` act on those resources alone,
checking each is still labeled as the box's (`provider.OwnedBy`,
`provider.ErrNotOwned`), and never on something found since. Resources are
labeled with `provider.Labels`; an earlier release's are
`provider.ErrLegacy`, two of a kind for one box `provider.ErrConflict`, and
a resource of another's with a name a create needs `provider.ErrForeign`.
A provider that is not set up on the machine returns
`provider.ErrNotConfigured`. `Provider.Status`, `Request.Checkpoint`,
`Request.KeyID`, `Request.SSHPublicKey`, `Request.AllowedSSHCIDRs`,
`provider.FirewallStore`, `provider.KeyID` and `provider.TailscaleSSH` are
gone; `provider.GuestAgent` is new. See
`internal/provider/provider.go`, `internal/provider/labels.go`, and
`internal/provider/providertest`, the suite every provider runs.
