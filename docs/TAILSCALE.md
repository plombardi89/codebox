# Tailscale

codebox reaches boxes only over your tailnet. This page explains the setup from the [README](../README.md#tailscale-setup) and what to do when a box can't be reached.

## Policy

```json
"tagOwners": { "tag:codebox": ["autogroup:admin"] },
"grants": [{ "src": ["you@example.com"], "dst": ["tag:codebox"], "ip": ["tcp:22"] }],
"ssh": [{ "action": "accept", "src": ["you@example.com"], "dst": ["tag:codebox"], "users": ["dev"] }]
```

- **`tagOwners`** decides who can give a machine the box tag. codebox treats any machine with the tag and a box's hostname as that box, so keep this to people you trust with every box.
- **`ssh`** decides who can log in to a box. `dev` has passwordless sudo, so this rule gives root on the box. Name yourself or a group you trust, rather than `autogroup:member`.
- **`grants`** allows port 22 only. Rules add up, so check that nothing else in your policy allows more to boxes: on a podman box, it would expose OpenCode and Paseo to the tailnet. Don't grant boxes access to anything else on your tailnet either: they run code that agents write.

To use a tag other than `tag:codebox`, set `CODEBOX_TAILSCALE_TAG` to it.

## Auth keys

`TAILSCALE_AUTHKEY` is used when a box is created or rebuilt, and when a podman box joins the tailnet again. Use a fresh key each time. The key must be:

- **Tagged** with the box tag, so codebox recognizes the box, and the box's key never expires.
- **Pre-approved**, so a new box doesn't wait for approval.
- **Not ephemeral.** Tailscale removes an ephemeral machine soon after it goes offline, so a stopped box would come back off the tailnet.
- **Single-use.** A cloud box can read the key it was created with, so a reusable key would let anything on the box add machines to your tailnet.

OAuth client secrets (`tskey-client-...`) don't work.

## How codebox finds a box

A box joins your tailnet as `codebox-<name>`. codebox connects to the one online machine with that hostname and the box tag. If the name is still taken by an old machine, a new box may join as `codebox-<name>-1`; codebox finds it either way.

`codebox ls` shows each box's tailnet status, and also lists tagged `codebox-*` machines that none of your providers has, as `elsewhere`. That's usually a deleted box whose machine is still on the tailnet, or a box created with other credentials.

When codebox deletes or rebuilds a cloud box, it leaves the old machine on your tailnet, offline: if the delete failed, a VM still running would otherwise be out of sight. Remove the old machine in the [admin console](https://login.tailscale.com/admin/machines). Until you do, `codebox up` won't create a box with that name unless you pass `--new`.

## Troubleshooting

**`up` times out waiting for the box.** The box most likely couldn't join the tailnet: check that the key is valid, tagged and pre-approved, and that the box appears in the [admin console](https://login.tailscale.com/admin/machines).

**Two machines claim the box.** codebox won't guess between them. Remove the stale one in the admin console.

**A box isn't on the tailnet.** There's no SSH from the internet, so use the provider to get in:

- **Hetzner:** reset the root password with `hcloud server reset-password <name>` or in the Hetzner console, and log in on the server's web console. Setup output is in `/var/log/cloud-init-output.log`. Lock the password again afterward with `passwd -l root`.
- **Azure:** rebuild the box with `codebox up <name> --recreate`, with a fresh auth key. This erases its disk.
- **podman:** `podman exec -it codebox-<name> su - dev`. Running `codebox up <name>` with `TAILSCALE_AUTHKEY` set joins it to the tailnet again, keeping everything on it.
