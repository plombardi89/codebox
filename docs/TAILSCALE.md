# Tailscale

Connect your machine to [Tailscale](https://tailscale.com/download) and make sure the `tailscale` command is available. Codebox uses Tailscale SSH to connect as `dev`.

## Policy

Merge these rules into your [tailnet policy](https://login.tailscale.com/admin/acls). Replace `you@example.com` with your Tailscale login and keep any existing rules you need.

```json
{
  "tagOwners": { "tag:codebox": ["autogroup:admin"] },
  "grants": [{ "src": ["you@example.com"], "dst": ["tag:codebox"], "ip": ["tcp:22"] }],
  "ssh": [{ "action": "accept", "src": ["you@example.com"], "dst": ["tag:codebox"], "users": ["dev"] }]
}
```

- **`tagOwners`** controls who can assign the box tag. Limit it to people you trust with every box.
- **`ssh`** lets you sign in as `dev`, which has passwordless sudo. Avoid granting this to all members.
- **`grants`** allows TCP port 22. Rules add up: check that existing rules don't expose other ports or give boxes access to other machines on your tailnet.

For a custom tag, use it in the policy and auth key. With [named tailnets](USAGE.md#named-tailnets), set it per network with `codebox config set tailnets.work.tag tag:dev`. `CODEBOX_TAILSCALE_TAG` overrides the tag for all networks and also works without a configuration file.

## Auth keys

[Generate an auth key](https://login.tailscale.com/admin/settings/keys) and export it as `TAILSCALE_AUTHKEY` or the variable configured for the selected tailnet. Use these settings:

- **Tags:** `tag:codebox` or your custom tag.
- **Pre-approved:** on, so the box can join without waiting for approval.
- **Ephemeral:** off, so the machine stays registered while stopped.
- **Reusable:** off. A [single-use key](SECURITY.md#what-you-need-to-get-right) cannot register another machine once spent.

Use a fresh key to create or rebuild a box, or to rejoin a disconnected Podman box. Starting a box that is still registered needs no key. An OAuth client secret is not an auth key.

## How codebox finds a box

A box requests the hostname `codebox-<name>`. Codebox connects to the one online machine with that hostname and the box tag, even if Tailscale adds a suffix to its DNS name.

After a cloud box is deleted or rebuilt, its old machine stays registered. Check [the box status](USAGE.md#listing-boxes) and remove only the old machine in the [admin console](https://login.tailscale.com/admin/machines). An `elsewhere` entry may belong to another account.

If you intentionally want a new box while a matching machine is still registered, use `codebox up mybox --new`. This cannot bypass a pending Azure deletion.

## Troubleshooting

**`up` times out.** Check that your machine is connected to the right tailnet, the key was valid and unused, and the box appears in the admin console with the expected tag and approval.

**Two machines claim the box.** Codebox won't guess between them. Verify their identities before removing a stale entry.

**A box never joined the tailnet.** Recovery depends on the provider:

- **Hetzner:** use the Hetzner web console for recovery. If you reset the root password, lock it again afterward with `passwd -l root`.
- **Azure:** if you can discard the disk, use a fresh key and run `codebox up mybox --recreate`. **This erases all data on the box.**
- **Podman:** set a fresh `TAILSCALE_AUTHKEY` and run `codebox up mybox` to rejoin without losing data.
