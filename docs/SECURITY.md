# Security

## What codebox protects

- **Network access.** Cloud boxes block inbound internet traffic and disable the system SSH server. If `up` warns about a changed Hetzner firewall, restore it in the Hetzner console. Podman boxes have no public address and are isolated from your local network and other boxes.
- **SSH access.** Codebox connects through Tailscale SSH without copying your SSH keys to the box. It verifies the host key against the keys Tailscale lists for that machine, including on the first connection.

## What you need to get right

**Limit SSH access.** Anyone who can log in as `dev` has passwordless sudo. Review your [tailnet policy](TAILSCALE.md#policy).

**Restrict tag ownership.** Codebox identifies a machine by its hostname and box tag. Someone who can assign that tag could impersonate an offline box and receive your keystrokes, credentials or synced files. Limit `tagOwners` to people you trust with every box. Reserve the tag for codebox.

**Use single-use auth keys.** The key can remain readable on a cloud box. On Hetzner, any process on the box can read it from the metadata service. A spent key cannot register another machine.

**Limit agent credentials.** Agents running as `dev` can use the box's GitHub login. Prefer a [fine-grained token](USAGE.md#github) limited to the repositories you need. Don't forward your SSH agent or give boxes access to other machines on your tailnet.
