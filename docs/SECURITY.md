# Security

## What codebox protects

- **Nothing reaches a box from the internet.** Cloud boxes are set up to accept no inbound traffic, and their SSH server is turned off. On Hetzner, `up` warns if the box's firewalls have been changed since: undo the change in the Hetzner console. Podman boxes have no public address, and can't reach your local network or other boxes.
- **Boxes are reached only over your tailnet**, with Tailscale SSH. codebox sends a box none of your SSH keys.
- **Host keys come from your tailnet.** Every connection checks that the box presents a host key Tailscale lists for its machine. There's no "trust on first use".

## What you need to get right

**Your tailnet policy decides who controls your boxes.** Anyone your `ssh` rule lets in as `dev` has root on the box. See [TAILSCALE.md](TAILSCALE.md#policy).

**Anyone who can tag a machine can impersonate a box.** codebox identifies a box by its hostname and the box tag alone. A machine that joins as `codebox-<name>` with the tag while the real box is offline, or doesn't exist, receives whatever you send the box: your keystrokes, a GitHub login, synced files. Keep `tagOwners` to people you trust with every box, and give the tag to nothing else.

**Use single-use auth keys.** A cloud box's auth key stays readable on the box: on Hetzner, any process on it can read the key from the metadata service. A single-use key is spent once the box has joined, so it can't add more machines to your tailnet.

**Agents on a box can use its credentials.** Anything running as `dev`, which has passwordless sudo, can use the box's GitHub login. Prefer a [fine-grained token](USAGE.md#github), limited to the repositories the box works on. Don't grant boxes access to anything else on your tailnet, and don't forward your SSH agent to them.
