# Using codebox

See the [quick start](../README.md#quick-start) for setup. Use `codebox <command> --help` for all flags.

## Creating and starting boxes

`codebox up mybox` creates or starts `mybox`. Names can contain up to 55 lowercase letters, digits and hyphens. Start and end with a letter or digit. `profiles`, `mutagen` and `ssh` are reserved.

`up` waits up to 10 minutes for SSH and setup. Use `--wait 0` to skip this check, including when starting a stopped VM while disconnected from Tailscale. Creating or rebuilding a box requires a connection and a fresh [auth key](TAILSCALE.md#auth-keys).

### Provider settings

```sh
codebox up work --provider azure --azure-vm-size standard_d4ads_v6
codebox up lab --provider hetzner --hetzner-server-type cx43 --hetzner-location fsn1
```

Use `--azure-image` to select an image from [Fedora's Azure gallery](https://docs.fedoraproject.org/en-US/cloud/azure/). The image must match the VM architecture. To change Azure regions, create a new box.

### Named providers

Save the accounts you use in `~/.codebox/config.yaml`. **Once the file exists, codebox searches only the providers in it.** Add each subscription, project or local engine you want to use:

```sh
codebox config provider add azure-dev --type azure --azure-subscription-id "$DEV_SUBSCRIPTION_ID"
codebox config provider add azure-test --type azure --azure-subscription-id "$TEST_SUBSCRIPTION_ID"
codebox config provider add personal --type hetzner --token env://PERSONAL_HCLOUD_TOKEN
codebox config provider add local --type podman
codebox config set default-provider azure-dev
codebox config list

codebox up work                       # create on azure-dev
codebox up lab --provider azure-test
codebox ls                            # search all configured accounts
codebox down lab                      # find lab by name
```

For a new box, `--provider` overrides the default. A single provider is automatically the default. Keep box names unique across accounts. Changing the default never moves an existing box.

To follow the Azure CLI's current subscription, use `codebox config provider add work --type azure --azure-subscription-id active`. Codebox uses `az` for authentication and checks the active subscription once per command. After `az account set`, keep a fixed provider for the previous subscription if you still want its boxes listed.

Azure uses `AZURE_SUBSCRIPTION_ID` only when no subscription is specified. For Hetzner tokens and Tailscale auth keys, use `env://VARIABLE` references. Your shell or password manager supplies the values. Defaults are `env://HCLOUD_TOKEN` and `env://TAILSCALE_AUTHKEY`. An explicit reference never falls back to another variable.

```sh
codebox config set providers.azure-dev.vm-size standard_d4ads_v6
codebox config get providers.azure-dev.vm-size
codebox config unset providers.azure-dev.vm-size
codebox config provider remove local  # forget the provider, keep its boxes
```

Use `codebox config path` to locate the file and `codebox config validate` to check it locally. Both clouds support `location` and `image`. Use `vm-size` for Azure and `server-type` for Hetzner. Explicit flags override saved defaults. Rebuilds keep the box's recorded size and location unless you override them.

### Named tailnets

By default, new boxes use the active tailnet. To separate work and personal boxes, use each tailnet's MagicDNS suffix as its domain:

```sh
codebox config tailnet add home --domain home-example.ts.net --auth-key env://HOME_KEY
codebox config tailnet add work --domain work-example.ts.net --auth-key env://WORK_KEY --tag tag:devbox
codebox config set default-tailnet home
codebox config set providers.azure-dev.tailnet work
codebox config list
```

For new boxes, `codebox up lab --tailnet work` overrides the provider's tailnet, which takes precedence over the global default. A single configured tailnet is the default. Existing boxes keep their original network, including on rebuild. Give each tailnet a different environment variable and supply a fresh [auth key](TAILSCALE.md#auth-keys) for that network.

Codebox never switches accounts. Use `tailscale switch --list` and `tailscale switch <account>` before creating, rebuilding or connecting. With multiple networks and no local SSH entry, specify the network on first connection, e.g. `codebox ssh lab --tailnet work`. Codebox remembers it with the SSH host keys.

`codebox config tailnet remove work` forgets a network once you've removed its default and provider references. It doesn't delete boxes.

### Profiles

Save extra packages in `~/.codebox/profiles/python.yaml`, then run `codebox up mybox --profile python` to create a box with them. Unavailable packages are skipped.

```yaml
packages:
  - python3
  - python3-pip
  - "@development-tools"
```

Starting a box keeps its settings. To change its size or profile, use `codebox up mybox --recreate` with the new settings. **This erases the box's data.** Back up your work first.

## Security updates

Codebox installs available security updates when creating or recreating a box. Azure and Hetzner boxes also receive daily automatic security updates. Podman boxes receive updates when rebuilt.

Codebox does not automatically reboot boxes.

## Stopping and deleting boxes

`codebox down mybox` stops the box and keeps its data. `codebox rm mybox` permanently deletes it. In scripts, `codebox rm mybox --yes --wait` skips confirmation and waits for deletion.

**Azure:** `down` deallocates the VM. Shutting it down from inside the box leaves it allocated and billed. `rm` deletes the entire resource group and returns when Azure accepts the request. Charges can continue until deletion finishes. Use `rm --wait` to follow a pending deletion. Interrupting the wait doesn't cancel deletion.

**Hetzner and Podman:** `rm` always waits for deletion. Hetzner bills stopped boxes until you delete them.

Before reusing a cloud box's name, wait for deletion to finish and [remove the old Tailscale machine](TAILSCALE.md#how-codebox-finds-a-box).

## Listing boxes

`codebox ls` shows the instance in `PROVIDER`, backend in `TYPE`, box state in `STATUS`, network in `TAILNET` and connectivity in `TAILSCALE`. `inactive` means you're connected to a different tailnet. You can still stop or delete the box.

In `ls --json`, `provider` now names the instance and `type` names the backend. Scripts that read `tailnet` for connectivity should use `tailscale` instead. `tailnet` now holds the local network name or its domain.

| Status | Meaning |
|---|---|
| `up`, `down` | Running or stopped |
| `deleting` | Azure is deleting the resource group. |
| `failed` | Check the Azure activity log for the failed operation. |
| `incomplete` | Run `up` to finish creation or `rm` to delete the remaining resources. |
| `conflict` | Resource labels are ambiguous or unrecognized. Codebox refuses to change the box. |
| `elsewhere` | Tailscale lists the machine, but no configured provider found the box. |
| `on the tailnet` | A provider lookup failed. Check the warnings before acting. |

If a provider is unreachable, `up`, `down` and `rm` may refuse to act. Restore access or use `--provider` to select a provider that responded.

## Connecting

```sh
codebox ssh mybox                         # open a shell
codebox ssh mybox --manual                # print the ssh command instead
codebox ssh mybox --user-ssh-config       # also make plain `ssh codebox-mybox` work
```

`--user-ssh-config` backs up `~/.ssh/config` before adding codebox's settings. Your SSH settings then apply to boxes too. Don't forward your SSH agent. After a rebuild, run `codebox ssh mybox` before using plain `ssh` again.

## OpenCode

The OpenCode server keeps running when you disconnect. Attach your local client with:

```sh
codebox opencode mybox
codebox opencode mybox --dir /home/dev/project      # start in a directory
codebox opencode mybox -s "$SESSION_ID"             # continue a session
```

## GitHub

```sh
codebox auth github mybox                           # sign in through your browser
codebox auth github mybox --with-token < token.txt  # or with a token of your own
```

Agents and other processes running as `dev` can use this login. Browser login can grant broad repository access. Use a [fine-grained token](https://github.com/settings/personal-access-tokens) to limit access and set an expiry. The login survives `down` and `up`, but not `--recreate`. Run `gh auth logout` on the box to sign out.

## File sync

Install [Mutagen](https://mutagen.io) locally. Use an absolute remote path. Sync is two-way by default; use `--mode` to change it.

```sh
codebox filesync start mybox ./src:/home/dev/project/src
codebox filesync ls mybox
codebox filesync pause mybox
codebox filesync resume mybox
codebox filesync stop mybox
```

`down` and `rm` end local sessions. Start them again after `up`. After a rebuild, stop any old sessions before starting new ones. After restarting your local machine, run `codebox filesync ls` to resume syncing.

## Herdr and Paseo

First [enable plain SSH](#connecting) with `--user-ssh-config`. Then add the box to [Herdr](https://herdr.dev) or connect with [Paseo](https://paseo.sh):

```sh
herdr machine add codebox-mybox
paseo --host ssh://dev@codebox-mybox:22 ls
```

In Paseo's desktop app, choose **Settings > Add host > Remote SSH**. For mobile, run `paseo daemon pair` on the box.

## Local settings and scripts

Configuration, profiles and SSH settings live in `~/.codebox`. Use `--data-dir` or `CODEBOX_DATA_DIR` to change the directory.

Results go to stdout. Progress, prompts, warnings and errors go to stderr. Redirected output is plain text. Set `NO_COLOR=1` to disable color or pass `--verbose` for timestamped diagnostics.

For shell completion in the current session, run the line for your shell:

```sh
source <(codebox completion bash)    # Bash
source <(codebox completion zsh)     # Zsh with completion enabled
```

## When setup fails

A failed or interrupted `up` can leave billable resources. Run `codebox ls` and check the [box status](#listing-boxes). If the box is running but unreachable, see [Tailscale troubleshooting](TAILSCALE.md#troubleshooting).
