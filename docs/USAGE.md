# Using codebox

Every command has `--help`, which lists all of its flags. This page covers what the help doesn't.

## Terminal output

Codebox writes results to standard output and progress, warnings and errors to standard error. `codebox ls --json` and `codebox ssh mybox --manual` produce plain output even in a terminal.

`up`, `down` and `rm` show the steps your provider runs. On terminals with enough space, each step shows elapsed time and ends with `done`, `failed` or `canceled`. SSH and OpenCode waits use the same display. Redirected streams, CI and `TERM=dumb` get plain lines. Set `NO_COLOR=1` to turn off color, or use `--verbose` for timestamped diagnostics instead of animation.

## Creating and starting boxes

```sh
codebox up mybox                          # create the box, or start it if it exists
codebox up mybox --profile python         # create it with a profile
codebox up mybox --recreate               # rebuild it from scratch, erasing its disk
codebox up mybox --wait 0                 # don't wait for the box to be ready
```

`up` waits up to 10 minutes for a new box to finish setting up. A cloud box takes a few minutes. To start a stopped box while this machine is disconnected from Tailscale, use `--wait 0`. Creating or rebuilding a box still requires Tailscale so codebox can tell the new machine from others with the same name.

A box's profile and settings, such as its size, apply only when the box is created. To change them, rebuild it with `--recreate`, with a fresh auth key. An Azure box's region can't change: create a new box instead.

An interrupted or failed `up` can leave billable resources behind. Check `codebox ls`. If the box is `incomplete`, run `codebox up mybox` again to finish setup or `codebox rm mybox` to delete it.

If a provider can't be reached, for example because its credentials expired, `up`, `down` and `rm` refuse to act in case that provider has a box with the same name. Pass `--provider` to choose the provider explicitly.

## Security updates

When you create or recreate a box, setup refreshes Fedora's package metadata and installs available RPM security updates. This can add a few minutes. If the update fails, setup fails. On a cloud VM, `--wait 0` returns before setup finishes; it doesn't skip the updates.

New and recreated Azure and Hetzner VMs also use Fedora's standard daily DNF5 Automatic timer. It downloads and installs security updates and catches up after a missed run when the VM starts again. On the VM, you can inspect the schedule, see the last result or run a check immediately:

```sh
systemctl list-timers dnf5-automatic.timer
sudo journalctl -u dnf5-automatic.service -n 50
sudo systemctl start dnf5-automatic.service
```

Codebox never reboots a box to apply updates. Restart it yourself when needed, for example after a kernel update. Software installed outside DNF is managed separately. Existing VMs keep their previous configuration.

Podman checks for a newer Fedora base image and runs the security update step on every image build, even when it reuses cached setup layers. Restarting a container reuses its image. No update timer runs inside the container.

## Stopping and deleting boxes

On Azure, `down` waits for the virtual machine to be deallocated. Stopping a box can take longer during an RPM transaction. `rm` deletes the entire resource group, including anything added outside codebox. It returns when Azure accepts the request. Resources can still incur charges until deletion finishes.

```sh
codebox rm mybox                         # request deletion
codebox rm mybox --wait                  # wait for deletion, including one already in progress
codebox rm mybox --yes --wait            # wait for completion in a script
```

`codebox ls` shows `deleting` until the group disappears. Wait before reusing the name. If you interrupt `--wait`, Azure continues the operation. Check the Azure activity log if deletion fails, then retry `rm --wait`. Hetzner and Podman always wait for deletion.

## Listing boxes

`codebox ls` asks every configured provider and your tailnet. `STATUS` shows the provider's view of the box. `TAILSCALE` shows whether its machine is online. For scripts, use `--json`; the corresponding fields are `status` and `tailnet`.

| Status | Meaning |
|---|---|
| `up`, `down` | Running or stopped |
| `deleting` | Azure is deleting the resource group. Check again before reusing the name. |
| `failed` | An Azure resource group operation failed. Check the Azure activity log. |
| `incomplete` | Creating or rebuilding the box was interrupted: run `up` to finish it, or `rm` |
| `conflict` | Two resources claim the box: delete the wrong one in the provider's console |
| `legacy` | Created by an older codebox: delete it in the provider's console |
| `elsewhere` | On your tailnet, but none of your providers has it: see [TAILSCALE.md](TAILSCALE.md#how-codebox-finds-a-box) |
| `on the tailnet` | On your tailnet, and a provider that couldn't be searched may have it: see the warnings `ls` prints |

## Connecting

```sh
codebox ssh mybox                         # open a shell
codebox ssh mybox --manual                # print the ssh command instead
codebox ssh mybox --user-ssh-config       # also make plain `ssh codebox-mybox` work
```

`--user-ssh-config` adds an `Include` of codebox's SSH settings to the top of `~/.ssh/config`, backing it up first. After that, `ssh codebox-mybox` and other SSH-based tools work with the box. Your own SSH settings then apply to boxes too: don't forward your SSH agent to them.

If a box is rebuilt, including from another machine, run any codebox command that connects to it before using plain `ssh` again.

## OpenCode

Every box runs an OpenCode server that keeps running when you disconnect. `codebox opencode` attaches your local OpenCode to it through an SSH tunnel:

```sh
codebox opencode mybox
codebox opencode mybox --dir /home/dev/project      # start in a directory
codebox opencode mybox -s <session-id>              # continue a session
```

## GitHub

```sh
codebox auth github mybox                           # log in in your browser
codebox auth github mybox --with-token < token.txt  # or with a token of your own
```

The browser login gives the box a GitHub token with the GitHub CLI's usual scopes, which can reach every repository you can. A [fine-grained token](https://github.com/settings/personal-access-tokens) can be limited to the repositories the box needs, and set to expire.

Anything running on the box as `dev`, agents included, can use the login. It survives `down` and `up`, but not `--recreate`. To log the box out, run `gh auth logout` on it.

## File sync

`codebox filesync` syncs local directories with a box, using [mutagen](https://mutagen.io):

```sh
codebox filesync start mybox ./src:/home/dev/project/src
codebox filesync ls mybox
codebox filesync pause mybox
codebox filesync resume mybox
codebox filesync stop mybox
```

Remote paths must be absolute. Sync is two-way by default; `--mode` chooses another mutagen mode.

`codebox down` and `rm` end the box's sessions: after `up`, start them again. After a box is rebuilt, its sessions reach nothing: stop them and start them again. After a reboot of your machine, run any `codebox filesync` command to resume syncing.

Codebox runs its own Mutagen daemon, so its sessions don't show up in `mutagen sync list`. Use `codebox filesync ls` to see Mutagen's session details. Add `--verbose` to a file sync command to see Mutagen's progress and diagnostics.

## Herdr and Paseo

Both connect over SSH, so first make `ssh codebox-mybox` work:

```sh
codebox ssh mybox --user-ssh-config
```

**[Herdr](https://herdr.dev)** runs several agents in one terminal. Add the box as a machine:

```sh
herdr machine add codebox-mybox
```

**[Paseo](https://paseo.sh)** drives agents on the box from its desktop, web, mobile and command-line apps. In the desktop app, use **Settings → Add host → Remote SSH**. From the command line:

```sh
paseo --host ssh://dev@codebox-mybox:22 ls
```

To use the mobile app, run `paseo daemon pair` on the box.

## Shell completion

Box names complete from your tailnet.

```sh
codebox completion zsh > "${fpath[1]}/_codebox"
codebox completion bash > /etc/bash_completion.d/codebox
```

## When setup fails

On a cloud box, `up` reports which required setup steps failed. Go, the shell setup and profile packages are best effort. To look into it on the box:

```sh
sudo cloud-init status --long
sudo grep 'codebox setup failed' /var/log/cloud-init-output.log
```

An Azure box that never joins your tailnet can't be reached to look. Its serial console log shows how its setup went:

```sh
rg=$(az group list --tag codebox-box=mybox --query '[0].name' -o tsv)
vm=$(az vm list --resource-group "$rg" --query '[0].name' -o tsv)
curl -fsS "$(az vm boot-diagnostics get-boot-log-uris --resource-group "$rg" --name "$vm" --query serialConsoleLogBlobUri -o tsv)"
```

Then rebuild the box with `codebox up mybox --recreate`, with a fresh auth key.
