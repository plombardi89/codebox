# Shared state

How a data directory's state is shared between machines, through a git
repository. The user-facing side is in the README's
[Several machines](../README.md#several-machines); this is how it works, and
why.

## Goal

Operate on the same boxes from any of my machines. This is a personal tool,
so the bar is "simple and hard to get wrong", not "multi-user safe": running
codebox against the same box from two machines at once is rare, and is not
prevented, but must not lose anything when it happens.

Two changes make it work. Boxes on the tailnet are reached with Tailscale
SSH, by the connecting machine's tailnet identity, so nothing secret has to
travel between machines to reach them. And the data directory is the work
tree of a git repository pushed to a private remote, so the state follows
you. Azure's Key Vault escrow and `codebox sync`, which existed only to move
private keys between machines, are gone.

## What is shared, and what is not

| Item | Shared | Why |
|------|--------|-----|
| `<box>/state.json` | yes | resource IDs and settings; no credentials |
| `<box>/ssh/id_ed25519.pub` | yes | identifies the box's cloud resources (the `codebox-key` label), and cloud-init needs it to create a VM |
| `<box>/ssh/known_hosts` | yes | the pinned host key, so every machine checks the box against the same one |
| `profiles/*.yaml` | yes | |
| `.conflicts/*.json` | yes | what is blocked, and the versions set aside |
| `.codebox-state`, `.gitignore` | yes | the repository's own files |
| `<box>/ssh/id_ed25519` | **never** | stays on the machine that created the box |
| `ssh_config`, `mutagen/`, `.locks/` | no | absolute local paths, local daemons, local locks |

## Turning it on

`codebox state init <url>` makes the data directory a git repository with
`origin` at `url`, on branch `main`, and writes two files:

- `.codebox-state`, the marker: `{"protocol":1,"branch":"main"}`. Sharing
  is on exactly when it exists. A codebox that knows only an older protocol
  refuses a newer one.
- `.gitignore`, which ignores everything but the shared files.

Everything is checked under the sync lock, so two inits never both find the
directory unshared. A data directory with a `.gitignore` of its own is
refused rather than have it replaced.

An empty repository -- no branch, no tag -- is published to, with the data
directory's boxes and profiles, each box locked meanwhile. The commit is
built through an index of its own, marker included, without the marker
being written to disk, and pushed with a lease that holds only while the
branch does not exist. Only once the push succeeded are `.gitignore` and
then the marker written.

A repository with codebox's branch is joined, only by a data directory with
no boxes of its own -- no private key, and no file the repository does not
have as it is here -- so that two independent histories never have to be
merged. The joining machine keeps its profiles, and shares them, unless the
repository has a different one of the same name. The repository's files are
brought to the work tree as any merge is (see below), the marker last.

`.git/codebox-init` marks a repository init made and has not finished: the
next init removes it and starts over, taking the files a join cut short had
written, which are the repository's, as none of this machine's own.
Anything else -- a repository with other content, a branch that is not
codebox's, a refusal, a failure -- removes the `.git` init made, and the
files it wrote, so a data directory is never left half shared.

Opening the shared state checks that the data directory is the root of its
own repository, has an `origin`, is on the marker's branch, and has no
grafts and is not shallow; otherwise every command fails, saying how to fix
it, rather than sync somewhere unexpected.

## The command cycle

Every command's `RunE` is wrapped (`internal/cli/sharedstate.go`), by a
policy for each command: `syncRead` for commands that read boxes, `syncChange`
for commands that change them, `syncNone` for the `state` commands, which
sync themselves, and for help. A command with no policy is taken to change
boxes. Wrapping `RunE` rather than using Cobra's post-run hooks means the
final push runs however the command ends, errors included, since commands
save state on their error paths by design.

1. **Pull.** Under the sync lock: finish a merge a command was cut short
   applying (see below); commit whatever an interrupted command left; check
   every commit this machine has that the repository did not, when last
   fetched; fetch, within 10 seconds; merge; and push what this machine has
   that the repository does not. A repository that moved on between the
   fetch and the push is fetched and merged once more.
2. **Check.** A box a conflict blocks is refused by `syncChange` commands,
   and connected to by `ssh`, `opencode` and `filesync start` only if its
   host key is pinned. Commands that change a box check again once they hold
   its lock, since a merge that blocks it needs that lock too; and no host
   key is pinned for a blocked box, which is decided under its lock as well.
3. **Run** the command.
4. **Push**, with a context of its own, bounded to 30 seconds and not
   canceled with the command's, so Ctrl-C does not lose a change: commit,
   then push; if the repository moved on, fetch, merge and push once more.
   What cannot be sent stays committed, for the next command to send. The
   command's own error, if any, is the one returned.

If the pull fails, a `syncRead` command warns and goes on with this
machine's copy; a `syncChange` command refuses, unless `--offline` is given
and the failure was the repository being unreachable or a box being busy.
Either way, what the command then changes is committed but not sent, which
would fail too. No command goes on past a merge cut short that could not be
finished, whose files may be half from before it. `--offline` never gets
past an integrity error, a conflict, or a repository that no longer has the
branch: a fetch is taken for an unreachable repository unless git says the
branch is missing, and a push refused by the repository for anything but
having moved on is not taken for either.

Three commands sync in the middle as well. `ssh` pushes before it execs ssh,
which never returns; `opencode` before it attaches, since a session can last
hours; both then check the box is still the VM they found, since the push
may have merged another machine's change. `firewall allow --ttl` pushes its
grant as soon as it is recorded, and pulls before deciding whether to revoke
it, so a `firewall revoke` or a permanent `allow` made on another machine
meanwhile takes the range over, as one made here does. If the box is
blocked by then, the version that stays may not record the grant at all:
the grant is revoked, as it was made, rather than left open.

## Merging

Git's own merge works line by line, and would happily combine one machine's
VM ID with the other's public key. codebox merges by *unit* instead: a box's
`state.json`, public key, `known_hosts` and conflict record together; a
profile and its conflict record; and each of the repository's own files.

Given this machine's branch (`ours`), the fetched remote (`theirs`) and
their merge base:

- one an ancestor of the other: take the newer;
- otherwise, unit by unit: unchanged on one side, take the other's; the
  same on both, take it; a box changed on both in nothing but its state's
  `updated_at`, the same change made twice, take theirs; changed
  differently on both, a **conflict**.

A conflict keeps `theirs`, which reached the repository first, and sets
`ours` aside in the unit's conflict record, `.conflicts/<kind>-<name>.json`,
with any versions either side had already set aside: nothing is lost. A
version set aside is identified by the commit it was taken from; the machine
that set it aside is recorded only as a label, since two machines may share
a name. A deletion against a change is a conflict too, so a box another
machine deleted does not silently drop a VM this one created. A conflict in
the repository's own files is refused, as an integrity error.

The merged tree is written through an index of its own and committed with
`commit-tree`, with both parents, without touching the work tree. Histories
with no common ancestor are refused rather than guessed at.

`state resolve` builds the resolved tree -- the unit's chosen version, no
conflict record -- commits it, and brings the work tree to it as a merge is,
journaled, under the unit's lock; then pushes. Another machine that changed
the box meanwhile makes a new conflict, with nothing lost. It confirms with
the user without holding the sync lock, then takes it and checks the
conflict is still what was confirmed.

## Applying a merge

Bringing the work tree to the merged commit:

- takes the lock of every box that changes, without waiting: a box another
  command on this machine is working on is `ErrBusy`, and the merge is left
  for the next command;
- checks each changing unit's files are each as the branch has them, or as
  the merge does, so a change made since the commit is never overwritten;
- writes a journal, `.git/codebox-apply.json`, naming the target;
- writes each unit's files atomically, with the modes codebox writes them
  with (`state.json`, `known_hosts` and conflict records 0600, the rest
  0644), refusing any path through a symbolic link; the repository's own
  files last, the marker very last;
- for a box the merge deletes, removes its files -- conflict record and
  private key included -- and its directory, if that leaves it empty: what
  else is in it is not codebox's to delete. The CLI removes its `ssh_config`
  entry and file sync sessions;
- for a box whose public key changed -- deleted and created afresh on
  another machine since this one last synced -- the CLI retires its
  `ssh_config` entry and file sync sessions too, and its private key is
  removed if it does not pair with the new public key, unless the box is
  blocked, when it may pair with a version set aside;
- moves the branch, with `update-ref` checked against the old value, and
  the index, with `read-tree`;
- removes the journal.

A command cut short in the middle leaves the journal, and the next command
finishes the apply before it commits anything: otherwise a box's new state
and old public key could be committed as an edit. One cut short after
moving the branch has the index moved too. The apply cut short let go of
its box locks, and a command may have changed a box since: a unit whose
files are neither as the branch nor as the merge has them is not
overwritten, but set aside, as a conflict, in a commit on the merge, and
the box blocked. Until a cut-short apply is finished, no command goes on.

## Guards

The private key must never be committed, and nothing from the repository
may make codebox write outside the shared files. Three layers:

1. The `.gitignore`, which ignores everything but the shared files.
2. Staging by explicit path, from the shared paths alone, never `git add -A`
   of the tree: each unit's files are listed and staged under its lock, into
   an index of codebox's own, seeded from the branch, so nothing staged in
   the repository's index is ever committed. The tree written is checked,
   and that tree is committed, with `commit-tree`.
3. Validating every tree codebox commits, sends or takes -- every commit of
   a push or a fetch, not only the last, since an earlier commit's files are
   as much in the repository: only shared paths, as regular files (mode
   100644, so no links or submodules), none over a megabyte, no blob
   containing `PRIVATE KEY`, a public key file holding exactly one public
   key on one line with no options, a box's state naming its own directory,
   a marker naming the branch it is on, the `.gitignore` exactly as codebox
   writes it, and conflict records holding only their unit's files,
   themselves validated, with versions identified uniquely.

git is run with no hooks, no signing, no prompts, no system config, no
`fsmonitor`, no `autocrlf`, no replacement objects, literal pathspecs,
`LC_ALL=C`, a fixed author, `codebox (<host>)`, and none of the `GIT_`
environment variables that could point it at another repository, index or
work tree; those that git's authentication depends on (`GIT_SSH`,
`GIT_SSH_COMMAND`, `GIT_SSH_VARIANT`, `GIT_ASKPASS`) are kept. Without one
of the SSH ones, ssh is run with `BatchMode=yes`. git runs in a process
group of its own, which a timeout ends whole, and its output is let go of
soon after, so ssh or a credential helper it started cannot hold a command
past its deadline.

## Locks

One lock serializes everything a command does to the repository on this
machine: the sync lock, `.locks/state_sync.lock`, waited for up to 30
seconds. It is taken before any box's lock, never while one is held; box
locks are then taken without waiting. So no two commands wait on each other.
Commands release their box locks before their final push.

There is no lock across machines. Commands changing the same box on two
machines at once are not prevented: the second to push makes a conflict,
which blocks the box until resolved.

## Machines without the private key

A machine that joined has every box's public key, but no private key. A box
reached with Tailscale SSH needs none; one reached with its key -- the
break-glass path, a `--no-tailscale` box, a cloud box created by an earlier
codebox -- works only from the machine that created it. `up` never replaces
a shared public key, which would change the box's identity: a box with no
VM is created again from another machine only if Tailscale SSH reaches it.

A podman box's container is on the machine that created it, which its state
records: other machines reach it over the tailnet, and its provider refuses
to act on it elsewhere with `provider.ErrOtherMachine`, which
`ls --refresh` takes as no news.

`ls --refresh` saves nothing for a box found as recorded, and keeps
`updated_at` for one found changed: otherwise every refresh would be a change
to share, and two machines refreshing a box at once would block it.

## Versions

`state.SchemaVersion` is 3, so an older codebox, which does not sync, refuses
a box this one has saved rather than act on it unsynced. The marker carries
a protocol version of its own, for how the repository is kept.

## Alternatives considered

- **`git pull --rebase`.** Rebasing replays commits file by file: the same
  box changed on two machines stops the rebase mid-way, and a box's files
  can end up from different machines. The unit merge avoids both.
- **Object storage (S3, R2, Azure Blob).** Good primitives (conditional
  writes, leases), but new credentials and an SDK on every machine; Hetzner's
  offering has unreliable `If-Match` and a monthly floor.
- **A synced folder (Dropbox, iCloud, Syncthing).** Almost no code, but no
  conflict detection codebox can act on, sync lag, absolute paths in
  `ssh_config`, and unreliable file permissions on keys.
- **The cloud as source of truth (tags, labels).** Hetzner labels can hold
  neither a key nor the full state, and Azure discovery was already lossy.
- **Syncing encrypted private keys.** Unneeded once Tailscale SSH carries
  everyday access.
- **A lock pushed to the repository.** A push is a compare-and-swap, so it
  would work, but it adds a round trip, and a stale lock to clean up, for a
  case that is rare and is now detected and recoverable.
