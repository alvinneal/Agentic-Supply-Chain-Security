# Architecture

This document is for developers who change this code or plug it into
[Thrianta](https://github.com/alvinneal/Thrianta). It describes the code as it is,
with the reasons behind it and its known gaps. How to use the programs is in the
[README](../README.md).

- [The idea](#the-idea)
- [Code map](#code-map)
- [Rules the code keeps](#rules-the-code-keeps)
- [How a scan works](#how-a-scan-works)
- [The checks](#the-checks)
- [Approvals](#approvals)
- [How agentguard starts a server](#how-agentguard-starts-a-server)
- [The sandboxes](#the-sandboxes)
- [Starting an agent](#starting-an-agent)
- [Versions and rollback](#versions-and-rollback)
- [Files on disk](#files-on-disk)
- [Security model](#security-model)
- [Tests](#tests)
- [How to extend it](#how-to-extend-it)
- [Plugging it into Thrianta](#plugging-it-into-thrianta)
- [Where ASI04 stands](#where-asi04-stands)

## The idea

AI agents start programs written by strangers: MCP servers, plugins, hooks and
skills. The code answers three questions about them, in this order:

1. **What is it?** Trace each server and add-on to real files and hash them (SBOM).
2. **Is something wrong with it?** Known malware, look-alike names, unknown download
   sources, suspicious code.
3. **Is it still what the user approved?** If not, it does not start. If so, it starts
   with only the rights it was given.

No single check is trusted. The code scan can be fooled and malware lists are late,
so exact approval and the sandbox have to hold without them.

There are two programs, because reporting and blocking need different rights:

| Program | Does | Never does |
|---|---|---|
| `agentsbom` | reads files, reports, records approvals | use the network, start a program |
| `agentguard` | starts servers and agents, blocks, stops, restores, keeps the malware list | start what is not approved, ask anyone but npm and PyPI about a package by name, and them only in `approve` |

```mermaid
flowchart LR
    T[thrianta inventory export] --> B[agentsbom]
    B --> L[sbom library]
    G[agentguard] --> L
    L --> F[(files on disk,<br/>saved images)]
    L --> O[(OSV databases<br/>on disk)]
    B --> C[report or<br/>CycloneDX SBOM]
    B <--> A[(approvals.json)]
    G <--> A
    G --> S[sandbox or container<br/>with the server in it]
    G --> P[agent, such as claude]
```

## Code map

Go 1.26 or later, standard library only.

```
cmd/agentsbom/       the reporting program
  main.go            options, tables
  approvals.go       --approve and --check
cmd/agentguard/      the blocking program
  main.go            commands, approve, run, supervision, kill switch, log
  box_linux.go       sandbox: Landlock and seccomp (numbers of calls: box_linux_*.go)
  box_darwin.go      sandbox: sandbox-exec
  box_other.go       other systems: refuses to start anything
  docker.go          servers given as "docker run"
  agent.go           "start": checks an agent's add-ons, then becomes the agent
  stop.go            kill switch for running agents and plugins, malware found later
  proc_*.go          the programs that run
  malware.go         list of known malware: download, update, lookup at every start
  publisher.go       where packages were built, looked up at the approval
  keep.go            copies of approved versions, rollback
  addon.go           the same for plugins, skills and instruction files
  diff.go            what changed, line by line
  sign.go            "protect", and signing with ssh-keygen
internal/dialog/     reads and writes the approvals file, asks in the terminal
  signature.go       checks the signature of the approvals
  owner_*.go         who can change a file
internal/provenance/ checks signed records of npm and PyPI; no network
  trusted_root.json  the public keys of Sigstore
  provenancetest/    makes such records for tests, also wrong ones
sbom/                the library; reads files only
  sbom.go            types, Scan, ScanAddons
  env.go, fs.go      the user's folders; read-only file system
  inventory.go       reads a Thrianta inventory
  trace.go           command line -> package (npx, node, others)
  npm.go             npm packages, lockfiles, fingerprints
  python.go          uvx, uv, pipx, python, virtual environments
  container.go       what a "docker run" starts, system packages
  imagefs.go         a saved image as a file system
  addons.go          plugins, extensions, skills, hooks
  steering.go        instruction files, commands, subagents, settings
  models.go          Hugging Face, Ollama, LM Studio
  origin.go, known/  look-alike names, download sources
  osv.go, version.go known malware and vulnerabilities, version comparison
  code.go, lexer.go  suspicious code
  approvals.go       what was approved, and what differs
  launch.go          how to start exactly the files that were checked
  cyclonedx.go       CycloneDX 1.6 output
```

## Rules the code keeps

Keep these when you change something. The first is enforced by a test.

1. **`agentsbom` never links `net` or `os/exec`** (`TestNoNetworkNoExec`).
2. **Nothing found is started to identify it.** It could be malware. This holds for
   `agentguard` too: before an approval it only starts the user's own `docker`, to
   look up and save an image.
3. **What cannot be checked is said.** Use `Gaps` for blind spots, `Notes` for facts
   and `Reason` for a server that cannot be traced. Never drop one silently.
4. **When in doubt, do not start.** A damaged approvals file, a missing hash, an
   unreadable stop file or a sandbox that cannot be set up all end in a refusal.
5. **No secrets in output.** Command lines are stored only as a salted hash. Of an
   address, at most scheme, host and path are kept (`publicURL`); the source check
   shows only the host. A package named after an unknown option is not shown, since
   it could be that option's value.
6. **Files are hostile.** Sizes, counts, link depth and folders are limited, only
   regular files are opened, and paths are checked after following links. Text from
   packages goes through `dialog.Clean` before it reaches a terminal.
7. **A person approves.** Questions are asked on `/dev/tty`, not on standard input.
8. **Linux first, then macOS.**

## How a scan works

```mermaid
flowchart TD
    I[Server: command, arguments, folder] --> T[trace:<br/>which package does this start?]
    T -->|found| R[roots]
    T -->|not downloaded yet| N[planned packages,<br/>by name only]
    T -->|not possible| U[unresolved, with the reason]
    R --> C[closure:<br/>everything they load]
    C --> H[load each package:<br/>version, lockfile, fingerprint]
    H --> O[checkOrigin]
    N --> O
    O --> E[Report]
    U --> E
    E --> V[CheckVulnerabilities]
    E --> K[CheckCode]
```

`ScanAddons` calls `examine` for every server.

- **`trace`** works out what a command line would start, the way the real tool does:
  npx looks in the project, then among global installs, then in its cache; uvx has
  one environment per tool. The result is a `target`: root packages, notes, gaps,
  and in `start` the command that starts those files directly.
- **`closure`** follows dependencies as Node.js would find them. It also adds what
  lies in `node_modules` without being declared, because that can be loaded too.
  For a virtual environment, everything in it counts (`addEnv`).
- **Fingerprint**: a SHA-256 over the names and contents of all files of a package.
  npm's `integrity` covers only the downloaded archive, so it cannot show a later
  edit.
- **Containers**: `ReadImages` lays the layers of a saved image over each other and
  offers the result as an `FS`, so the same scanner runs inside it.
- **Add-ons**: `FindAddons` lists them, `ScanAddons` hashes them and also examines
  the servers they bring.

The most important types:

| Type | Is |
|---|---|
| `Server` | one MCP server, as an agent would start it |
| `Package` | one package, image, program or add-on part; the key is its real path |
| `Result` | what was found for one server: `Roots`, `Packages`, `Planned`, `Notes`, `Gaps` |
| `Addon` | a plugin, skill, instruction file, settings file or model |
| `Report` | everything of one scan |
| `Approvals`, `Status` | what was accepted, and how the report differs from it |
| `Launch` | how to start exactly what was checked, and which files that needs |

## The checks

| Check | Where | When | Effect |
|---|---|---|---|
| look-alike names | `lookalike` | every scan | warning |
| download source | `sourceNote`, `indexes` | every scan | warning |
| known malware | `CheckVulnerabilities` | with `--osv`; in `agentguard` at every approval and start | cannot be approved, does not start |
| known vulnerabilities | `CheckVulnerabilities` | with `--osv` | shown |
| suspicious code | `CheckCode` | with `--code`, and when approving with `agentguard` | warning |
| changed files | `Compare` | `--check` and every start | does not start |

A warning becomes a *finding* of the approval. The user sees it once; a finding that
is new after an update makes the approval invalid.

### Look-alike names and download sources (`origin.go`)

`checkOrigin` runs at the end of `examine`, for installed and for planned packages.
It writes to `Result.Notes`, which is how the warnings reach the report, the SBOM and
the approval without further code.

**Names.** `known/npm.txt` and `known/pypi.txt` are built into the program. A line
that starts with `!` is a name worth imitating. The others are only known to be
harmless and prevent false alarms. A name that is not on the list is reported if

1. it equals a `!` name when separators and the scope's `@` and `/` are left out
   (`crossenv`, `types-node`),
2. it equals the part after the scope of a known MCP server (`postmark-mcp`), or
3. it is one edit away from a `!` name: a character added, removed or changed, or two
   neighbours swapped (`oneEdit`). Only `!` names of 6 or more characters count here,
   because short names are alike by chance.

For a scoped npm name only the scope is compared, since only its owner can publish in
it. Names of the user's own local code (`Package.Local`) are skipped.

**Sources.** For npm the lockfile says where a package came from, for Python
`direct_url.json` does if it was not an index, for images the name does. The host is
compared with `registries` and `codeHosts`:

| Host | Result |
|---|---|
| public registry | nothing |
| code host, such as GitHub | note: lists of known malware do not cover it |
| any other, or an unusual port | warning |
| known, but `http` or `git` | warning: not encrypted |

Python installers do not record which index they used. So `indexes` reads what they
are told to use: options on the command line, settings files and environment
variables (`Env.Indexes`). For npm this is only done if the server is not installed
yet; otherwise the lockfile is the better source.

**Containers in `agentguard`** need their own call, `ImageNotes`: the image is
examined by its ID, and an ID does not say where the image came from.

### Known malware and vulnerabilities (`osv.go`)

`CheckVulnerabilities` gets a function that opens a database by name, and reads the
zip files of [OSV](https://osv.dev) record by record, on all processors. A record that
cannot be read is an error, since skipping it could hide something. Versions are compared by the rules of
each ecosystem (`version.go`). A planned package without an exact version is looked up
as malware only, and reported as *possible* if just some versions are affected.

### The malware list (`malware.go`)

`agentguard update` writes `malware/npm.zip` and `malware/PyPI.zip`: the `MAL-` records
of OSV, without what is not needed. They have the form of the OSV databases, so
`CheckVulnerabilities` reads them too. The time of the file is when it was last
compared with the source, and the comment of the zip is the time of its newest record.

`changes` reads OSV's `modified_id.csv`, newest first, up to two days before that time,
and loads the records that are new or changed. Withdrawn records are kept, and ignored
by the check. If a record cannot be loaded, only the older ones are added and the file
keeps its old time. So a list never has a hole that is later taken for complete. A list
is replaced as a whole, by renaming.

`refreshMalware` runs before the files are hashed, so that waiting for the network does
not lengthen the time between the check and the start. Several servers that start at once
share one update through a lock. The lookup takes about 0.4 seconds (M5).

### Publishers (`publisher.go`, `internal/provenance`)

A record is a statement about a file, signed with a key that lived for minutes. Its
certificate names the repository. `provenance` believes it only if

1. Sigstore's log signed a promise to hold this statement, signature and certificate,
   which gives the time
2. Sigstore's authority made the certificate, and it was valid at that time
3. a public list of certificates signed that it holds this one
4. the certificate's key made the signature
5. a known build service vouches for the repository: GitHub or GitLab, and for PyPI
   also a Google account

The repository is read from the certificate, never from what the registry says next to
it. Then `publisher.go` ties the record to this computer. For the server's own package it
downloads the archive, compares its hash with the record and its files with those
installed. For the others it compares npm's lockfile or PyPI's list with the record.

What was found is kept in `Approval.Publishers`, which the signature of the approvals
covers. A failure of the network changes nothing there.

Limits: the promise of the log is checked, not whether the log kept it. Records of the
new log of Sigstore (Rekor 2) are reported as not checkable. The files of dependencies
are not compared with the published ones. `trusted_root.json` has to be renewed when
Sigstore changes its keys; until then new records are reported as not checkable or not valid.

### Suspicious code (`code.go`, `lexer.go`)

`lex` first removes comments, joins split strings and resolves escapes, so that
`"child_" + "pro\x63ess"` is found as `child_process`. Then each `fact` looks for
something attacks do. A cheap word search runs before each regular expression. Most
warnings need two facts close to each other, such as reading an SSH key and sending
data. It finds known tricks only and never blocks by itself.

## Approvals

`Compare` turns a report into one `Status` per server and add-on: `new`, `approved` or
`changed`. `Approve` accepts exactly the state that was shown.

An `Approval` holds:

- `Parts`: `"npm lodash@4.17.21"` to the hashes of its files. The command line is a
  part as well, as a SHA-256 with the file's own random salt.
- `Findings`: the warnings and gaps the user knew about
- `Allow`: the rights `agentguard` gives the server

If the files changed but the version did not, that is reported first, as the clearest
sign of tampering. A finding that went away needs no new approval.

`ReadApprovals` treats anything odd as an error. A damaged file must not look like one
in which nothing was approved yet.

### Signature

`agentguard protect` turns this on. Two things must be out of reach of a program that
runs as the user: signing, which needs a passphrase or a touch, and the key to check
against, `/etc/agentguard/UID.pub`. `OnlyWritableBy` looks at that file and every folder
above it. If the key is there but cannot be read or trusted, nothing starts.

- The signature is in the format of `ssh-keygen -Y sign` and follows the JSON in the
  same file, so that one rename replaces both.
- `/usr/bin/ssh-keygen` signs, so this code never sees the secret key. It gets no
  `SSH_AUTH_SOCK`: an SSH agent would sign for any program without asking.
- `dialog.Read` checks the signature itself in Go, so no caller can forget it, and
  `agentsbom` still starts no program.
- `Kept` lists the SHA-256 of the notes about kept versions, so the signature covers
  them, and through their hashes the copies too. `signedOnly` leaves out all others.
- Signing comes before anything is written, and a rollback signs before it changes files.

Not solved: an older signed file can be put back. That needs a counter that the user
cannot turn back, such as one in a TPM or the Secure Enclave.

## How agentguard starts a server

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as agentguard run
    participant L as sbom library
    participant S as Server
    A->>G: run NAME -- npx -y some-server
    G->>G: not root, no rollback going on, not stopped
    G->>G: bring the malware list up to date, if it is old
    G->>L: PlanLaunch: trace and hash everything
    L-->>G: report, and the direct command
    G->>G: compare with the approval
    alt new, changed or not fully checkable
        G-->>A: refused, exit code 3, logged
    else approved
        G->>G: check the rights again, look for known malware
        G->>S: start in the sandbox
        loop every 500 ms
            G->>G: stopped by the kill switch, or known as malware by now?
        end
        S-->>G: ends
        G-->>A: its exit code
    end
```

- **`PlanLaunch`** returns the command for the checked files themselves. `npx` and
  `uvx` are never run, because they could download something else. `node` and `python`
  are hashed too, as packages of type `program`.
- **`approve`** does the same, adds `CheckCode` and, if asked, the malware check, shows
  everything and asks. Then it scans a second time: if a file changed while the
  question was on the screen or while the copy was made, nothing is approved.
- **`supervise`** starts the server in a process group of its own and ends the whole
  group when the server ends, a signal comes or it is stopped.
- **The kill switch** is a file in `stopped/`, one per server and `_all` for every
  server. Any answer other than "there is no such file" counts as stopped.

## The sandboxes

| | Linux | macOS | Container |
|---|---|---|---|
| Built with | Landlock, seccomp | `sandbox-exec` | Docker's own isolation |
| Needs | Linux 6.2, amd64 or arm64 | macOS | Docker on this computer |
| Files | own and system files; `--read`, `--write` | the same | only the image and approved folders |
| Start what it wrote | no | no | yes, but only inside the container |
| Network | none, or all with `--net` | the same | none, or `bridge` with `--net` |
| Environment | a short list and `--env` | the same | what the command names |

**Linux.** Landlock locks a thread, not another process. So `startBox` starts
`agentguard __box`, passes the plan through a pipe, and that process locks itself in
(`limitFiles`, then `limitCalls`) and becomes the server through `exec`. The seccomp
filter refuses calls that lead out of the sandbox or away from the kill switch:
`ptrace`, `mount`, `bpf`, `io_uring`, `setsid` and others. Local sockets are always
refused, as they lead to Docker or the SSH agent.

**macOS.** `profile` writes a policy that denies everything and then allows what is
listed. It has no rule against reading the arguments and environment of other
programs; `boxGap` tells the user so.

**Containers.** The given command is never run as it is. `parseDocker` accepts only
known options and refuses the rest. `container.start` builds a new command: the image
by its ID, `--pull=never`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, no
network. `checkMounts` refuses folders that are not the user's or lead to Docker's
socket. Each container has a label, so `stop` finds it even if `agentguard` was killed.

## Starting an agent

Plugins and hooks run inside the agent, so they cannot be started one by one.
`startAgent` therefore looks at everything the agent would load for this user and this
project, and only then replaces itself with the agent (`syscall.Exec`). New or changed
add-ons are shown and asked about; without a terminal it refuses. The agent's own
`MEMORY.md` changes all the time and is only counted.

The agent is not locked in. Since `agentguard` becomes the agent, the terminal works as
without it. Beside it runs a watcher, `agentguard __watch`.

### Ending an agent (`stop.go`)

`keepTrack` writes `agents/NUMBER.json` before the agent starts, and only then looks at
the kill switch again. So either `stop` finds the file, or the start finds the mark.

`members` decides what belongs to an agent: programs noted before, their children, and
process groups that one of them began. The watcher runs it every three seconds and
notes the result, because a program whose parent ended cannot be traced back later. A
program is named by its number and the time of its start, since numbers are used again.
The group of the agent itself only counts if the agent began it: else it could be that
of a script of the user. Environments of programs are never read, as they hold keys.

`endAgent` works from that file, so `stop` also works without the watcher. It asks with
`SIGTERM`, and after five seconds uses `SIGKILL` until nothing is left.

`watchMalware` serves both servers and agents: it looks every ten minutes whether the
list has changed, and only then checks again. A list that cannot be read stops new
starts, but ends nothing that runs.

`stopPlugin` renames the folder into `blocked/`. `withoutBlocked` leaves such add-ons
out of a scan, and refuses if one is there again.

## Versions and rollback

Every approval of a server copies its files into `store/`, each under its own SHA-256,
so versions share equal files. A `version` lists folders, files, modes and links, and
holds the approval that belonged to it. The last five are kept.

`rollback` first finds every problem before it changes anything: it checks each copy
against its hash and each folder against its old place. Then it marks the server as
stopped, waits for its end, moves the replaced files aside and puts the old ones back.
If that fails, the server stays stopped. Files are opened through `os.Root`, so a link
cannot lead a restore somewhere else.

Locks (`flock`) keep this safe: a running server holds a shared lock on its name, a
rollback needs that one alone, and the store has a lock of its own.

Not copied: images (Docker keeps them), servers that use shared Python packages,
`node` and `python`, and settings files, which can hold passwords.

### Add-ons (`addon.go`)

`Addon.Folders` names the files behind the fingerprints of an add-on, and
`Folder.Skips` leaves out the same as the fingerprint does. So a restored copy fits its
approval again. The rest is shared with servers. What differs:

- The name in the store is a hash of the key in the approvals, since that can be a path.
- `startAgent` copies all newly approved add-ons before it signs, and saves them after
  the approvals. `tidy` runs once at the end: earlier it would delete files of versions
  that are not saved yet.
- Nothing is stopped. If a restore fails half way, the files do not fit the approval,
  and the next start asks.
- `pointBack` changes the record of a plugin in Claude Code's `installed_plugins.json`,
  and leaves the rest of that file as it is. If the agent uses another folder and has no
  such record, the rollback is refused before anything is changed.

## Files on disk

| Path | Holds |
|---|---|
| `~/.config/agentsbom/approvals.json` | what was approved, and the signature |
| `~/.config/agentsbom/signing_key` | the key to sign with, encrypted, or a link to it |
| `/etc/agentguard/UID.pub` | the key that is trusted |
| `~/.config/agentsbom/stopped/` | the kill switch |
| `~/.local/state/agentsbom/launch.log` | starts, refusals, stops and rollbacks, one JSON object per line |
| `~/.local/state/agentsbom/servers/NAME/` | the only folder a server can write to by default |
| `~/.local/state/agentsbom/store/`, `versions/` | copies of approved versions |
| `~/.local/state/agentsbom/agents/` | agents that run, and what they started |
| `~/.local/state/agentsbom/blocked/` | plugins that were stopped |
| `~/.local/state/agentsbom/malware/` | the list of known malware |
| `~/.local/state/agentsbom/images/` | the packages in approved images |
| `~/.local/state/agentsbom/replaced/` | what a rollback moved aside |
| `~/.local/state/agentsbom/containers/` | which Docker program started a server's containers |
| `~/.local/state/agentsbom/locks/` | locks |

`XDG_CONFIG_HOME` and `XDG_STATE_HOME` are respected. No server can be given write
access to these folders.

## Security model

**Protects against**

- a server, or a package it loads, that was changed or replaced after the approval
- known malware, also before its first download and if it becomes known after the
  approval, if the list is current
- a malicious server that was approved: without extra rights it has no network, and
  cannot read the home folder. The agent's keys are not passed on, but on macOS a server
  can read them from the agent's own environment
- a project that brings its own hooks or plugins, if the agent is started through
  `agentguard`

**Does not protect against**

- malware that already runs as the user, outside the sandbox. It can edit the
  log, swap a file between the check and the start, or go around `agentguard`. It
  cannot change signed approvals without being noticed
- what a server does with rights it was given: `--net` is all or nothing
- servers and agents that are not started through `agentguard`, and remote servers
- flaws in the kernel, Docker, or the agent itself

## Tests

```sh
go test ./...                                            # everything without Docker
AGENTGUARD_DOCKER=1 go test ./cmd/agentguard             # also with the real Docker
```

| Test | Shows |
|---|---|
| `TestSandbox` | a hostile server tries to get out, with and without rights |
| `TestContainer` | the same in a real container |
| `TestRefuse`, `TestKillSwitch`, `TestPermissions` | what must not start, stopping, rights |
| `TestRollback`, `TestRollbackAttacks` | restoring, also when folders were swapped for links |
| `TestMalware...` | malware that becomes known later, and updates that fail or are hostile |
| `TestReal`, `TestForged` | real records of npm and PyPI, also with changed bytes, and forged ones |
| `TestPublisher...` | a publisher that changes, vanishes or cannot be checked, and changed files |
| `TestStopAgent`, `TestStopPlugin`, `TestMembers` | what is ended and what is not, with programs that detach or ignore signals |
| `TestSigned`, `TestSignedAgent`, `TestReadSigned` | forged, swapped and missing signatures, a wrong passphrase, changed copies |
| `TestSigner`, `TestReadKey` | the format, also with the real `ssh-keygen`; who can change the key |
| `TestAddon...` | copies, line diff and rollback of plugins, skills and instruction files, with links, damaged copies and signatures |
| `TestStartAgent` | add-ons are checked before the agent starts |
| `TestLookalike`, `TestSourceNote`, `TestOrigin` | names and sources, up to the approval |
| `TestAttacks`, `TestHarmless` | the code scan finds known tricks and leaves normal code alone |
| `TestHostile...` | damaged or malicious packages, images, databases and settings |

The sandbox tests need a real Linux 6.2 or later, or macOS. They have run on arm64 Linux
and on macOS. On amd64 Linux they have not run yet, only the other tests have, in an
emulator without Landlock. The container test has only run with Docker on macOS.

When you test a protection, also switch it off once and see the test fail.

## How to extend it

| To add | Change |
|---|---|
| a launcher, such as `bunx` | `command` in `trace.go`; return a `target` with `roots`, or `planned` if nothing is installed. Without `start`, `agentguard` refuses it |
| an agent for `agentguard start` | `agents` in `agent.go`, and where its add-ons are in `addons.go` and `steering.go` |
| a known name | a line in `sbom/known/`, with `!` if it is worth imitating. Look it up in its registry first |
| a trusted registry or code host | `registries` or `codeHosts` in `origin.go` |
| a code rule | a `fact` in `code.go`, an attack in `TestAttacks` and a harmless look-alike in `TestHarmless` |
| a Docker option | `parseDocker`, only if it cannot open a way out of the container |
| a right for servers | `Permissions`, `checkPermissions`, `describe`, and all sandboxes |

A new note or gap is a new finding for servers that are already approved, so they have
to be approved again. That is intended, but avoid changing the wording of old ones.

## Plugging it into Thrianta

- `sbom.FS` has the same methods as Thrianta's `fsview.FS`, so Thrianta can pass its own.
- `ReadInventory` reads `thrianta inventory export`. Inside Thrianta, `Server` values
  can be made directly from the inventory.
- The library prints nothing and returns a `Report`. It has no dependencies.
- `agentguard` should stay a program of its own: it needs `os/exec`, which Thrianta's
  discovery avoids on purpose.

## Where ASI04 stands

[OWASP ASI04](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/)
has nine guidelines. This is what the code covers.

| Guideline | Covered by | Still open |
|---|---|---|
| 1 Provenance, SBOM | inventory, SBOM, source check, signed records of where packages were built | many packages have no record; none are checked for plugins and images |
| 2 Dependency gatekeeping | exact approval, malware lists, look-alike names, warning if the publisher changes | it warns, the user decides |
| 3 Containment | sandboxes, containers | a run on real amd64 Linux |
| 4 Prompts and memory | hashes, scan for hidden text, line diff, rollback | memory is only counted; settings are not shown line by line |
| 5 Between agents | nothing yet | belongs in a tool gateway |
| 6 Checks at run time | all files are hashed and known malware is looked up at every start and while it runs | behaviour is not watched |
| 7 Pinning, rollback | exact hashes, diff, rollback | no copies of settings; rollback is by hand |
| 8 Kill switch | local servers, containers, agents, single plugins; malware that becomes known later | remote servers; an agent can get around it, as it is not sandboxed |
| 9 Zero trust | several layers, refusal when in doubt, signed approvals | the agent is not sandboxed; approvals are signed only after `agentguard protect` |
