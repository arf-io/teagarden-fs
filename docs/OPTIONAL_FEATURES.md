# Optional features of the teagarden binary

Nothing is deleted from TeaGarden because it is not ready: work that is not in
the default build lives behind a cargo feature. This page lists the features of
`teagarden-cli`, whether each is in the default build (`full`), and what a
build without it does. The help text below is the output of a build with
`--features bot,share-roster`; the default-build command reference is
[CLI_REFERENCE.md](CLI_REFERENCE.md).

| Feature | Default | What it adds | Notes |
|---|---|---|---|
| `dev` | on | `teagarden dev ...`, the encrypted block device and its NBD export | |
| `share` | on | `share grant`, `share import`, `share key generate/show` | Every share is read-only. A grant carries the volume's root key and **cannot be revoked**; see the security model. |
| `nzb` | on | `nzb download`, an NZB/Usenet downloader | Verifies each yEnc part's size and CRC-32; a missing or damaged article fails the download and writes no file. |
| `bot` | **off** | `bot start`, the role-based (RBAC) Telegram control bot | Its file and volume commands call the REST API (`restore/api-services`). Without that API they answer with an error. Switch it on by default when `teagarden serve` ships in the same build. |
| `share-roster` | **off** | `share create/list/revoke/invite/accept` | **Bookkeeping only**: rows in the volume's local roster. They grant and revoke nothing; each command's help and output says so. A grant cannot be revoked because the recipient holds the volume root, and `device revoke` cuts off installations, not roster entries. |
| `key-rotation` | off | Experimental portable root rotation | Unchanged by this page. |

The `teagarden-mcp` binary (a Model Context Protocol server over stdio) is a
separate crate of the workspace, not a feature of `teagarden`.
`teagarden-stack-test` (an S3 end-to-end stack test) is not built until the S3
gateway is in the workspace.

## `teagarden bot start`

```text
Start the RBAC Telegram control bot and poll until Ctrl+C or SIGTERM.

The bot token comes from @BotFather. Pass it with `--token-file` (or the TEAGARDEN_BOT_TOKEN environment variable) rather than `--token`, so it stays out of the process list. The role store is a JSON file that records who holds the owner, admin and member roles. Commands that list files or volumes need the REST API at `--api-url`; without it those commands reply with an error and the role commands still work.

Usage: teagarden bot start [OPTIONS] --owner-id <OWNER_ID>

Options:
      --token <TOKEN>
          Telegram bot token (from @BotFather). Prefer `--token-file`
          
          [env: TEAGARDEN_BOT_TOKEN=]

  -v, --verbose
          Enable verbose logging (sets RUST_LOG=debug)

      --token-file <PATH|->
          Read the bot token from this file (`-` reads stdin)

      --owner-id <OWNER_ID>
          Telegram user ID of the bot owner (gets the Owner role)
          
          [env: TEAGARDEN_BOT_OWNER_ID=]

      --role-store <ROLE_STORE>
          Path to the role store JSON file
          
          [default: ~/.local/share/teagarden/bot-roles.json]

      --api-url <API_URL>
          Base URL of the TeaGarden REST API
          
          [default: http://127.0.0.1:8080]

      --api-token <API_TOKEN>
          Bearer token for the REST API
          
          [env: TEAGARDEN_API_TOKEN=]
          [default: ""]

  -h, --help
          Print help (see a summary with '-h')
```

## `teagarden share` with the roster verbs

```text
Share a volume: grant real cryptographic access (`share grant`), import a grant (`share import`), and manage your identity key (`share key`)

Usage: teagarden share [OPTIONS] <COMMAND>

Commands:
  grant   Grant real cryptographic access to a volume: produce a recipient-encrypted grant that lets them open it with NO password of yours. Wraps the volume key hierarchy root to the recipient's public key (from `share key show`). This is an IRREVOCABLE bearer capability — `key rotate` does not evict a holder; only moving the data to a new volume does. Every share is read-only in 1.0; read-only is client-enforced, not a cryptographic barrier (the holder has the key). A share shows the snapshot the grant names and does not follow the owner's newer ones until it is re-imported from a new grant
  import  Accept a grant produced by `share grant`: materialize the volume locally so you can mount it. Needs your identity key (`share key generate`) and asks for a NEW local passphrase to protect your copy. No owner password needed. The exact fingerprint printed by the owner is mandatory and must arrive over a separate authenticated channel
  create  Roster only: record a share entry in the volume's local roster. Grants nothing; use `share grant` for real access
  list    Roster only: list the entries of this computer's roster for a volume
  revoke  Roster only: mark a roster entry inactive. Does NOT revoke access
  invite  Roster only: record an invite in the local roster. Grants nothing
  accept  Roster only: redeem an invite code into this computer's roster. Grants nothing
  key     Identity key management for post-quantum key exchange
  help    Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose  Enable verbose logging (sets RUST_LOG=debug)
  -h, --help     Print help

Roster only: record a share entry in the volume's local roster. Grants nothing; use `share grant` for real access.

Writes one row to this computer's copy of the volume's roster table. Nobody gains or loses the ability to decrypt anything: the access label is not enforced, and a recipient key given here is wrapped into the row but no command opens it. Built only with the `share-roster` cargo feature.


Roster only: mark a roster entry inactive. Does NOT revoke access.

The holder of a grant, the volume password or a recovery sentence keeps full cryptographic access: a grant carries the volume root key and cannot be recalled, and `device revoke` applies to installations, not to roster entries. Built only with the `share-roster` cargo feature.


Roster only: record an invite in the local roster. Grants nothing.

Prints a signed invite code that only this computer's roster can redeem (`share accept`). Expiry and max-uses are enforced only against this roster, never against a recipient's computer. To give someone real access, use `share grant`. Built only with the `share-roster` cargo feature.


Roster only: redeem an invite code into this computer's roster. Grants nothing.

Opens the volume with the owner's credential on THIS computer, so it works only where the volume already exists. For real access on another computer use `share import`. Built only with the `share-roster` cargo feature.

```
