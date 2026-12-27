# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities **privately**, using GitHub's
"Report a vulnerability" button on this repository's **Security** tab
(private vulnerability reporting). Keep exploits, secrets, volume material and
anything that identifies a user out of public issues.

Reports are acknowledged within 7 days. Fixes for confirmed issues are
released as patch versions and described in [`CHANGELOG.md`](CHANGELOG.md).

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| < 1.0 | No |

## What TeaGarden protects, and what it does not

The security model, cryptographic design and limits are documented
in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md). In short: Telegram stores
only ciphertext and never receives your keys. Telegram sees your account, about how
much you store, which size bucket each stored document fell in, and when you read or
write. Two things it sees exactly. One is a group title you choose yourself with
`--group-name`: Telegram and everyone in the group read it as you typed it. The other is
the size of each block (its plaintext plus 40 bytes) of a volume from before 1.0 that
`key rotate` re-encrypts: programs that old cannot open a sealed document. The command
says so and asks before it uploads anything.
