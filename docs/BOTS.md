# Storage bots

A storage bot is an extra Telegram bot account that uploads for a volume in
parallel with your own login. Bots are optional: every volume works with your
login alone.

What a bot does and does not do:

- Only legacy and block-transport volumes use bots. File contents of the default
  1.0 TGFV volumes are uploaded through your user session (see
  [OBJECT_FORMAT.md](OBJECT_FORMAT.md)).
- A bot only posts. Downloads and deletes always go through your login.
- A bot is an administrator of the storage group with post rights and nothing
  else, under an ordinary administrator title, and has a human-style display
  name. Both come from random lists.
- Its token is recorded as the next `TELEGRAM_BOT_TOKEN_N` in the `.env` file of
  the configuration directory (mode 0600). A mount reads `TELEGRAM_BOT_TOKEN_1`,
  `_2`, ... and stops at the first gap. A bot serves every volume in the group.
- A token is never printed, logged or put in an error message.

## Adding bots

There are two ways to get a bot into the group. Both end in the same steps.

### Create them for you: `volume create-bots`

```bash
teagarden volume create-bots personal --count 3
```

The command talks to @BotFather through your own Telegram login, the way you
would by hand: `/newbot`, a display name, a username, and BotFather answers with
the token. Each new bot then goes through the `volume add-bot` steps below.

- Display names and administrator titles come from the same random human-style
  lists as `volume add-bot`.
- A username is a random, ordinary-looking handle (a first name and a surname
  or initial, a word, sometimes two digits; lower case or CamelCase) that ends in
  "bot", as BotFather requires. It is not derived from anything about the
  volume or TeaGarden. When BotFather says a username is taken or invalid, the
  command tries another, up to five in a row.
- `--count N` is the number of bots to add to the group in this run (1 to 20),
  counting a bot an interrupted run left behind.
- `--reuse` first takes bots this command created earlier that are no longer in
  the group's `.env`, for example after `volume remove-bot`, before it creates
  new ones. See "Reusing bots" for what that does to their tokens.

**Limits you should know about**

- BotFather allows 20 bots per account (Telegram Premium raises it). At the
  limit the command stops with an error that says so. Delete a bot you no longer
  use in @BotFather, or use bots you already have with `volume add-bot`.
- Telegram may rate-limit, or restrict, an account that creates bots quickly.
  Create the few bots you need rather than twenty.
- BotFather rate-limits `/newbot`. When it answers "too many attempts, try
  again in N seconds", the command waits exactly N seconds and goes on. A wait
  of more than 15 minutes stops the command and prints the number, so you can
  run it again later. Flood waits, help-menu restarts and username retries are
  each bounded, so a persistent refusal ends in an error and does not loop.
- The command sends one message at a time and waits for BotFather's reply
  before it sends the next, with a fixed 2 second minimum between messages.
  There are no random delays, and the command does not try to look like a
  person. It works at the pace BotFather and Telegram set, which is why a run
  creating several bots may take a while.

**What BotFather's replies must look like.** The command reads BotFather's
replies as text. They are matched on the wording BotFather used when this was
last checked against the live service (flood wait, help menu, name prompt, the
success reply with the token, "already taken"); the wording of the limit
refusal, of `/token`, and of the username-invalid replies has not been confirmed
against the live service in this project. A reply the command does not
recognise stops it with BotFather's own words in the error (with any token
removed), so a change in wording shows up as an error, not as a wrong result.

**If the command is interrupted**

A username is written to `botfather.json` (in the configuration directory, mode
0600, no tokens) before it is sent. If the command is killed or loses its
connection after BotFather created the bot but before the bot was registered,
the next `volume create-bots` finds the name in that file and asks BotFather
for the bot's token with `/token`, then registers the bot. BotFather lists only
bots your account owns, so a name that someone else holds is dropped. A name
BotFather does not list was never created and is dropped too.

`/token` issues a **new** token for the bot and revokes the old one. That is
harmless here, because the bot is brand new and nothing uses its token, but it
is why the command never does this for a bot it did not create. The behaviour of
`/token` is from Telegram's description of the command
(https://core.telegram.org/bots/features), not from a run of this command
against the live service.

**Reusing bots**

`--reuse` looks only at bots this command created (they are listed in
`botfather.json`) and that have since left the group's `.env`. For each it asks
BotFather for a token with `/token`, which revokes the one the bot had, so a copy
of the old token somewhere else stops working. The command never touches a bot
it did not create: it does not read `/mybots` and does not offer your other bots
to the group. Adopting a bot that you made by hand is `volume add-bot`.

Only one `create-bots` runs at a time (an exclusive lock on the record).

### Add one you made yourself: `volume add-bot`

Create the bot in @BotFather, put its token in a file, and run:

```bash
teagarden volume add-bot personal --token-file ~/bot.token
```

The token is read from the file or from stdin (`--token-file -`), never from the
command line. The command, in order:

1. checks the token's shape and that the volume has a storage group;
2. validates the token with the Bot API (`getMe`);
3. sets a random human-style display name (`setMyName`; the description stays
   empty);
4. invites the bot to the group and makes it an administrator with post rights
   only and a random ordinary title, through your own login;
5. records the token as the next `TELEGRAM_BOT_TOKEN_N`, under a lock and with
   an atomic write.

A username that contains "teagarden", "storage", "relay", "vault" or "sync", or
looks like `adjective_noun_number_bot`, gets a warning: the username is chosen
in @BotFather and a bot's username cannot be changed afterwards.

Running it again for a bot that is already added updates its title and display
name and leaves the recorded token as it was.

## Removing a bot

```bash
teagarden volume remove-bot personal --bot-id 123456789
```

The bot leaves the group, its `.env` line is removed and the later ones are
renumbered. The token still works until you revoke it in @BotFather (`/revoke`).
