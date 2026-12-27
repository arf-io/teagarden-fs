# Creating a storage bot by hand (for `volume add-bot`)

This is an **optional** step, separate from [TELEGRAM_SETUP.md](TELEGRAM_SETUP.md).
You do **not** need it to create, mount or use volumes. `volume create` and
`dev create` use only your own Telegram login (your MTProto session), and so does
every mount.

A storage bot adds a parallel *upload* session. With one or more registered,
block uploads are spread across your own session and the bots, which speeds up
large writes. Downloads and deletes always go through your own session.

teagarden does **not** create bot accounts for you. The pre-1.0 `volume add-bots`
command drove @BotFather from your account with randomized "human-like" delays
so the automation would look like a person. That is evasion of Telegram's
automation detection, so it was removed and does not ship. You create each bot
yourself, in the Telegram app, as described below.

---

## 1. Create the bot in @BotFather

1. In the Telegram app (phone, desktop or web), search for **@BotFather** (it
   has a blue checkmark) and open a chat with it.
2. Send `/newbot`.
3. Choose a display name. It does not need to mention teagarden, and there is
   no reason for it to.
4. Choose a username. It must be unique across Telegram and end in `bot`.
5. BotFather replies with the bot's token, which looks like
   `<digits>:<letters, digits, _ and ->`.

The token **is** the bot's password: anyone holding it can post as the bot.
Do not paste it into a terminal command line, a chat or version control.

## 2. Save the token to a private file

Write the token to a file only you can read, without putting it in your shell
history. For example, open an editor on a new file, paste the token, save it,
then run:

```bash
chmod 600 bot1.token
```

## 3. Register it

```bash
teagarden volume add-bot <volume> --token-file bot1.token
# or from stdin, e.g. from a password manager:
#   pass show teagarden/bot1 | teagarden volume add-bot <volume> --token-file -
```

`add-bot` takes the token only from a file or stdin. There is no command-line
form. It:

1. checks the token's shape;
2. checks that the volume has a Telegram storage group and that you are logged in
   (`teagarden auth login`);
3. validates the token with the Bot API `getMe`;
4. through **your** session, invites the bot to the storage group and makes it an
   administrator with the minimum rights (post messages, and no other right);
5. records the token as the next free `TELEGRAM_BOT_TOKEN_N` in the config `.env`
   (mode 0600, written atomically under a lock, every other line kept as it was).

It prints the bot's `@username` and numeric id, never the token. Remount a
volume to start using the bot. All volumes share one storage group, so a bot
serves all of them. Once you are done, you can delete `bot1.token`: the token
now lives in the `.env`.

## Removing a bot

```bash
teagarden volume remove-bot <volume> --bot-id <numeric id>
```

The bot leaves the storage group, its `.env` entry is deleted, and the remaining
`TELEGRAM_BOT_TOKEN_N` entries are renumbered so they stay contiguous (the mount
path stops reading at the first missing number). Then, in @BotFather, send
`/revoke` (or `/deletebot`) for that bot so the token stops working.

To do it by hand instead: delete the line from the `.env`, renumber the remaining
`TELEGRAM_BOT_TOKEN_N` lines so they run 1, 2, 3 ... with no gap, remove the bot
from the group in the Telegram app, and revoke the token in @BotFather.

## If a token leaks

Send `/revoke` to @BotFather for that bot. That issues a fresh token right away.
Put the new token in a file and run `volume add-bot` again: a new token for an
already registered bot replaces the old one in place.

## Rules of thumb

- Each bot posts as an administrator of your storage group. Only add bots you
  created and control.
- Shell environment variables override the `.env`. If `TELEGRAM_BOT_TOKEN_1`
  and so on are also exported in your shell, those values are the ones used.
- Using Telegram as bulk storage may violate its Terms of Service. See the
  disclaimer in the [README](../README.md).
