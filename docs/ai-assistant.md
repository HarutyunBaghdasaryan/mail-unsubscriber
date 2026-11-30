# Use mail-unsubscriber with your AI assistant

Ask your assistant (Claude Desktop, Claude Code, or any MCP client) to clean up your inbox in plain words.
The assistant does the work; **you stay in control**: nothing is unsubscribed until you confirm with Touch ID.

## What you can ask

| You say | What happens |
|---|---|
| "Scan my Gmail" | Reads new email headers and sorts the senders (seconds) |
| "Do a full rescan of my work mail for 60 days" | Reads everything again (can take a few minutes) |
| "Which promotions can I drop?" | Shows the senders that are safe to unsubscribe from |
| "Why is this sender unsure?" | Explains the checks for one sender |
| "Unsubscribe me from these 10 senders" | Re-checks them, then asks for **your Touch ID** before sending anything |
| "Sign me in to Outlook" | Opens the Microsoft sign-in page in your browser; you sign in |

## The 7 tools

| Tool | What it does | Changes anything? | Suggested setting in your assistant |
|---|---|---|---|
| `list_accounts` | Your signed-in mailboxes | No | Allow |
| `summary` | Counts per group and the biggest senders | No | Allow |
| `show` | Senders in a group, with filters | No | Allow |
| `explain` | Why one sender got its group | No | Allow |
| `scan` | Reads new email headers (or all, with `full=true`; `days` 1-90) | No (your mailbox is never changed) | Allow |
| `login` | Opens the provider's sign-in page | Saves a sign-in token in your Keychain | Ask every time |
| `run_unsubscribe` | Unsubscribes from exact senders you named (max 100) | Yes, after **your Touch ID** | Ask every time |

## How it keeps you safe

- **Touch ID on every unsubscribe.** The assistant cannot confirm for you. No setting turns this off.
- **Only proven senders.** Same checks as the command line: the sender passed DMARC and signed its one-click
  unsubscribe. Spam, phishing and unsure senders are never unsubscribed, even if the assistant names them.
- **Headers only.** No subjects, bodies, links or tokens ever reach the assistant.
- **Sign-in only when you ask.** `login` never opens a browser by itself, and never in unattended runs.
- **Work mailboxes are off for assistants by default.** Turn one on with `unsub agent on --account NAME`.

## Set it up (2 minutes)

1. Install with the MCP extra:
   ```sh
   uv tool install "mail-unsubscriber[mcp] @ git+https://github.com/HarutyunBaghdasaryan/mail-unsubscriber"
   ```
2. Add the server to your assistant:
   - Claude Code: `claude mcp add mail-unsubscriber -- unsub mcp`
   - Claude Desktop (`claude_desktop_config.json`):
     ```json
     { "mcpServers": { "mail-unsubscriber": { "command": "unsub", "args": ["mcp"] } } }
     ```
3. Set `login` and `run_unsubscribe` to "ask every time" if your assistant supports it.
4. Gmail only: sign-in from the assistant needs your Google app keys in the server's environment
   (`MAIL_UNSUB_GOOGLE_CLIENT_ID`, `MAIL_UNSUB_GOOGLE_CLIENT_SECRET`, see [gmail-setup.md](gmail-setup.md)).
   Or sign in once in Terminal: `unsub login --provider gmail`. Outlook needs nothing.

After an upgrade, restart the assistant (or its MCP server) so it sees new tools.

## If something fails

| Message | What to do |
|---|---|
| "Sign-in expired" | Ask the assistant to sign you in (`login`), or run `unsub login` in Terminal |
| "This needs a full scan" | Ask for a full rescan; it may take a few minutes |
| "Agent access is off" | Run `unsub agent on --account NAME` if you want the assistant to use that mailbox |
| A sender "failed" | Follow its hint: Substack at substack.com/settings, others via the unsubscribe link in the email, or try again later |
