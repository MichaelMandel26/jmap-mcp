# jmap-mcp

A restricted fork of [jmap-rmcp](https://github.com/EmilLindfors/jmap-rmcp) for one person: Claude reads
and sorts the owner's mail, writes drafts, and keeps their calendar and contacts, but it cannot send anything.
The next section is about this fork. Everything after it is upstream's README, and where the two differ,
the next section holds.

## This fork

**What Claude can do.** Read, search, mark and move mail, move mail to the trash, write drafts, add events,
tasks and contacts, mark tasks as done, import bookings from mail, and check for news on a schedule (`whats_new`).

**What asks the owner first.** Changing or deleting a contact, an event or a task, whether the assistant or an email wants
it, and adding anything to a calendar or address book that other people can read. The question shows the whole
change. When nobody can be asked, as in a scheduled run, these fail. Upstream lets the assistant confirm for the
user then; this fork does not.

**What is left out.** Sending, invitations and replies to them, the automatic reply, Sieve filters, sharing,
permanent deletion of mail, new folders (in Stalwart, whoever may create one may also share it), file storage and
the S3 archive. The tools are a fixed list in
[`src/tools/policy.rs`](src/tools/policy.rs): no setting widens it, and a tool that upstream adds stays out until
it is listed there.

**Who gets in.** One owner, through Claude. The owner signs in at their own mail server, which is asked only who
they are. Applications other than Claude's, and other people, are turned away.

**The mail server has the last word.** The mailbox is read with an app password that Stalwart itself keeps from
sending. When it starts and on each call, this server asks Stalwart what the app password may do, and refuses to
work if that is anything beyond the list below. This needs Stalwart; other mail servers cannot be asked.

**What to know in Stalwart.** It empties the trash by itself, by default after 30 days, so mail that Claude moved
there is gone then unless somebody looks before. It also sends the reminders of events by email when a calendar
file asks for that. This server leaves such reminders out, but another program that adds the file does not: leave
`allowExternalRcpts` of its `CalendarAlarm` settings off, as it is by default. Mail moved to a folder that the owner
shared is seen by those it is shared with.

### Tasks

Tasks are kept in the calendars, where programs that speak CalDAV see them too (Stalwart keeps them as VTODO).
`list_tasks`, `create_task`, `complete_task` and `update_task` are this fork's own; `delete_event` deletes tasks as well.
Tasks that repeat can be made only in another program. They are shown here, but not marked as done, because that
would mark every date. Stalwart's JMAP has no completion date: a task finished here has none, and one
finished in another program and opened again here may keep its old one.

### Labels

`update_emails` adds and removes labels, and `search_emails` finds emails by label. A label is an IMAP keyword, which
programs such as Thunderbird show as a tag. Keywords that begin with `$` stay out of reach, because mail servers and
programs give them a meaning, such as spam. Thunderbird's own five tags are among them, tags made there are not.

### The app password

Create an app password for the owner's account in Stalwart, and have its permissions *replaced* by those in
[`deploy/app-password-permissions.txt`](deploy/app-password-permissions.txt). It is a list of what is allowed, so
what a later Stalwart version adds stays forbidden. Do not take the permissions away from the account itself:
then its owner could not send either.

The list also leaves out creating app passwords and API keys; with those, the access could give itself more rights.

Over JMAP, signed in as the owner, the request is this one, with every permission of the list set to `true`:

```json
["x:AppPassword/set", {"accountId": "…", "create": {"p": {"description": "Claude",
  "permissions": {"@type": "Replace", "permissions": {"authenticate": true, "jmapEmailGet": true}}}}}, "0"]
```

### Settings

| Variable | Description |
|---|---|
| `JMAP_MCP_PUBLIC_URL` | Address of this server, such as `https://mcp.example.com` |
| `JMAP_MCP_OWNER` | Email address of the owner |
| `JMAP_MCP_OWNER_SERVER` | Address of their mail server, such as `https://mail.example.com`. Given here rather than looked up in DNS, because it says who the owner is and gets the app password |
| `JMAP_MCP_OWNER_APP_PASSWORD_FILE` | File with the app password |
| `JMAP_MCP_ALLOW_CLAUDE_CODE` | `true` also lets Claude Code sign in. Off by default: its redirect goes to a port of the computer it runs on. Turning it off again ends its access |

`JMAP_MCP_ENABLE_SEND` and the settings of agents stop the server with an error. The static mode and `stdio` still
work, with the same tools and the same check of the app password.

To end Claude's access at once, delete the app password in Stalwart.

### Tests

`cargo test` runs the unit tests. [`scripts/e2e/owner_test.py`](scripts/e2e/owner_test.py) runs the server as above
against a real Stalwart with made-up mail, and checks each of the promises here. `scripts/e2e/run.sh` holds
upstream's own tests, built with the `upstream-tests` feature, which brings the left out tools back and does not
compile in a release build.

---

# Upstream: jmap-rmcp

An MCP server that gives AI assistants (Claude, and any other MCP client) access to a JMAP
mailbox, calendars and contacts. It is built for [Stalwart](https://stalw.art) and works with any
JMAP server (RFC 8620/8621, with JMAP Calendars and JMAP Contacts / RFC 9610 where the server has them).
It serves MCP over **Streamable HTTP**, so assistants can reach it remotely, or over stdio.

This is a Rust port of [kOlapsis/jmap-mcp](https://github.com/kOlapsis/jmap-mcp) built on the
official Rust SDK ([rmcp](https://github.com/modelcontextprotocol/rust-sdk)). It keeps the
upstream tool set, its OAuth bridge and its `JMAP_MCP_*` settings, and adds a static-credentials
mode plus calendar and contact tools.

An assistant can, for example, read an airline's booking email and put the flights in the
calendar (and move or cancel them when the schedule-change email arrives), or add a birthday to a
contact with a yearly reminder.

## Three ways to run it

| Mode | Who signs in | When to use it |
|---|---|---|
| **OAuth bridge** (default) | Each user signs in with their own mail account on the mail server's login page. | A server for several people, or for clients like claude.ai that expect OAuth. No mail password ever reaches the bridge or the assistant. |
| **OAuth bridge with agents** | As above, and an agent signs in as itself, with a service account at your OpenID Connect provider. Each person allows it on a page of the bridge. | An agent that runs unattended for several people. It holds no sign-in of theirs. See [Agents that sign in as themselves](#agents-that-sign-in-as-themselves). |
| **Static credentials** | You configure one mailbox (a Stalwart app password or a JMAP token). MCP clients present a bearer token you choose. | A personal server for your own mailbox. The simplest setup. |

All of them serve MCP at `https://<your host>/mcp`.

## Tools

| Tool | What it does |
|---|---|
| `list_accounts` | Connected accounts; choose the default |
| `list_mailboxes` | Folders with paths, roles and counts |
| `search_emails` | Search by text, sender, recipient, subject, folder, dates, flags, label, attachments |
| `get_email`, `get_thread` | Full message or conversation, HTML converted to text |
| `get_attachment` | Text inline, images as images, a PDF as its text (a scan as the file itself), larger files as a short-lived signed link |
| `archive_attachment` | Copies an attachment into an S3 bucket under the SHA-256 of its bytes (the bytes never pass through the assistant) and returns its address, `s3://<bucket>/<sha256>.<ext>`. Offered only when an archive is configured |
| `update_emails` | Mark read/unread, flag/unflag, add and remove labels |
| `move_emails`, `create_folder` | Organize mail |
| `delete_emails` | Move to trash, or delete permanently after confirmation |
| `create_draft` | New message, reply or reply-all, with attachments |
| `send_email` | Only with `--enable-send`. Every message is confirmed by the user first |
| `list_identities` | Sender identities (needs JMAP submission) |
| `vacation_response` | Read or change the automatic reply (confirmed) |
| `sieve_scripts` | List, read, validate, save, activate and delete Sieve filters (changes are confirmed) |
| `suggest_filters` | Rules learned from filing: when three or more emails from the same sender or mailing list were moved to the same folder with `move_emails` within 30 days, proposes a Sieve rule that files them on delivery. Installing one adds it to the active script after confirmation; a declined rule is not suggested again |

Calendar (when the server supports JMAP Calendars):

| Tool | What it does |
|---|---|
| `list_calendars` | Calendars with their time zones; which one is the default; who each is shared with; and calendars others share with the user, with their owner |
| `search_events` | Events in a time range (default: the next 30 days) and/or by text, sorted by start |
| `get_event` | One event in full: participants, links, recurrence, reminders |
| `create_event` | New event: local times plus an IANA time zone, a separate end time zone for flights, all-day dates, locations, reminders, simple recurrence. Likely duplicates are refused. With `invite`, invitations are sent (confirmed) |
| `update_event` | Move, retitle or change an event; only the fields given change. `invite` adds people. Changes to an event the user organizes are sent to its participants (confirmed) |
| `delete_event` | Delete events, after confirmation; participants of an event the user organizes are told it is cancelled |
| `respond_to_invitation` | Accept, tentatively accept or decline an invitation; the reply goes to the organizer (confirmed) |
| `find_free_time` | When the user and other people are all free, from free/busy information (never event details), within given hours of each day |
| `share_calendar` | Share a calendar with someone, as free/busy, read or write, or stop sharing (confirmed) |
| `calendar_notifications` | Events others added, changed or removed in shared calendars, invitations, and calendars or address books shared with the user; dismiss when dealt with |

Contacts (when the server supports JMAP Contacts):

| Tool | What it does |
|---|---|
| `list_address_books` | Address books; which one is the default |
| `search_contacts` | By text, name or email address |
| `get_contact` | One contact in full |
| `create_contact` | New contact with emails, phones, birthday, organization, address, note. A contact with the same email address is not created twice |
| `update_contact` | Change a contact; add or remove emails and phones, set or clear the birthday. `add_birthday_event` also puts a yearly all-day birthday in the calendar (once) |
| `delete_contact` | Delete contacts, after confirmation |
| `share_address_book` | Share an address book with someone, read or write, or stop sharing (confirmed) |

File storage (when the server offers JMAP FileNode, as Stalwart does; the same files are reachable over WebDAV):

| Tool | What it does |
|---|---|
| `list_files` | A folder by path (`Documents/Receipts`), with types, sizes and dates |
| `search_files` | By name (substring or `*` pattern) and/or text in names and contents, within a folder or of one media type |
| `get_file` | Text inline, images as images, a PDF as its text (a scan as the file itself), other files as a short-lived signed link |
| `save_attachment_to_drive` | Copies an email attachment into a folder on the server (the bytes never pass through the assistant), creating the folder if needed. A file of the same name is never overwritten: one of the same size counts as already saved, otherwise the call fails unless `on_conflict` is `rename`. With `storage`, it goes to a shared storage |
| `create_drive_folder`, `move_file` | Organize files and folders |
| `delete_file` | Delete a file, or a folder (non-empty only with `recursive`), after confirmation |

`storage` on any of these tools names the file storage of a group, or of someone who shares theirs;
`list_files` lists the ones the user can open as `shared_storages`. What is saved there is open to
everyone in the group. With `JMAP_MCP_FILES_URL` set, each file comes with a `link` a person can
open in a browser, signing in with their own mail account. Stalwart serves files this way, but
no folder listing, and it marks them with a `sandbox` policy: Safari before 18.4 does not load such a
PDF (WebKit bug 284594).

From an email:

| Tool | What it does |
|---|---|
| `import_from_email` | Reads `.ics` and `.vcf` attachments (or inline invitations) of an email. Events are matched by UID: a new booking is created, a schedule change updates the same event (keeping the user's reminders), an older copy is left alone and a cancellation marks the event cancelled. Imported events are private copies: attendees and organizer are dropped and no invitations or replies are sent. vCards whose email address is already known are reported, not duplicated |

For agents run on a schedule:

| Tool | What it does |
|---|---|
| `whats_new` | What arrived since the last check of a named checkpoint: new emails (leaving out Sent, Drafts, Trash and Junk), and optionally calendar events and contacts added, changed or removed. With `mailbox`, only emails that arrive in or are moved into that folder. Emails with calendar or contact attachments are marked `importable` |
| `mark_handled` | Moves the checkpoint past a `whats_new` result. Until then the same items are reported again, so a run that stops half-way loses nothing |

### A household calendar

- **Shared calendars and address books.** A calendar someone shares with the user is listed with its
  owner, and its id (and the ids of its events) look like `account/id`. The user can search, add and
  change events there like in their own calendars; contacts in shared address books work the same way.
- **Who people are.** Sharing and free/busy need the other person's account on the same mail server.
  Stalwart refuses directory queries by default, so a person can be found once they have shared
  something with the user (the usual case in a household: each shares their calendar with the other
  once), or when an administrator enables directory queries.
- **Invitations.** Events stay private unless `invite` lists people. Invitations, changes sent to
  participants, cancellations and replies to invitations are outgoing messages: like `send_email`
  they need `--enable-send` and the user's confirmation. People on the same Stalwart server get the
  invitation straight into their calendar; others get an email.
- Events added with `import_from_email` are private copies, so there is nothing to answer there:
  answer the original invitation, which Stalwart files in the calendar when it arrives.

When a booking email has no attachment, the assistant reads it with `get_email` and calls
`create_event` itself; the server instructions tell it how to give flight times in the departure
and arrival time zones.

The server only lists the tools the mail server supports. Sending, permanent deletion and
automatic-reply or filter changes always ask the user first:

- with MCP elicitation, for clients that support it;
- with multi-round-trip requests (`input_required`) for clients on protocol `2026-07-28`;
- otherwise, the tool asks the assistant to show the user what will happen and call again with `confirm: true`.

Email content, and event or contact text that may come from others, is labelled as untrusted
data in the tool descriptions, to blunt prompt injection.

## Automating: handle new mail on a schedule

The server remembers where each checkpoint left off, so a scheduled agent (for example one run every
hour) needs no memory of its own. A prompt for such a run could be:

> Call whats_new with checkpoint "household". For each email marked importable, call
> import_from_email. For other emails that announce an appointment, a booking or a birthday, add it
> with create_event or update_contact. Then call mark_handled with the token, and call whats_new
> again if it says more items are waiting.

Tips:

- Give each automation its own checkpoint name; checkpoints are kept per user and mail account.
- A Sieve filter (`sieve_scripts`) can sort bookings into a folder such as "To calendar"; a
  checkpoint with `mailbox: "To calendar"` then sees only those, including emails moved there by hand.
- The first check reports mail from the last 24 hours (or since `first_check_since`).
- When mail is often filed by hand, `whats_new` lists `filter_suggestions`: the agent can offer the
  user a Sieve rule (`suggest_filters`) so the server files such mail itself.
- Delivery is at least once: an email can come back if a run stops before `mark_handled`. The
  import and create tools refuse duplicates, so handling it twice is harmless.
- Checkpoints are stored in the database in the data directory (in static and stdio modes too, when
  the data directory is writable; otherwise in memory until the server restarts).

### With korps, in a Matrix room

[korps](https://github.com/EmilLindfors/korps) runs an agent from a TOML file, and its
`korps-matrix` bridge puts that agent in a Matrix room and sends it prompts on a cron schedule.
`korps-matrix/examples/mail/` there is a ready setup over this server in static mode: it checks the
inbox every half hour with `whats_new`, posts only when something needs you, and brings
confirmations (permanent deletion, sending, filters, the automatic reply) to the room, where you
answer `yes`. korps speaks MCP `2026-07-28`, so confirmations travel as `input_required`.

### Being told when there is something new

Instead of running on a schedule, an agent can be woken when a checkpoint has news. The resource
`jmap-mcp://changes/{checkpoint}` says whether `whats_new` has anything for that checkpoint, and
clients can subscribe to it: with `resources/subscribe`, or with `subscriptions/listen` from
protocol 2026-07-28 on. The server then sends `notifications/resources/updated` for the resource,
and the agent calls `whats_new` with that checkpoint, which stays the one place that says what changed.

- While a subscription is open, the server watches the mail account over JMAP push (the session's
  event source) for changes to emails, mailboxes, calendar events and contacts.
- After a change it checks what `whats_new` would report, without moving the checkpoint, and
  notifies only when that holds something it has not announced yet. Flag changes, the assistant's
  own edits and mail in Sent, Drafts, Trash or Junk wake no one. When mail is already waiting at
  subscription, the first notification comes at once.
- A burst of mail gives one notification, or a few: notifications of one subscription are at least
  10 seconds apart, and the first comes about 2 seconds after the change.
- A dropped event source is opened again, and each reconnection counts as a possible change, so
  mail that arrived in between is not missed. A server without an event source is checked every minute.
- Add `?account=<email>` when several accounts are connected, and `?include=mail,calendar,contacts`
  for a checkpoint that `whats_new` has not used yet (afterwards it follows what `whats_new` last
  included). Subscribe after the first `whats_new` of a new checkpoint, or the last day's mail
  counts as new.
- Over Streamable HTTP, `resources/subscribe` notifications arrive on the session's GET stream.
  The server keeps the ones sent while that stream is closed and delivers them when it opens again,
  for as long as the session lasts. A subscription ends with its session: subscribe again after
  reconnecting. With `subscriptions/listen`, notifications arrive on that request's stream for as
  long as it is open.

### Filter suggestions and Stalwart's out-of-office reply

Stalwart runs one Sieve script at a time, and keeps the out-of-office reply in a script of its own
(`managed`) that is active while the reply is on. Installing a suggested rule never edits that
script: it adds the rule to the user's active script, or to a script named `jmap-rmcp filters`,
and activates it, which turns the reply off. The confirmation says so when the reply is on.

## Quick start: static credentials with Stalwart

1. In Stalwart's web interface, create an **app password** for your account (or use the account password while testing).
2. Run the server:

   ```sh
   docker build -t jmap-rmcp .
   docker run -d --name jmap-rmcp -p 8080:8080 -v jmap-rmcp-data:/data \
     -e JMAP_MCP_JMAP_SERVER=you@example.com \
     -e JMAP_MCP_JMAP_USERNAME=you@example.com \
     -e JMAP_MCP_JMAP_PASSWORD='the-app-password' \
     -e JMAP_MCP_API_TOKEN="$(openssl rand -base64 32)" \
     jmap-rmcp serve
   ```

   `JMAP_MCP_JMAP_SERVER` can be your email address, which is resolved with DNS SRV
   `_jmap._tcp` and then `https://<domain>/.well-known/jmap`. It can also be the session URL,
   for example `https://mail.example.com/jmap/session`. Use `JMAP_MCP_JMAP_TOKEN` instead of a
   user name and password if you have a JMAP bearer token.
3. Put it behind HTTPS (see [Deployment](#deployment)) and connect your assistant with the API token.

If Stalwart runs on the same host or a private network, add `JMAP_MCP_ALLOW_PRIVATE_NETWORKS=true`.

## Quick start: OAuth bridge with Stalwart

```sh
docker run -d --name jmap-rmcp -p 8080:8080 -v jmap-rmcp-data:/data \
  -e JMAP_MCP_PUBLIC_URL=https://mcp.example.com \
  jmap-rmcp serve
```

What happens when an assistant connects:

1. The assistant finds the bridge's OAuth metadata and registers itself, using dynamic client
   registration or a Client ID Metadata Document.
2. The user enters their email address on the bridge's page.
3. The bridge discovers the user's JMAP server and its OAuth authorization server.
4. The bridge registers itself there, then sends the user to the mail server's login page.
5. The bridge keeps the mail-server tokens, encrypted in SQLite, and gives the assistant its own
   short-lived tokens, which only work for `/mcp`.

Stalwart supports all of this out of the box: discovery, OAuth with PKCE and dynamic client
registration. This was tested against Stalwart 1.2.

The bridge asks for the mail, calendars, contacts and files scopes (those the authorization server
advertises). Users who connected before calendar, contact or file support was added must sign in
again for those tools to work.

Requirements:

- The JMAP server and its authorization server must be under the same registrable domain, for
  example `mail.example.com` and `example.com`.
- Users' domains must publish JMAP discovery: an SRV record `_jmap._tcp.<domain>` or
  `https://<domain>/.well-known/jmap`.

If a mail server refuses dynamic client registration, declare a client on it with the redirect
URI `https://mcp.example.com/callback`. Then enter that client at `https://mcp.example.com/admin`.
The user name is anything; the password is printed by `jmap-rmcp admin-token`, or by
`docker exec jmap-rmcp jmap-rmcp admin-token`.

## Agents that sign in as themselves

An assistant acts for the person who signed it in. An agent that runs unattended for several people
would have to keep a refresh token for each of them, and losing one signs that person out. Instead
it can present an access token of its own, from an OpenID Connect provider, and name in each request
the person it works for. Set this on the OAuth bridge:

```sh
JMAP_MCP_AGENT_ISSUER=https://id.example.com/realms/home        # exactly as the provider names itself
JMAP_MCP_AGENT_AUDIENCE=https://mcp.example.com/mcp             # the audience its tokens must carry
JMAP_MCP_AGENTS="Household helper=8c1f0a52-…"                   # name=subject, comma-separated
JMAP_MCP_AGENT_MAIL_ISSUERS=https://mail.example.com            # mail servers agents may be used with
```

1. **A person allows the agent.** They open `https://mcp.example.com/connect`, sign in at their mail
   server and tick the agents they allow, shown by the names in `JMAP_MCP_AGENTS`. No assistant is
   involved, and having connected one allows no agent. The same page withdraws the permission.
2. **The agent calls `/mcp`** with its access token and the address of the mailbox:

   ```http
   Authorization: Bearer <access token>
   Jmap-Mcp-Mailbox: anna@example.com
   ```

   It then has that mailbox alone, with the tools an assistant has, whatever else the person
   connected.

- **Refusals.** Without the header, or when the mailbox is unknown or has not allowed this agent, the
  answer is the same `403`, so an agent cannot find out who is connected. The log says which it was.
  A token that does not count gets `401`.
- **How long it lasts.** Until the person withdraws it, or until the mail server no longer renews
  their sign-in (after a changed password, for example); then they allow the agent again on the page.
  After a withdrawal the next call is refused, and open subscriptions and streams end within seconds.
- **Sessions.** An MCP session belongs to the agent and mailbox that opened it: use one for each
  person. A request in it that names another gets `404`, as for a session that ended.
- **Mail issuers.** A mailbox's address comes from its mail server, and anyone can connect a server
  that gives any address. Only those in `JMAP_MCP_AGENT_MAIL_ISSUERS` are believed. The issuer is the
  `issuer` in `https://<mail server>/.well-known/oauth-authorization-server`.
- **Confirmations** are answered by the agent, as nobody else is there. Leave out `--enable-send` if
  agents should not send mail.
- An agent that two people allowed can name either. Keeping them apart is up to the agent.
- A subscription may outlive the access token that opened it. To cut an agent off at once, remove it
  from `JMAP_MCP_AGENTS` and restart.

**Providers.** The token must be a signed JWT that names its key (`kid`), carries the audience and the
subject, and is marked as an access token: by the header type `at+jwt` (RFC 9068), or by the claim
`typ: "Bearer"` that Keycloak adds. ID tokens are refused, and so are tokens without a mark, which
cannot be told from ID tokens.

| Provider | What a service account needs |
|---|---|
| Keycloak | Works with the default token type. Add an audience mapper for `JMAP_MCP_AGENT_AUDIENCE`, and keep the `basic` client scope, which adds `sub`. The subject is the id of the client's service account user |
| Kanidm | A service account and the token exchange grant, [as below](#an-agent-with-kanidm). Tokens of the client credentials grant are encrypted and do not work |
| Auth0 | The RFC 9068 token profile on the API. The subject ends in `@clients` |
| Authelia | Signed JWT access tokens on the client (`access_token_signed_response_alg`) |
| Authentik | Not supported: its access tokens have no such mark |

The token of Kanidm 1.12.4 was tried. For the others, the table follows their documentation and
source code; the automated tests use a small issuer of their own.

The provider may be on a private network: the guard against private addresses is for mail servers.

### An agent with Kanidm

In Kanidm the issuer and the audience belong to an OAuth2 client, so one client serves all agents and
each agent is a service account:

```sh
kanidm system oauth2 create jmap-mcp "jmap-mcp agents" https://mcp.example.com
kanidm group create jmap_agents
kanidm system oauth2 update-scope-map jmap-mcp jmap_agents mail
kanidm service-account create mail-agent "Mail agent" idm_admins
kanidm group add-members jmap_agents mail-agent
kanidm service-account get mail-agent                             # its uuid is the subject
kanidm service-account api-token generate mail-agent "jmap-mcp"   # the agent keeps this
```

```sh
JMAP_MCP_AGENT_ISSUER=https://idm.example.com/oauth2/openid/jmap-mcp
JMAP_MCP_AGENT_AUDIENCE=jmap-mcp
JMAP_MCP_AGENTS="Mail agent=<uuid>"
```

The agent exchanges its API token for an access token, which lasts 15 minutes. Leave out the client's
secret, which Kanidm refuses here, and name a scope:

```sh
curl https://idm.example.com/oauth2/token -d client_id=jmap-mcp -d scope=mail \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  --data-urlencode "subject_token=$KANIDM_API_TOKEN"
```

## Connecting assistants

**claude.ai / Claude Desktop (custom connector):**

1. Go to Settings → Connectors → Add custom connector.
2. Enter `https://mcp.example.com/mcp`.
3. In OAuth mode, you are sent to the sign-in page.

**Claude Code:**

```sh
# OAuth bridge
claude mcp add --transport http mail https://mcp.example.com/mcp
# Static credentials
claude mcp add --transport http mail https://mcp.example.com/mcp \
  --header "Authorization: Bearer $JMAP_MCP_API_TOKEN"
```

**Any MCP client over stdio** (static credentials, no HTTP server):

```json
{
  "mcpServers": {
    "mail": {
      "command": "jmap-rmcp",
      "args": ["stdio"],
      "env": {
        "JMAP_MCP_JMAP_SERVER": "you@example.com",
        "JMAP_MCP_JMAP_USERNAME": "you@example.com",
        "JMAP_MCP_JMAP_PASSWORD": "the-app-password"
      }
    }
  }
}
```

In stdio mode, large attachments are saved to a private temporary file instead of a link.

## Deployment

The server must sit behind HTTPS for remote clients. [`deploy/`](deploy) contains:

- `docker-compose.yml` + `Caddyfile`: the server behind Caddy with automatic certificates.
  Copy `.env.example` to `.env`, set `MCP_DOMAIN`, then run `docker compose up -d`.
- `jmap-rmcp.service`: a hardened systemd unit, for running the binary behind your own reverse proxy.

### PostgreSQL

By default the server keeps its state in SQLite in the data directory, next to `master.key`.
To keep it in PostgreSQL instead, set `JMAP_MCP_DATABASE_URL` and give the master key in
`JMAP_MCP_MASTER_KEY` (generate one with `openssl rand -base64 32`):

```sh
docker run -d --name jmap-rmcp -p 8080:8080 \
  -e JMAP_MCP_PUBLIC_URL=https://mcp.example.com \
  -e JMAP_MCP_DATABASE_URL=postgres://jmap_mcp:password@db.internal:5432/jmap_mcp \
  -e JMAP_MCP_MASTER_KEY=... \
  jmap-rmcp serve
```

- Everything goes there: users, connected accounts and their encrypted mail-server tokens, MCP
  clients, codes and tokens, and `whats_new` checkpoints. The container needs no volume.
- The tables live in their own schema, `jmap_mcp`, created on first start (the database user needs
  the `CREATE` privilege on the database, or create the schema beforehand and grant it). Setting a
  `search_path` in the URL's `options` uses that instead. Migrations run at start-up, one instance
  at a time.
- TLS: `sslmode=prefer` (the default) and `require` use TLS when the server offers it, and
  certificates are always verified against the system's roots plus `JMAP_MCP_DATABASE_CA_FILE`
  (`verify-ca` and `verify-full` are accepted and mean the same). Use `sslmode=disable` for a
  server on a private network without TLS.
- Several instances can share the database behind a load balancer. They must all use the same
  master key: an instance with another key refuses to start rather than fail to read the stored
  tokens. A refreshed mail-server token is saved in the database, and the other instances read it
  from there before refreshing again. MCP clients older than protocol `2026-07-28` keep a session
  on the instance they started on: use sticky sessions, or `--stateless`.
- Back up the database and keep the master key safe: without it the stored tokens cannot be read,
  and users have to sign in again.

Without `--public-url`, the public address is derived from `X-Forwarded-Proto`,
`X-Forwarded-Host` and `X-Forwarded-Prefix`. Set it explicitly when you can.

Responses are streamed (SSE): disable response buffering in the reverse proxy. For example,
nginx needs `proxy_buffering off;`.

Build from source with Rust 1.89 or later: `cargo build --release`.

## Configuration

Every flag has an environment variable.

| Variable | Flag | Description |
|---|---|---|
| `JMAP_MCP_LISTEN` | `--listen` | Listen address (default `0.0.0.0:8080`) |
| `JMAP_MCP_PUBLIC_URL` | `--public-url` | Public base URL, e.g. `https://mcp.example.com` |
| `JMAP_MCP_DATA_DIR` | `--data-dir` | Master key and SQLite database (default `~/.config/jmap-mcp`; `/data` in Docker) |
| `JMAP_MCP_DATABASE_URL` | `--database-url` | PostgreSQL URL instead of SQLite, e.g. `postgres://user:password@host/db` |
| `JMAP_MCP_DATABASE_CA_FILE` | `--database-ca-file` | Extra CA certificate (PEM) for the PostgreSQL server's TLS certificate |
| `JMAP_MCP_MASTER_KEY` | `--master-key` | Master key (32 bytes, base64 or hex) instead of `master.key` in the data directory |
| `JMAP_MCP_ENABLE_SEND` | `--enable-send` | Offer `send_email` |
| `JMAP_MCP_S3_ENDPOINT`, `JMAP_MCP_S3_BUCKET` | `--s3-endpoint`, `--s3-bucket` | Offer `archive_attachment`, putting originals in this bucket. Plain `http://`, path-style: a store on loopback or a tailnet |
| `JMAP_MCP_S3_ACCESS_KEY`, `JMAP_MCP_S3_SECRET_KEY` | `--s3-access-key`, `--s3-secret-key` | A key that may only put objects in the bucket. A file is kept under its hash, so putting it again writes the same bytes |
| `JMAP_MCP_S3_REGION` | `--s3-region` | Region the requests are signed for, default `us-east-1` |
| `JMAP_MCP_FILES_URL` | `--files-url` | Where the mail server serves files over WebDAV, e.g. `https://mail.example.com/dav/file` for Stalwart. File tools then return a link to each file |
| `JMAP_MCP_STATELESS` | `--stateless` | No MCP sessions for pre-2026-07-28 clients (for load-balanced replicas) |
| `JMAP_MCP_ALLOW_PRIVATE_NETWORKS` | `--allow-private-networks` | Allow mail servers on private/loopback addresses |
| `JMAP_MCP_LOG_LEVEL` | `--log-level` | `info` by default; also takes a tracing filter |
| `JMAP_MCP_AGENT_ISSUER` | `--agent-issuer` | OpenID Connect issuer of the agents that sign in as themselves. The four agent settings go together |
| `JMAP_MCP_AGENT_AUDIENCE` | `--agent-audience` | Audience an agent's token must carry |
| `JMAP_MCP_AGENTS` | `--agents` | The agents, as comma-separated `name=subject` |
| `JMAP_MCP_AGENT_MAIL_ISSUERS` | `--agent-mail-issuers` | Issuers of the mail servers agents may be used with, comma-separated |
| `JMAP_MCP_JMAP_SERVER` | `--jmap-server` | Static mode: email address or session URL |
| `JMAP_MCP_JMAP_USERNAME` / `JMAP_MCP_JMAP_PASSWORD` | | Static mode: Basic authentication (use an app password) |
| `JMAP_MCP_JMAP_TOKEN` | `--jmap-token` | Static mode: bearer token instead |
| `JMAP_MCP_JMAP_EMAIL` | `--jmap-email` | Static mode: address shown for the account |
| `JMAP_MCP_API_TOKEN` | `--api-token` | Static mode: bearer token(s) for MCP clients, comma-separated, at least 16 characters each |

Commands: `serve`, `stdio`, `admin-token`, `healthcheck`.

## Security

- **OAuth bridge:** OAuth 2.1 with PKCE S256 only, RFC 8707 resource indicators and RFC 9207 `iss`.
  It also uses exact redirect matching, with any port allowed on loopback, and single-use codes:
  replaying a code revokes the tokens it issued. Refresh tokens rotate, and reuse revokes the family.
  Only hashes of tokens are stored.
- **Mail-server leg:** ID tokens are checked for nonce, issuer and audience. A sign-in cookie binds
  the callback to the browser that started it.
- **Agents:** an agent's token is checked for signature (asymmetric algorithms only, against the
  issuer's published keys), issuer, audience, expiry, subject and type. A permission holds for one
  agent, one address and one mail server.
- **Stored secrets:** mail-server tokens are encrypted with AES-256-GCM, using keys derived from
  the master key (`master.key`, mode 0600, or `JMAP_MCP_MASTER_KEY`), so a copy of the database
  alone reveals no token. Back up the data directory or the database, and keep the key private.
- **SSRF protection:** outbound requests refuse private, loopback and link-local addresses unless
  `--allow-private-networks` is set. This applies to every DNS answer and every redirect.
- **Attachment links:** HMAC-signed, valid for 15 minutes, and served as downloads with a sandboxing CSP.
- **PDFs:** a PDF's text is read in a child process (`jmap-rmcp pdf-text`) with an empty
  environment, 512 MiB of address space on Linux, 20 s of CPU time and a 30 s deadline, two at a
  time. A crafted PDF that panics, loops or inflates its streams stops only the child. A PDF over
  20 MB is not read, and a scan is sent as a file only up to 4 MB.
- **Rate limits and form protection:** the OAuth endpoints are rate limited, and the HTML forms
  refuse cross-origin posts.

## Development

```sh
cargo test                 # unit tests (store tests also on PostgreSQL with JMAP_MCP_TEST_DATABASE_URL)
scripts/e2e/run.sh         # end to end against a disposable Stalwart in Docker
```

The end-to-end script needs Docker, Python 3 and OpenSSL, and publishes Stalwart on
`127.0.0.1:443` and PostgreSQL on `127.0.0.1:55432` (image `PG_IMAGE`, by default the official
image through `mirror.gcr.io`). The static server uses SQLite; the OAuth bridge runs as two
instances sharing PostgreSQL. It runs the following against both modes:

- every tool;
- classic elicitation;
- the 2026-07-28 `input_required` flow;
- the complete OAuth flow through Stalwart's login, a token issued by one bridge instance used on
  the other, and an instance with another master key refusing the database;
- an agent that signs in as itself, with a small issuer and two mail servers of the test's own:
  allowing it on the page, two people kept apart, every refusal, withdrawal, and a restart after the
  mail server rotated its tokens;
- the calendar and contact flow: importing an airline booking, its schedule change and its
  cancellation, an inline invitation and a vCard; creating events and contacts; birthdays;
- `whats_new`: new mail without drafts and sent mail, redelivery until `mark_handled`, paging, a
  checkpoint following one folder, and calendar and contact changes.

Notes on Stalwart:

- Text and email searches go through a full-text index that Stalwart updates a few seconds after
  each write. Time-range searches are immediate, and the duplicate checks do not rely on the index.
- In a folder, Stalwart reports flag changes as additions to the folder's search results, so a
  checkpoint that follows a folder remembers which emails it has reported instead of relying on them.
- Time-range searches do not find yearly events far beyond their first occurrence, so birthday
  events start on the next birthday rather than in the birth year.

Differences from the Go original:

- static-credentials mode and stdio with an app password;
- no local OAuth device flow, OS keyring or `connect_account` tool;
- when a domain's metadata names another issuer on the same site, as Stalwart does on the bare
  domain, the bridge follows it and verifies that issuer's own metadata.

## License

Apache License 2.0, see [LICENSE](LICENSE). This project is a derivative work of
[kOlapsis/jmap-mcp](https://github.com/kOlapsis/jmap-mcp) (Apache-2.0): its Go code was
translated to Rust and modified as described above, and the database migrations are copied unchanged.
