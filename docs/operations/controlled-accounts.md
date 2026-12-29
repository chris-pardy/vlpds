---
title: Controlled accounts
section: Operations
order: 117
status: ready
summary: "Accounts with controller DIDs instead of a password and an email, such as a game's characters: creating them, the app passwords games sign them in with, where their mail goes, and converting existing accounts."
---

```hero
diagram:
  caption: "A controller (an account here, or a DID on another PDS) creates and drives accounts that have no password or email of their own. A game signs a character in with an app password of the character's own: the session is the character's, so it can never write the controller's repo."
  nodes:
    - { id: ctrl, label: Controller, sub: "chaos.soccer · full session", at: [0, 0], size: [10, 2.6], tone: accent }
    - { id: game, label: Game, sub: "the character's app password", at: [0, 6], size: [10, 2.6] }
    - { id: pds, label: vlpds, sub: "--controlled-accounts", at: [16, 3], size: [10, 2.6], tone: accent }
    - { id: g1, label: goblin-rider, sub: "no password · no email", at: [32, 0], size: [11, 2.6], tone: amber }
    - { id: g2, label: cow, sub: "no password · no email", at: [32, 6], size: [11, 2.6], tone: amber }
  edges:
    - "ctrl -> pds: createControlledAccount · Characters page"
    - "game -> pds: createSession(character, password)"
    - "pds -> g1: session of the character"
    - "pds -> g2"
facts:
  - { value: "off", label: by default, note: "--controlled-accounts (VLPDS_CONTROLLED_ACCOUNTS)", tone: amber }
  - { value: "50", label: accounts per controller, note: "--controlled-accounts-per-controller; per controller in the console", tone: blue }
  - { value: "0", label: account changes by a game, note: "an app password writes records, never handles, identity or sign-in" }
  - { value: "1st", label: controller here gets the mail, note: "PLC codes, deletion codes, security notices", tone: violet }
```

A controlled account is an ordinary atproto account (its own DID, handle, repo and signing key)
whose `controllers` list names the DIDs that drive it, in place of a password and an email. It is
meant for accounts nobody signs in to by hand: a game's characters, NPCs, sprites. A game creates
and drives many of them, and its operator signs in once, as the controller.

Everything is off until `--controlled-accounts` (`VLPDS_CONTROLLED_ACCOUNTS`) is set: the methods
below answer `501 MethodNotImplemented`, and `createAppPassword` refuses `characters`.

## Creating them

A controller hosted here calls `vlpds.account.createControlledAccount` with its own full session
(a password session, not an app password):

```json
POST /xrpc/vlpds.account.createControlledAccount
{ "handle": "goblin-rider.cavu.social", "displayName": "Goblin Rider", "description": "optional" }
→ { "did": "did:plc:…", "handle": "goblin-rider.cavu.social", "controllers": ["did:plc:controller"] }
```

The account has no password and no email, needs no invite code, and gets its
`app.bsky.actor.profile` in its first commit when a display name or description is given. A
controlled account can't itself control accounts.

Each controller may create up to `--controlled-accounts-per-controller`
(`VLPDS_CONTROLLED_ACCOUNTS_PER_CONTROLLER`, default 50, `0` for unlimited) accounts; past that the
call answers `400 ControlledAccountLimit`. The operator overrides it per controller with
`vlpds.admin.setControlledAccountLimit { did, limit }` (`null` back to the default, `0` unlimited;
audited as `controlled.limit`), or from the console's account page, next to the blob quota.

`vlpds.account.listControlledAccounts` lists the caller's accounts and its limit.

## App passwords: how games act as characters

A controlled account is otherwise a full account, and a game signs it in the way any app without
OAuth signs any account in: with an **app password of the character's own**, so any atproto client
library works unchanged. The controller makes it through a session of the character (in the account
app, switch to the character and open Security; or `createControlledSession` below, then the
standard method):

```json
POST /xrpc/com.atproto.server.createAppPassword        (as the character)
{ "name": "chaos.soccer server", "scopes": "atproto repo:actor.rpg.sprite blob:*/*" }
```

`scopes` (optional, the existing scoped app passwords) holds its sessions to OAuth scopes, e.g.
only some collections. Collections are exact NSIDs, as in OAuth: list each one.

The game signs in with `com.atproto.server.createSession`, identifier = the character's handle or
DID, password = that app password. The session is an ordinary app-password session of the
character, so:

- it writes only that character's repo: the controller's own repo, and every other character's,
  answer `401` as any other account's would;
- it gets an app password's limits: no handle, email, password, PLC, deactivation or deletion
  changes, no new app passwords, no controlled accounts or sessions of its own;
- the controller's own app passwords don't sign in characters, and a character's don't sign in
  the controller.

A game that drives many characters keeps one app password per character. The controller lists and
revokes them as the character, like any account's (`listAppPasswords`, `revokeAppPassword`).
They're the character's: detaching a controller doesn't revoke them.

Why a session of the character, rather than an "act as" header on the controller's session: every
atproto client already knows how to sign in with an identifier and a password and then write to
"its own" repo; a header would need custom client code, and every write and upload path would have
to learn a second notion of who the caller is.

## Signing in to apps as a character (OAuth)

A character has no password, passkey or email, so on the OAuth pages its **owner signs in** and
then picks it. Before that, a character looks exactly like any other account: the same sign-in
page (with a line, shown for every account, "Signing in to a character or pen name? Sign in with
your own account."), the same "Invalid handle or password" for any password, and the same Argon2
work (an account with no password is checked against a throwaway hash), so neither the pages nor
their timing tell anyone it's a character, let alone whose.

Once the owner has signed in on this device:

| The app's `login_hint` | What happens |
| --- | --- |
| names the owner | consent as the owner, no chooser |
| names one of its characters | straight to consent as that character |
| anything else, or none | **Continue as**: the owner or one of its characters |

With the owner already signed in on the device, a hint naming one of its characters goes straight
to that character's consent without signing in again. An owner with no characters never sees the
chooser. The consent screen says "Signed in as @owner, continuing as your character @character".

The app's token is the character's (`sub` is its DID); nothing in it, or in `getSession`, names
the owner. The session records its owner on the server: every refresh checks the owner is still
attached and still on the same credential epoch, so detaching the owner, or its password change or
sign-out everywhere, ends its characters' app sessions too.

## The controller's own session

`vlpds.account.createControlledSession { account }` with the controller's full session returns a
**full** session of the character, as if it had signed in with a password. It is also how a
controller runs account operations on a character (a PLC operation to move it).

The account app's **Acting as** switcher (top left, once the signed-in account has characters)
uses it: picking a character makes every page act as that character, with the signed-in
account's session kept beside it (the character's lives in the tab's sessionStorage like the
other). A character's pages leave out what it can't have: Characters, its email, two-factor,
passkeys, sign-in methods and password (its Security page is its app passwords and connected
apps). Deleting a character isn't offered yet: `deleteAccount` needs a password, which a
character doesn't have.

## Controllers on other servers

A controller may live on another PDS. It calls the same methods with a service JWT from its own
PDS (`com.atproto.server.getServiceAuth` with `aud` = this server's DID and `lxm` = the method):

- `createControlledAccount` works only once the operator has given that DID a limit
  (`setControlledAccountLimit`): sign-up here needs an email, and an arbitrary DID shouldn't get 50
  free accounts without one.
- `createControlledSession { account, scopes? }` returns an **app-password** session of the
  character held to `scopes`, never a full one: its PDS can mint the JWT from any of its app
  passwords, which this server can't tell apart.
- `listControlledAccounts` lists its accounts here.

An account hosted here must use its own session: a service JWT it minted is refused.

### Signing in to apps from another server

An owner hosted elsewhere (one that moved its account away, say) signs in to apps as its
characters through **its own server**, with this one as an ordinary atproto OAuth client:

1. On this server's sign-in page, the identifier it types is looked up as it types
   (`GET /oauth/owner/where`, which answers `{"host": …}` only for an identity hosted elsewhere,
   and the same `{}` for every account here, characters included). The password field gives way to
   **Continue at <its server>**; a password typed anyway is dropped unread.
2. This server pushes a request to that server's authorization server (PKCE, DPoP, `login_hint`,
   scope `atproto account:email`, or `atproto transition:email` where granular scopes are
   refused) and sends the browser there. Its client metadata is
   `/oauth/owner/client-metadata.json` (a public client; a dev server uses a loopback client id).
3. Back at `/oauth/owner/callback`, it exchanges the code, checks `sub` is the DID it started with,
   reads the account's email with `getSession`, revokes the token and keeps nothing of the other
   server's. The browser remembers the owner for the usual sign-in window.
4. Then as for an owner here, except that it has no account here: the chooser lists only its
   characters (none: "@owner has no accounts on this server"), and it can't consent as itself.

The **account app** works the same way: its sign-in form shows **Continue at <its server>** for
such an identifier and goes to `/oauth/owner/start?identifier=…`; back on `/account?signin=owner`
the page picks the sign-in up once with `vlpds.account.createOwnerSession` (from the same browser
that started it). That gives an **owner session**: a token good for two hours that only
`listControlledAccounts` and `createControlledSession` accept (the latter returning a full session
of a character, as for an owner here, since the owner just signed in interactively). The page then
works as the first character, and the **Acting as** switcher lists only characters: there's no
account here to be "you", and no new characters. An owner with no accounts here is turned away,
unless the operator lets it have [managed accounts](managed-accounts.md#controllers-on-other-servers):
then the page starts with creating the first.

The owner's email, when its server says it's confirmed, is kept for its characters' mail as
`p/_controls:{owner}\0contact`, refreshed at each such sign-in, and only for a DID that controls
accounts here or may create managed ones. It is never a character's own email.

## Where their mail goes

A controlled account has no email. Mail that is about acting on it goes to its **first controller
(in the order attached) with an email**: one hosted here and active, its own email; one elsewhere,
the confirmed email its server gave at its last sign-in here. Else it goes to the account's own
email if it still has one:

| Mail | Goes to |
| --- | --- |
| PLC operation code (`requestPlcOperationSignature`) | the controller |
| Account deletion code (`requestAccountDelete`) | the controller |
| Security notices (passkey and sign-in method changes) | the controller |
| New sign-in alerts | not sent: games sign characters in all the time, with the controller's own password |
| Email confirmation and update | the account's own address, if any (it is about that address) |
| Password reset | none: there is no password, and no address to find it by |

A controller on another server gets mail from here only once it has signed in here through its
own server (above).

## Converting existing accounts

`vlpds.admin.setAccountControllers { did, controllers, removePassword?, reason? }` sets the whole
list (attach and detach in one call; `[]` makes it an ordinary account again), audited as
`account.controllers`. `removePassword: true` also removes the account's password and ends its
sessions, which is what an account migrated in with a stopgap password needs. The operator isn't
held to the per-controller limit. The console's account page has **Set controllers…**.

Detaching a controller ends the sessions it started on the account; every refresh of a
controller-started session checks the controller is still attached, and turning
`--controlled-accounts` off stops them refreshing.

## Storage

```text
Account.extra.controllers      [did, …]            the source of truth
p/_controls:{ctrl}\0c/{did}    the index of accounts here a controller controls
p/_controls:{ctrl}\0limit      the operator's per-controller limit
sess/… .controller             who started a controlled account's session
```

## Not done

- **Blob quota pooling.** A controlled account has its own blob quota (`--blob-quota-gb`), not a
  share of its controller's: pooling would need every upload to read and lock the usage of the
  controller and all its accounts, across shards.
- A character's app passwords can't widen their reach beyond any app password's (no `account:`
  or `identity:` grants for games); a controller does those with a full session of the character.
