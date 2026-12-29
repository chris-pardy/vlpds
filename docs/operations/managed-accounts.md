---
title: Managed accounts
section: Operations
order: 119
status: ready
summary: "Controlled accounts that sign in to apps themselves, under rules only their controllers can change: which apps they may use, and which record types and methods are blocked."
---

```hero
diagram:
  caption: "A controller sets the rules; the account signs in to apps with OAuth as any account does. The server applies the rules when it issues a token, so each app's token carries exactly what it may do."
  nodes:
    - { id: ctrl, label: Controller, sub: "allows apps · blocks types", at: [0, 0], size: [11, 2.6], tone: accent }
    - { id: acct, label: Managed account, sub: "signs in itself", at: [0, 6], size: [11, 2.6], tone: amber }
    - { id: pds, label: vlpds, sub: "--managed-accounts", at: [16, 3], size: [10, 2.6], tone: accent }
    - { id: a1, label: An allowed app, sub: "scope less what's blocked", at: [31, 0], size: [12, 2.6] }
    - { id: a2, label: Any other app, sub: "refused", at: [31, 6], size: [12, 2.6], tone: violet }
  edges:
    - "ctrl -> pds: setManagedApp · setManagedBlocked"
    - "acct -> pds: OAuth sign-in"
    - pds -> a1
    - pds -> a2
facts:
  - { value: "off", label: by default, note: "--managed-accounts (VLPDS_MANAGED_ACCOUNTS); needs --controlled-accounts", tone: amber }
  - { value: "OAuth", label: only, note: "no app passwords and no password sessions of its own", tone: blue }
  - { value: "0", label: checks added per write, note: "the token's scope already says it", tone: violet }
```

A managed account is a [controlled account](controlled-accounts.md) that signs in to apps itself.
Its controllers choose the apps it can use and what those apps can't do as it. The account can't
change those rules, its controllers, its handle, its email or where it is hosted.

A controller does all of this on the account page, under **Managed accounts**: it creates the
account, allows apps, blocks things, and sets up the account's devices.

## Turning it on

| Flag | Variable | |
| --- | --- | --- |
| `--managed-accounts` | `VLPDS_MANAGED_ACCOUNTS` | On. Needs `--controlled-accounts`. |
| `--managed-accounts-open` | `VLPDS_MANAGED_ACCOUNTS_OPEN` | Any controller may have managed accounts. Off: those the operator approved with `vlpds.admin.setManagedAccountApproval`. |
| `--managed-accounts-apps` | `VLPDS_MANAGED_ACCOUNTS_APPS` | Apps every managed account may use: OAuth `client_id`s, separated by commas. |
| `--managed-accounts-full-access-apps` | `VLPDS_MANAGED_ACCOUNTS_FULL_ACCESS_APPS` | The same, for apps the blocked list doesn't apply to. |
| `--managed-accounts-blocked` | `VLPDS_MANAGED_ACCOUNTS_BLOCKED` | What a new managed account starts out with blocked. |
| `--app-directory` | `VLPDS_APP_DIRECTORY` | Where controllers find apps by name, such as `https://atstore.fyi`. Off: they need an app's `client_id`, or to be asked for it. |

The two app lists **apply to existing accounts too**: a game added there is open to every managed
account at its next sign-in, except those whose controller removed it. List only apps you vouch
for. The blocked list is **copied when an account becomes managed**, so changing it never loosens
an account that exists.

Turning `--managed-accounts` off again doesn't lift anything: managed accounts can't sign in until
it's back on.

### Controllers on other servers

A controller can be hosted anywhere: it signs in to this server's account page
[through its own server](controlled-accounts.md#signing-in-to-apps-from-another-server) and its
managed accounts are here. The operator gives it two things, by DID, and without both it can't
create any (nor sign in here, if it has no accounts here yet):

- approval, `vlpds.admin.setManagedAccountApproval { did, approved: true }` (not needed with
  `--managed-accounts-open`);
- how many accounts it may have, `vlpds.admin.setControlledAccountLimit { did, limit }`.

Mail about its accounts goes to the address its own server says is confirmed.

## The rules

**Apps** are allowed one by one, by exact `client_id` (the URL of the app's client metadata, whose
redirect URIs the server checks as for any app). An app that runs as `http://localhost` can't be
allowed: any program on the device could claim to be it. An app that isn't allowed is refused once
the account has signed in, on a page that says why.

**Blocked** entries are record types (`app.bsky.feed.post`, `app.bsky.graph.*`) and methods
(`rpc:chat.bsky.*`, which is what stops direct messages: they aren't records). They are apart
because they share names: blocking the record types under `app.bsky.feed.*` doesn't stop an app
from reading a feed. A blocked record type can't be created or updated, in the account's repo or
in a [space](../spaces/index.md); its records can still be deleted.

**Each app** is `limited` (the blocked list applies, less the entries in its `allow` list) or
`full` (nothing is blocked).

No app gets these from a managed account, whatever its rule:

- `transition:generic`;
- management of the account or its identity (`account:…?action=manage`, `identity:…`);
- a service auth token for no method in particular, or for `com.atproto.server.createAccount`,
  which is how an account moves to another server.

A scope can say what it allows but not "everything except". So a grant of everything (`repo:*`,
`rpc:*`, every collection of a space) is withheld whole while something of its kind is blocked for
the app. An app that only asks for such grants is refused, rather than signed in and unable to do
anything.

## Finding an app

With `--app-directory`, a controller searches for an app by name and picks it from the results.
The directory only suggests a `client_id`: the server fetches the app's own metadata before showing
what it asks for, and that is what gets allowed. **Being listed says nothing about whether an app
suits the account.** Some listings share one `client_id` (games on one site, for instance), so
allowing one allows them all; the page says so when the names differ.

The directory gets the search and the pick from the server, not from the controller's browser, and
isn't told who is asking or for which account. It has to answer
`fyi.atstore.directory.searchListings` and `fyi.atstore.directory.getListingAuth`. An app it lists
without a `client_id` can't be picked; asking from the account's device still works.

## Asking for an app

The page that refuses an app has an **Ask for this app** button. The controller finds the ask on
the account's page and is mailed about it (`managed_ask`, to the first controller with an address),
once per app until it is answered by allowing or dismissing it. Up to 20 can wait. An app that
wouldn't work even with full access has no such button.

Before allowing an app the controller sees its name, the host it comes from, and which of the
account's blocked entries it asks for, each with a tick to let the app through that one. The name
is only what the app calls itself; the host is what identifies it.

## How it's applied

When a token is issued: at the sign-in, at each refresh, and when an app
[shares its access](../oauth-2fa.md) with another, which has to be allowed itself and follows its
own rule. The access token's `scope` is what the rules leave, the token response says so, and the
consent screen lists what isn't granted. Using the token takes no other check than any token's.

Changing the rules voids the account's access tokens at once. Its apps refresh and get what the
new rules leave; sessions of an app no longer allowed end. A change of the server's flags reaches
each app at its next refresh, at most 15 minutes later.

An app signed in before an entry was lifted for it gets it at its next refresh, unless its user
unticked something on the consent screen: then at its next sign-in.

## Signing in

A managed account has no password. It signs in with a passkey, one for each device it uses:

1. Its controller makes a **setup link** (`createManagedSetupLink`, with a name for the device) and
   opens it on that device.
2. The page there saves a passkey for the account, and the link is spent. The account isn't signed
   in to anything yet.
3. In an allowed app, the account's user picks "Sign in with a passkey".

A link works once, for an hour, and a new one replaces it. Opening it changes nothing, so a link
preview doesn't spend it. **Anyone who has the link can use it**: show it as a QR code or open it
yourself rather than posting it. The controller is mailed when a passkey is added or removed.

The passkey has to be one that signs in by itself, so the device needs a screen lock. Many devices
sync passkeys to every device on the same Apple, Google or password manager account: set the
account up on a device signed in as its own user, not on one that shares yours.

`getManagedAccount` lists the passkeys. `removeManagedPasskey` removes one and signs out what it
signed in to, for a lost device or one the account shouldn't use any more. Making the account
unmanaged removes them all: they would sign in without limits.

## Sessions

A managed account has the sessions of its apps, and nothing else: `createSession` answers
`401 OAuthRequired`, it has no app passwords, and becoming managed removes its password and signs
it out everywhere.

Its controllers act as it with `createControlledSession` (the account page), a full session the
rules don't limit. **An app a controller signs in to as the account does follow the rules**: it
is the same app, perhaps on the account's own device.

## Methods

Called by a controller with its own full session (or, from another server, one that signed in
there for this server's account page). A service JWT or an app password isn't enough.

- `vlpds.account.createControlledAccount { …, "managed": true }`
- `vlpds.account.setManaged { account, managed }`: an existing controlled account, or back.
- `vlpds.account.getManagedAccount?account=`: the rules, each app with its access, the passkeys,
  the apps asked for, and when the setup link expires, if there is one.
- `vlpds.account.setManagedApp { account, clientId, access: "none" | "limited" | "full", allow? }`
- `vlpds.account.setManagedBlocked { account, blocked }`: the whole list.
- `vlpds.account.previewManagedApp?account=&clientId=`: `{ name, url, asksFor, wantsEverything,
  worksWithFullAccess }`, where `asksFor` is the part of the blocked list the app asks for.
- `vlpds.account.dismissManagedAsk { account, clientId }`
- `vlpds.account.searchManagedApps?account=&q=`: `{ apps: [{ uri, name, tagline? }] }` from the app
  directory, at most 10.
- `vlpds.account.getListedApp?account=&uri=`: the `clientId` of one of them, or `NoClientId`.
- `vlpds.account.createManagedSetupLink { account, name? }`: `{ url, name, expiresAt }`. At most 10
  a day for an account.
- `vlpds.account.revokeManagedSetupLink { account }`
- `vlpds.account.removeManagedPasskey { account, id }`

`describeServer` has `vlpds.managedAccounts` when they're on, and `listControlledAccounts` says
which accounts are `managed` and whether the caller may have them (`mayManage`).

The operator's, audited as `managed.update` and `managed.approval`:

- `vlpds.admin.getManagedAccount?did=`
- `vlpds.admin.updateManagedAccount { did, managed?, blocked?, app? }`
- `vlpds.admin.setManagedAccountApproval { did, approved }`

## What it doesn't do

- **Reading isn't restricted.** An allowed app shows whatever it shows anyone.
- **What the account publishes is public**, like any account's, and others can reply to it.
- **A new record type is allowed until it's blocked.** The list of apps is the real boundary.
- **It covers this account, not the person or the device.** An allowed app may let them sign in
  with another account.
- Who may have an account, and what consent that takes, is the operator's to settle.
