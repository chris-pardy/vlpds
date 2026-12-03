---
title: Groups
section: Operations
order: 118
status: draft
summary: "Atmosphere Groups (org.atgrp.*): group accounts with no credentials of their own, whose records live in their own spaces under the org.atgrp.policy space policy, and whose members act for them as far as their roles allow."
---

```hero
diagram:
  caption: "A group is an account here with a meta space (its public face: about, config) and a members space (roles, memberships, the space index). Each of its spaces carries an org.atgrp.policy saying what each role may read and write. Members are accounts anywhere; what a member may do as the group comes from their roles."
  nodes:
    - { id: g, label: Group account, sub: "no password · no email", at: [14, 0], size: [12, 2.6], tone: accent }
    - { id: meta, label: meta space, sub: "about · config", at: [0, 6], size: [11, 2.6], tone: violet }
    - { id: mem, label: members space, sub: "roles · memberships", at: [14.5, 6], size: [11, 2.6], tone: violet }
    - { id: sp, label: group spaces, sub: "org.atgrp.policy", at: [29, 6], size: [11, 2.6], tone: violet }
    - { id: m, label: Members, sub: "here or on other PDSes", at: [14.5, 12], size: [11, 2.6], tone: amber }
  edges:
    - g -> meta
    - g -> mem
    - g -> sp
    - "m -> mem: read · write by role"
facts:
  - { value: "off", label: by default, note: "--groups (VLPDS_GROUPS); needs --spaces", tone: amber }
  - { value: "0", label: credentials of a group's own, note: "no password, email, second factor or app password", tone: blue }
  - { value: "2", label: spaces every group has, note: "org.atgrp.meta/self · org.atgrp.members/self", tone: violet }
```

[Atmosphere Groups](https://atmospheregroups.org/spec) model a group (a club, a
team, a forum) as an atproto account whose data lives in
[spaces](../spaces/index.md). vlpds hosts groups as the reference group host
(`bluesky-social/group-host`) does, behind `--groups`. This page is a draft:
the flag is a work in progress, and the parts listed under
[What's not here yet](#what-s-not-here-yet) are coming.

## Turning it on

`--groups` (`VLPDS_GROUPS=true`) needs `--spaces`; the server refuses to start
with one and not the other. With it:

- `describeServer` says `vlpds.groups: true`.
- The service's DID document (`/.well-known/did.json`, for a `did:web`
  service DID) lists `#atgrp` (`AtgrpGroupHost`) beside `#atproto_pds`, so
  people's PDSes can reach this server's group methods with
  `atproto-proxy: <service did>#atgrp`.
- Spaces may use the `org.atgrp.policy` space policy, but only spaces whose
  authority is a group hosted here. Any other account gets
  `UnsupportedPolicy`, and a group can use no other policy.

Without it nothing changes. `org.atgrp.*` calls are proxied like any other
NSID, so people here can still belong to groups hosted elsewhere. The bundled
`org.atgrp.*` lexicons validate those records either way.

## A group account

A group has a DID, a handle, a repo and a signing key like any account. It has
no password, email, second factor, app password or sign-in provider, and it
can't control accounts or be controlled. Members act for it instead.
`updateAccountPassword`, `updateAccountEmail` and `setAccountControllers` refuse
a group with `InvalidRequest` "A group has no credentials of its own".

The operator makes one with `vlpds.admin.createGroup` (Basic admin auth;
audited as `group.create`):

```bash
curl -u admin:$ADMIN_PASSWORD -H 'content-type: application/json' \
  https://pds.example.com/xrpc/vlpds.admin.createGroup \
  -d '{"handle": "garden.pds.example.com", "founder": "did:plc:alice",
       "displayName": "Garden Club", "joinPolicy": "approval", "publicRead": true}'
```

As the reference host, the new group gets:

| Where | What |
|---|---|
| meta space `org.atgrp.meta/self` | `org.atgrp.about/self` (display name, description), `org.atgrp.config/self` (`joinPolicy`: `open`, `approval` (default) or `invite`); readable by `admin` and `member`, and by anyone unless `publicRead: false` |
| members space `org.atgrp.members/self` | roles `admin` (every permission, may assign every role) and `member` (the default role, no permissions); the founder's membership with both; readable and writable by `admin` and `member` |
| public repo | `org.atgrp.declaration/self`, for discovery, unless the group is private |

Each space's policy is published in it as `com.atproto.space.policy/self` so
members can read it.

## Who can read a group space

A space under `org.atgrp.policy` admits:

- the group itself;
- anyone, for reads, when the policy has `publicRead`;
- a member holding a role that the policy grants `read` (or `write`, for
  their own records in the space's writer set).

A refused credential gets `SpaceNotFound`, as any space answers a reader it
refuses. Roles and memberships are read from the group's own records at each
decision, so a role change takes effect on the next credential and the next
notification.

## Storage

Nothing outside Spaces' own rows, plus one: `sV/{group}\0`, the group's
*generation*. It counts changes to the group's roles, memberships and spaces.
A write checked against a group's roles carries the generation it was checked
at, and the repo worker refuses it if the generation has moved since. The
handler then checks again on the new state, so no write slips through on
roles that were just taken away.

A build without groups reads a group's spaces as closed to everyone but the
group (their rows carry the closest older form, a member list with no
members).

## Interop

Tested against the reference group host (`bluesky-social/group-host`
0.8.0, with its `atgrp` CLI and the reference PDS on the spaces alpha) and
vivarium 0.0.11, both ways round: accounts here in their groups, and their
accounts in groups here. Joining, approval, confirmations, invites into an
inbox on either side, reading a group's spaces with a delegation and
`authorizeSpaceSync`, a removed member's credentials revoked at the
member's server, reports, appeals and the self history all work.

Known differences:

- A group's own DID document, on both, names only `#atproto_pds`. This
  server finds the group host through that host's `describeServer` DID
  (see [Members here, groups anywhere](#members-here-groups-anywhere)).
- `listJoinRequests`, `denyJoinRequest` and the moderators' `mod.*`
  methods take a group session here, as the spec and vivarium have them.
  The reference also takes a member's service auth, and its `atgrp` CLI
  uses that, so `atgrp join` and `atgrp mod` don't work against this
  server. Commands that write as the group go through the reference's own
  `org.atgrp.internal.getGroupAuth`, which this server doesn't have.
  `atgrp group handle` and `atgrp group deactivate` work.
- Neither can take a group moving out of this server. The reference moves
  groups only between its own hosts (`org.atgrp.internal.migrate*`), and
  vivarium's `createAccount` takes no existing DID.
- The reference's group sign-in sends a member to their own server from a
  console that must be `https` at a public name. That wasn't tried against
  this server. vivarium lets a member pick who they are without signing in.
- The reference keeps a labeler listing the six `org.atgrp.mod.defs`
  reasons and refuses other report reasons. A group here without a labeler
  takes any reason.
- When a member here leaves, the group's host refuses the notice that their
  confirmation was deleted, since they no longer write in the members
  space. Both hosts have dropped the member's records there by then.
- DID documents that give keys in the legacy 2019 form (the reference's
  test PLC does) are read as Multikey.

## What's not here yet

- Signing in to apps *as* a group (OAuth, as far as the member's roles
  allow), and the role checks on what a member writes as the group.
- `org.atgrp.requestJoin`, `leaveGroup`, join requests and invites.
- Moderation (`org.atgrp.mod.*`).
- Deactivating, deleting and moving groups, and the account page's Groups
  screens.
