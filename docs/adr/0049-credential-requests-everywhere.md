# ADR 0049 — Credential requests on every device, with the fields the agent names

Date: 2026-12-01.
Status: Accepted (owner, 2026-12-01). Implemented for review; physical Face ID acceptance pending.
Contract: [relay-credential-request-v1](../contracts/relay-credential-request-v1.md); the agent
action in [broker-v0](../contracts/broker-v0.md) section 4c.

## Context

An agent calls `apassy_ask_owner_for_credential`, for example "paste a Resend API key". Until now
the request showed only in Decisions › Requests of the Mac that runs the agent:

- credential requests (broker-v0 section 4c, `credential_request`) were local to that Mac;
- the relay feed reserved "open requests" for a later version (relay-feed-v1 section 1);
- the iPhone's Requests said "Requests from agents show in Apassy on your Mac".

Run questions already reach the owner's other Mac and iPhone over the relay questions carrier. A
credential request did not, so the agent waited until its question time ended.

The tool also took one value. A credential with several parts (a client ID and a client secret)
needed several requests, or a paste of a `.env` text that the owner had to compose. The agent knew
the parts but could not say so.

## Decision

1. **The agent names the fields.** `ask_owner_for_credential` requires `fields`: 1 to 8 entries,
   each a label, an optional variable name, whether it is secret, and an optional kind. A call
   without them gets `invalid_request` with one line that says what to send. The owner's form shows
   exactly these fields and needs every one. One secret field is detected as a pasted key; several
   fields become one item with a custom detail for each, and each field gets its own variable (the
   agent's name when no other credential uses it, else one made from the item and the field). A run
   of the item gets every field under its variable; the catalog and the answer list them.
2. **A new inner protocol on the unchanged carrier.** The asking Mac posts a signed card for each
   open request that an agent waits for: the agent, the name, the purpose, where to get it, the
   project, the fields, the expiry, and the request ID. No value. Same carrier, AAD, `to: member`,
   strict parsing, and a separate `protocol` tag with its own inner version, as access requests
   (ADR 0033). No fallback to the run or access parsers.
3. **An iPhone and another Mac answer with the values.** The value goes inside the end-to-end
   encrypted, signed answer; the relay never sees it. The signature binds the request, the card
   digest, the item name, every field name, and the digest of every value. An iPhone saves only with
   Face ID (its answer key); another Mac only after its owner check (its relay key). Dismiss needs
   neither. The asking Mac checks the sender (a live trusted row with the exact relay number), the
   key, the signature, and the digests, and saves through the same path as a local paste. Then the
   agent's call goes on.
4. **Never** an Apple Watch (it cannot paste; it shows nothing), and never a value in a
   notification, a log, the feed, the decision log, or the relay's clear metadata.
5. **No schema change.** The field list of an open request lives in memory on the asking Mac (the
   agent sends it with every call); the variables of the other fields of an item live in a synced
   `vault_secret` row `field-env-v1:<item uuid>`. Schema 36 stays with ADR 0047 release B.

## Consequences

- The owner can answer a credential request on any device of the vault while the agent waits.
- Old apps cannot read the card. They show their usual "update" state with no action; the asking
  Mac keeps its own form.
- After a restart of Apassy, an open request has no field list until the agent asks again; it shows
  one paste field and publishes no card.
- A credential card uses one of the relay's ten open questions of the asking Mac, at most one at a
  time, and waits while run questions are published.
- An item with several fields shows its fields as custom details. Renaming or removing such a field
  in the app makes runs of the item refuse with `needs_field` until the agent asks again.
- The answer is sealed with the vault's question key, which every device of the vault holds; only
  the asking Mac reads the answers of its question from the relay, which deletes them after 24
  hours.

## Amendment 2026-12-05 · Local requests in the Mac panel (ADR 0050)

The Mac request panel has three answers for a local credential request.

- **Save to &lt;vault&gt;** uses the existing vault transaction to save a new item, its
  field variables, and its origin, and settle the request. This needs no owner check.
  A new item gives no authority. The panel says “Saved to Personal · Apassy decides
  each use.”
- **Use Existing…** settles the request with an item in the open vault. The picker
  excludes archived items and items that the agent's Never rules hide. If the agent
  has an “only these items” list, this adds the item to the list. This needs an owner
  check for `LinkCredentialRequest`, which binds the request, its view, and the item.
  The ADR 0030 Touch ID window can cover this check. The agent gets `created:false`
  and the item's existing variable names. Apassy decides each use.
- **Deny** dismisses the request without an owner check. The agent reads “The owner
  declined to add this credential.” The same text applies to Not Now in the earlier Mac app.

The broker wire and vault format stay the same.
