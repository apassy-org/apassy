# ADR 0053 — Face ID on the iPhone allows its Apple Watch

Date: 2026-12-30.
Status: accepted by the owner as a requirement (2026-12-30: one switch on the iPhone, no QR code and no click on
the Mac). Implemented on a local integration branch; not released.

Amends [ADR 0039](0039-apple-watch-access-requests.md) (who adds a watch). Contract:
[connect-requests-v1](../contracts/connect-requests-v1.md) sections 8.1 to 8.4.

## Context

An Apple Watch got the requests of a vault after a QR code, or after an ask that the owner allowed with a click
and an owner check on the Mac. The owner wants one switch in the iPhone app: no code and no click on the Mac.

## Decision

- **The changed trust.** For the ask of an Apple Watch, a fresh Face ID on an iPhone that already answers
  requests replaces the owner check on the Mac. The answer key of that iPhone in the Secure Enclave signs one
  grant for exactly one watch and one attempt. The iPhone could already allow single requests with
  this key. Now it can also add one more device that allows single requests. It can add no iPhone, no Mac, and
  no setting.
- The grant replaces only the click. Every other check of an allowance stays, and the Mac adds the keys itself.
- The owner gate gets a narrow action for it. The remote answers of the feed get no new action.
- Off is a durable end of the keys, not a preference. It needs no signature, because it only takes authority
  away. Off shows only after every live Mac of the questions team confirmed it with two signatures, also a Mac
  that has no queue of its own: the relay still gives it the stored answers of a removed device.
- A revoke counts for a watch only. A refusal and a cancel end the keys of the attempt, so a grant is spent for
  good.
- A watch that may answer never reads as Off. Without its word the switch says that it is registered, and
  another watch that is allowed has a line and an Off of its own.
- The switch follows the identity of the watch, which is its relay key and not a name.

## Consequences

- A stolen iPhone with a passed Face ID can add a watch. It could already allow each request; the watch
  stays after the iPhone is gone, so the owner removes both. The Activity of the Mac shows the new watch.
- One Mac that is away holds the switch at Removing, and no new watch is turned on until it confirmed or the
  owner removed it. That is on purpose, and the app names the Mac. It is so after a refusal too.
- A Mac of an earlier version ignores the grant and shows the ask, and never confirms a removal.
- The run approvals of ADR 0051 do not change. The watch keeps one access request with Deny or Allow Once.

## Not chosen

- An answer of the feed as the allowance: it would give each remote answer a way to add devices.
- `requests off` as Off: a device with the open vault can turn it on again, and its keys stay.
- Only the Macs with a queue must confirm: a Mac without one could take an old Allow once after "Off".
- One Mac that makes the new question key for all: the merge keeps the newer key anyway, and a Mac that waits for
  another one would go on with the key that the watch had.
- A time stamp to prove that a queue record is newer than the revoke: the clocks of two devices differ.
