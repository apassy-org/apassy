# ADR 0053 — The owner approves an exact declaration on the iPhone

Date: 2026-12-31.
Status: owner-directed (2026-12-31); implemented for review. Not released. Physical Face ID acceptance pending.
Contract: [relay-declaration-request-v1](../contracts/relay-declaration-request-v1.md); the agent
action in [broker-v0](../contracts/broker-v0.md) section 4d.

## Context

A credential without a confirmed declaration counts as production, high risk, admin, and
irreversible (ADR 0008). Only the owner can change that, and the change needs an owner check on
the computer that has the vault: Touch ID or the passphrase. An owner who is away cannot give it.
The iPhone can label the environment of a credential, but only inside an answer to a waiting run
([relay-questions-v1](../contracts/relay-questions-v1.md)), and not the risk, the scope, or the
reversibility.

## Decision

1. **One typed operation.** An agent asks with `apassy_request_declaration` for one credential that
   it can see. It names all four values (environment, risk, scope, reversibility), an optional
   project, and a reason. It cannot name a provider: the provider decides the known hosts.
2. **The owner sees the exact change.** The asking Mac posts a signed card with the values before,
   the values after, the credential's name, UUID, and revision, what Apassy itself found in the
   credential, the agent, the project, and the reason. The iPhone computes the effects from these
   values, not from the text of the agent.
3. **Approve needs Face ID for this answer.** The iPhone signs with its Secure Enclave answer key and
   a new Face ID, never the reuse window of the settings. Deny needs none. Only an iPhone of the
   vault can answer. An Apple Watch and another Mac cannot: neither has a key that is bound to a
   biometric check.
4. **The Mac checks everything again** in the vault session that asked, then writes the declaration
   in one transaction, only when the UUID, the revision, the whole earlier declaration, and its
   last history event are still the same.
5. **It gives no authority.** No session, no proof, and no passphrase leaves or enters the Mac. The
   operation writes the declaration, the source of its values, and one history event. It makes no
   grant, no evaluation scope, no remembered answer, and no allowance. In the same transaction it
   **removes** the remembered answers, the production allowances, and the active patterns of the
   credential, so an old permission cannot count again under the new values. A run that already
   waits ends with `authorization_changed`. The bouncer decides each later use with the existing
   rules, production included (ADR 0048).
6. **It cannot undo an owner's choice.** A value that the owner confirmed only gets stricter this
   way, and a project that is set stays. The owner loosens these on the computer. So the operation
   loosens only values that Apassy guessed or took by default.
7. **Apassy refuses a value below a strong signal.** When the value or the variable of the
   credential shows production (or a higher risk, a wider scope, or a less reversible effect) and
   the agent asks for less, nothing goes to the iPhone. The owner can still decide on the computer.
8. **Short and in memory.** A card lives 5 minutes. A lock, another vault, a restart, a cancelled
   call, or the end of the wait drops the request. An agent has
   one open request and makes at most 5 in an hour; a lock clears the count.
9. **A new inner protocol on the unchanged relay.** `apassy-declaration-request` version 1 uses the
   carrier of ADR 0049. The relay server does not change. Old apps show their "update" state and
   offer no action. Without an iPhone with an answer key, the agent gets `no_approver` at once. The
   vault does not know the app version of a device: with an iPhone on an older app the request
   ends after its 5 minutes, and nothing changes.

## Consequences

- The local owner check, `apassy item declare`, and the Declaration sheet do not change.
- A looser declaration of an unconfirmed value lets the bouncer decide runs that asked before. That is
  the purpose of a declaration. The iPhone says so before Face ID. Nothing runs from the approval
  itself.
- An approval also confirms values that were a guess, even when they do not change. The bouncer then
  drops its stricter match for guesses (ADR 0031). The iPhone names this as less protection.
- An agent can rename a credential that it made, so the name on the card can be its choice. The card
  does not say this in version 1. The reason is agent text, as in ADR 0049.
- Remembered answers are local to each Mac (`owner_answer` does not sync). Another Mac of the vault
  keeps its own; they apply there as after any change of a declaration.
- The Mac has no card of its own for this request in this version. It shows the question in Activity.
  When the owner sets exactly these values on the Mac, the request ends as applied.
- The signature proves the use of a key that needs Face ID. The Mac cannot verify the biometric check
  itself (the same limit as ADR 0033 and ADR 0049).
