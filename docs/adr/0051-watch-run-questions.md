# ADR 0051 — The Apple Watch answers run questions without production

Date: 2026-12-04.
Status: accepted by the owner as a direction (2026-12-04: "rozszerzyć"). Not implemented. Before
implementation, the contract changes below need their own review; no release, deployment or
account change is authorized by this ADR.

Amends [ADR 0039](0039-apple-watch-access-requests.md), owner decision 2 ("access requests only")
and the table of its section 3. UX evidence: the owner's live test of 2026-12-03 (R5: "the watch
answers only access requests"), and the journeys of the Apassy design system (J5, storyboard
OwnerAway).

## Decision

1. **Run questions on the watch.** The watch shows run questions and answers them with
   **Deny** and, when permitted, **Allow Once**, in the words and order of the design system
   (Deny first). **Open on iPhone** opens the same verified request; when the iPhone cannot be
   reached, the question stays open for the Mac.
2. **Not for production, not for deleting, not to remember.**
   - Allow Once needs all of these, checked live by the asking Mac: a one-time approval is
     available, the action is known and is not `Delete`, `QuestionInfo.flags` is empty, and no
     item of the run is production or unconfirmed. The run-level `production` field alone is not
     enough, because it can be false for a production item.
   - Any other run question shows on the watch with **Open on iPhone** and **Deny** only.
   - The watch never gives "Allow in PROJECT", an exception, a correction of a declaration, or any
     answer that lasts beyond one run.
3. **The same local check as access requests.** Allow Once needs the watch unlocked on the wrist:
   a fresh `LAContext` with `.deviceOwnerAuthenticationWithWristDetection`, passed to the
   signature with the Secure Enclave `answer_key` (ADR 0039 section 3). Deny is signed with the
   relay device key, as for access requests. The watch app enforces wrist detection for each
   signature; the Mac can verify only the use of the key. Locked and off-wrist refusal is tested
   on a physical watch before release. The owner accepts again that this is weaker than Face ID.
4. **The Mac decides what the watch may answer.** The Mac marks each run question with what a
   `watch` device may answer (decision 2). Today the questions worker and `owner_auth` refuse every
   watch answer to a run question; this changes only as follows:
   - the asking Mac requires a live `watch` row with an exact relay device mapping for this team;
   - it verifies the choice, the signature, freshness, the current question digest, and the
     eligibility again at the time of the answer;
   - `deny` is accepted with `sign_key`, also on a Deny-only card; `approve` (one run) only with a
     distinct `answer_key` and a successful live eligibility check;
   - the queue applies the first valid terminal answer from any device; everything else is refused
     fail closed. Other devices see "Answered on …" only after a settle signed by the Mac.

## Changes this needs

| Where | Change |
| --- | --- |
| `relay-questions-v1` | A versioned per-question eligibility field bound into the signed answer; a watch `approve` signed with `answer_key`; a settle signed by the Mac that names the winning device |
| `owner_auth` and the questions worker (Mac) | Accept `deny` (with `sign_key`) and `approve` (with `answer_key`, after the live eligibility check) from a `watch` row for an eligible question; keep refusing every other kind |
| Watch app | List run questions next to access requests; the card of the design system (Deny, Allow Once, or Open on iPhone) |
| ADR 0039 | Decision 2, the section 3 table, the pairing text and the threat table point here |
| `ios-core-v1` | Sections 5.10 and 5.13 (what a watch may answer) |
| `relay-access-request-v1` | Section 4 (answer kinds per device kind) |

## What does not change

- Access requests on the watch (ADR 0039).
- Production, deleting and remembered answers: the iPhone or the Mac only.
- The watch holds no vault items and no secret values.
