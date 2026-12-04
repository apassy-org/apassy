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
   **Allow Once** or **Deny**, with the same words and order as the Mac and the iPhone
   (Deny first).
2. **Not for production, not for deleting, not to remember.**
   - A run question for a production credential, a delete, a flagged run, or a question that needs
     a choice of environment shows on the watch with **Open on iPhone** and **Deny** only.
   - The watch never gives "Allow in PROJECT", an exception, a correction of a declaration, or any
     answer that lasts beyond one run.
3. **The same local check as access requests.** Allow Once needs the watch unlocked on the wrist:
   a fresh `LAContext` with `.deviceOwnerAuthenticationWithWristDetection`, passed to the
   signature with the Secure Enclave `answer_key` (ADR 0039 section 3). Deny is signed with the
   relay device key, as for access requests. The owner accepts again that this is weaker than
   Face ID.
4. **The Mac decides what the watch may answer.** The Mac marks each run question with whether a
   `watch` device may answer it (decision 2). The Mac verifies a watch answer against that mark,
   the `watch` row, and the `answer_key`, and refuses everything else fail closed. The first
   answer from any device wins; the others see "Answered on …".

## Changes this needs

| Where | Change |
| --- | --- |
| `relay-questions-v1` | A per-question flag "watch may answer: allow_once, deny"; a watch answer kind signed with `answer_key` |
| `owner_auth` (Mac) | Accept Allow Once and Deny from a `watch` row only for a flagged question; keep refusing every other kind |
| Watch app | List run questions next to access requests; the card of the design system (Deny, Allow Once, or Open on iPhone) |
| ADR 0039 | Decision 2 and the section 3 table point here |

## What does not change

- Access requests on the watch (ADR 0039).
- Production, deleting and remembered answers: the iPhone or the Mac only.
- The watch holds no vault items and no secret values.
