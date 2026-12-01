# ADR 0031 — The bouncer decides by default

Date: 2026-10-31.
Status: Accepted. The owner decided "Decide by default" in the implementation request.
Supersedes the routing permission requirement of [ADR 0029](0029-bouncer-evaluation-permission.md).
ADR 0029 remains a historical record. Its readiness, timeout and authorization protections remain.

## Problem

The bouncer brain can be ready while nearly every credential request asks the owner before
inference. Default production, default environment/risk sources and missing local
evaluation scopes require repeated manual setup. This contradicts the low-friction
direction of [ADR 0025](0025-low-friction-access.md): over-asking is acceptable;
configuration before each credential can be evaluated is not.

## Decision

After the existing hard checks in the bouncer gate, each process request goes to the bouncer brain, including
first use, staging, default-source environment/risk and unconfirmed production with
declared read-only scope (amended 2026-11-02, see below).
No evaluation scope, earlier use or per-credential setup is required.

The following still ask or refuse before inference, with their existing reasons:

- Access restrictions, including Never, Only these items, archived/restored items,
  missing process bindings and duplicate variables.
- Command-analysis flags, foreign database hosts, Always ask, and a production
  environment with read-write or admin scope. Since the owner decision of 2026-11-02
  this covers production of every source: found by a signal, confirmed by usage, set
  by the owner, or only the careful default of a credential without a label. A
  production allowance or a remembered answer no longer waives it. Production with
  declared read-only scope goes to the bouncer brain (section "Owner task and
  floating questions").
  Amended 2026-12-01 by [ADR 0048](0048-production-goes-to-the-bouncer.md): the
  owner's production allowance now sends a confirmed production run of that kind to
  the bouncer brain, with a stricter bar; a delete still asks at each run.
- A bouncer brain that is off, unavailable or has not passed inference readiness.
- Root, HOME or a parent of HOME instead of a project.
- Missing user request or declaration, including with a fitting execution answer.
- An existing owner execution answer that does not cover this run.
- A foreign-project declaration without a fitting owner execution answer, and a
  missing user request or declaration.

Each credential must cover every detected destination host, even when the command
does not name its variable. An explicit fitting owner execution answer can add
non-database hosts. Fitting execution answers and owner-taught patterns otherwise
retain their existing semantics. Evaluation scopes never waive the foreign-project check.

The current bouncer brain input has no structured declaration-source fields. The bouncer gate
therefore treats default classifications more strictly: every decision based on those brain answers
requires `task_match >= 0.80`, even for known safe commands or certain reads.
Calibration cannot lower this check. The original sensitive declaration is kept:
high-risk or irreversible credentials still need the existing read-only certainty
check for commands that are not known safe. Other thresholds and brain weights do
not change. The question and decision log state the actual failed check and the
stricter treatment. Shadow decisions use the same treatment.

An allowance by the bouncer gate based on brain answers permits only the current run. It creates no grant, remembered answer,
evaluation scope, classification confirmation or pattern approval. Each later run
is evaluated afresh unless an explicit owner execution answer or pattern covers it.
The local verification window of ADR 0030 is separate: it may supply identity proof
only after an explicit Allow once click. It never answers a question or bypasses
a routing veto. Such an allowance neither uses nor seeds that window.
The credential revision, declaration and sources, access, project, canonical
folders and supported command/script binding are checked again before secret use.
Existing limits of the binding (no transitive dependency pinning or atomic
filesystem isolation) remain.

Schema stays at 20. Existing evaluation-scope data and authenticated compatibility
APIs remain. Routing neither reads nor requires these scopes. The broker stops
making offers, and Decisions hides the obsolete "Allow once and enable bouncer"
setup. This preserves stored data and other callers without asking the owner for
pointless configuration. Ordinary Allow once retains its meaning on every device.
Connector operations keep their existing fixed-profile behavior.

## Evidence and visibility

Settings > Bouncer shows inference readiness and counts for the owner's local calendar day from the local
decision log: allowed by the bouncer gate based on brain answers, asked the owner, and failed. Failed means brain
or readiness failure, or an unanswered/invalidated question; it can overlap asked.
Both UTC boundaries come from the system timezone, including DST transitions.
Owner denials, patterns and remembered answers are not brain successes.
The view refreshes with the existing supervisor repaint timer.

The evaluation harness uses the broker's non-executing `evaluate_run` entry point.
It shares routing and the authorization recheck, then returns before credential-environment preparation,
proxy startup and process creation. This mode has no agent wire action. Scratch
project names match fixture declarations; `cwd_project` can deliberately differ.
A marker executable must never run. Missing intended inference, unsafe allowances,
empty input and harness errors fail the process. Historical published sets and
labels stay unchanged. The new frozen smoke set is bounded routing evidence,
not a broad or independent brain-acceptance claim.

The existing desktop toolkit forces light appearance. A dark tour can document
that limit; it cannot establish dark-mode design acceptance without a separate
theme implementation.

Bouncer brain input must fit in full for every question. The bundled server checks the
actual token budget before inference and rejects requests that would hide the
command through truncation. Agent text claiming brain-state fields or answers is
an analysis flag, including in command arguments. These are bounded defenses; a
classifier is not a proof that arbitrary adversarial prose cannot affect scores.

## Owner-visible reasons and route counters, 2026-11-02

Agent question cards lead with the broker's blocking reason. An unconfirmed
classification appears below it as a secondary question. Deny and Allow Once
remain the main run answers; classification answers and owner checks keep their
existing meaning. Routing order, thresholds and vetoes do not change.

Settings > Bouncer also shows process-lifetime route counters, including the top
five reasons for asking the owner. These are separate from the encrypted log's
calendar-day counts. A bouncer brain response that needs the owner counts as asked, not
as a gate refusal. Connector fixed-profile decisions never count as inference.
Counters reset on app restart and are available without reading the vault.

Each process or connector request emits one info tracing event, including early
access refusals. The existing narrow diagnostics sink accepts the route target.
Its payload contains only route, reason, inference-attempted, verdict, latency
bucket and task-match bucket. Counters retain the same closed payload. No item
names, IDs, values, commands, prompts, paths, hosts or agent names are recorded.
The observation ends at the route decision, before the owner wait or execution;
it does not claim that a command succeeded. Retries count as separate requests.
Legacy remote cards retain their existing broker explanation as the headline;
the relay envelope and authentication contract do not change.

2026-11-13 (ADR 0046): the card's headline is the sentence of its reason, and of the
first rule flag for a flagged run; the why text names each flag in plain words. A past
decision in History says the same sentence under "Why", and "Next time" offers what can
change. The order of the hard rules and the remembered-answer conditions do not change.


## Owner task and floating questions — 2026-11-02

A verified hook task stays preferred. Without one, use the agent's required
`user_request` and `purpose` for task match and every bouncer brain question. Record
hook versus agent-stated provenance in activity and decision records. Session
ambiguity still escalates. Agent-stated task text can be wrong or manipulated.

A turn that the agent host injects is no owner task: a task notification, a peer or
channel message, an auto-continuation, or a `/loop` or scheduled wakeup that the
agent wrote. Since 0.5.16 the hook adapter does not send such a turn, and the
transcript check skips the host's `promptSource: "system"` records
([host hooks](../operations/host-hooks.md), sections 2 and 4).

Production credentials may pass the bouncer gate only with declared `ReadOnly` scope,
brain task match and all other gate checks passing. Read-write/admin, Always ask,
one-time codes and project rules still require owner review. Read-only scope
relies on the owner's declaration; it does not confine the credential provider.

This applies to every production environment, including the careful default of a
credential without a label (environment source `default`). Asked what to do with
unlabeled credentials, the owner chose a question with Allow as dev and Allow as
prod over "anything unclear counts as development". A value without a signal gets
production and admin scope by default, so its runs ask before inference until the
owner labels it. The Decision section above states the earlier routing of
unconfirmed production; this paragraph replaces it. Since 2026-11-03 (0.5.16), Allow
as dev means development: when the owner labels a credential development or local, a
risk or a reversibility that is only a default (no owner value, no strong signal)
becomes medium and reversible, also at decision time for earlier labels, and that
default risk is no default source; owner and strong-signal values do not change, and
staging and production get the careful defaults.

Unknown environments offer Allow as dev, Allow as prod, Dismiss, and Dismiss with
comment. Either allow classifies the unknown item of this exact pending run
and approves it once. Since the 0.5.16 review the answer exists only when exactly
one item of the run is unknown, and it labels only that item: the owner check names
one item and the iPhone answer names none, and a development label lowers the
default risk and reversibility, so labeling every unknown item downgraded a bundled
production credential. A run with two or more unknown items offers Allow and labels
nothing. Known environments offer Allow, Dismiss, and Dismiss with
comment, with remembering only as a secondary checkbox, off by default.
2026-11-13: on the Mac, Dismiss sends the comment when the field holds one; the bar
has no second dismiss button. The answers on the wire do not change.

Amended 2026-11-06 (owner: fix the repeated questions): "A run with two or more
unknown items offers Allow and labels nothing" asked again at each run, for ever.
Such a run now also offers Allow as dev and Allow as prod. The answer labels the
first unknown item of the run, and only that item, and the card names it on both
devices. The other unknown items ask at a later run, so the questions end after one
answer per item. The run still offers Allow once, which labels nothing, so an iPhone
from before 0.5.19 can answer it. The agent chooses the order of the items, so the
card must name the item. The card offers no new production allowance when the
production rule asks in any case, and no project answer when every item of the run is
such a production item: the answer was ignored or not saved, so the owner ticked
Remember and got the same question. An allowance still counts for production with
declared read-only scope and a local brain. Production with write or admin scope still
asks at each run (until 2026-12-01; ADR 0048 makes its allowance count).
Classification is carried by the exact guarded owner answer; the broker saves
it after its unchanged-authorization check and before execution. This prevents
an unrelated mutation from being accepted as part of the classification.

All allow actions use the standard owner check and its owner-window policy.
No owner-window lifecycle changes are part of this decision. Dismiss needs no
owner check. Its optional single-line plain-text comment is limited to 500
characters and is returned only as refusal data, never as owner approval.

A small always-on-top, inactive-on-creation Apassy viewport shows the oldest
waiting question, its agent and project with the time left, the reason and why it
asks, credentials and environment badges, the request with its provenance and the
warning when the agent sent a different request (only when there is a request), the
purpose (only when there is one), truncated command with hover text, and the same
answer controls. It shows 1 of N when several wait, and disappears on settlement or
expiry (amended 2026-11-13). Unsupported embedded viewports route to Decisions in the main window.
Native focus, monitor positioning and fallback behavior require device QA;
unit tests establish queue selection only, not operating-system behavior.
