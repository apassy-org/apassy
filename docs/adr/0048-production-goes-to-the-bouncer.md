# ADR 0048 — Production goes to the bouncer, with a stricter bar

Date: 2026-12-01.
Status: Accepted. The owner decided on 2026-12-01: "The bouncer should also work for
production, but be more sensitive."
Amends the production rule of [ADR 0010](0010-closing-open-decisions.md) and
[ADR 0031](0031-bouncer-decides-by-default.md) (owner decision (b) of 2026-11-02).

## Problem

A production credential with read-write or admin scope asked the owner at every run.
No remembered answer, allowance, or model answer could change it. One agent task with
one Home Assistant token gave the owner 23 questions in 35 minutes.

## Decision

1. **The first use asks.** A run with a confirmed production credential of read-write
   or admin scope asks the owner until the owner allowed production for this
   credential, this project, and this kind of action ("Allow production in PROJECT",
   the existing production allowance with the hosts of that run). The question offers
   that answer.
2. **Then the bouncer decides each run, with the production bar.** With a fitting
   allowance the run goes to the bouncer brain, which must say yes each time:
   - `task_match` at least 90% (`PRODUCTION_TASK_MATCH`; development needs 75%, or 80%
     for a default source). A calibration can raise it, never lower it.
   - Every other needed answer at least 90% certain (`PRODUCTION_CONFIDENCE`; 80%
     elsewhere): no leak, no destroy, no rule break, and for an allowance for reads,
     no write. The allowance covers the writes of the credential for its kind of
     action, so a certain read is not needed for a change or a deploy. Every other
     sensitive credential of the run still needs one.
   - A delete (`ActionKind::Delete`, `PRODUCTION_ALWAYS_ASKS`) always asks, and the
     card offers no allowance for it.
   - A remembered answer or an owner-taught pattern alone never starts the run.
3. **Unchanged.** Every rule flag of the command analysis asks (secret output, a host
   that is not a host of the provider, a production word, and the others), and so
   does a database host that the credential does not know. "Always ask me", "Always
   ask for this agent", one-time codes, a missing user request or declaration, a
   foreign project or host, the root or home folder, a missing or stopped bouncer
   brain, and the recheck after a decision stay as they are. Production with a bouncer
   brain on another host asks at each run, read-only too: production data stays on
   this Mac (ADR 0035). A credential that is production only by default asks until the
   owner labels it. Declared read-only production keeps its route (policy v9). A
   connector use keeps its own production rule.
4. **Words.** A production run that the bouncer allowed says "Allowed by the bouncer ·
   production" in the activity log, the decision log, and History. A question names
   its reason in one line: `ProductionAllowance` ("Production: allow it once, then the
   bouncer decides."), `ProductionDelete`, `ProductionTaskMatch` ("Production needs a
   closer fit to your task."), and `ProductionUnsure`. The policy version is
   `apassy-bouncer-v10`.

## Consequences

- One answer per project and kind of action replaces a question at each run. A run
  that does not fit the task closely, or that the brain is not sure of, still asks.
- A question asked by the production bar offers no remembered answer: no answer lowers
  the bar. A project answer is never offered when every credential of the run is
  confirmed production, because it saves nothing for them.
- The calibration replay and the pattern offer (`decide_learned`) still treat
  production with write or admin scope as owner-only, so they never teach a pattern
  for it.
