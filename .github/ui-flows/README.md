# Flow tests of the desktop app (the part `flows` of UI screenshots)

Each `NAME.flow` in this folder is one task of a person, from its start to its end, as
lines of steps. `run_flows.py` opens the real window of the tour example of the ref under
test (`examples/screenshots.rs`) on a scratch HOME under Xvfb and drives it through the
live mode of the tour (`APASSY_TOUR_LIVE`): one batch of steps, a capture of the window,
the next batch. It finds a button by its text on the screen (tesseract), so a flow says
`tap "Add Login"` and holds for another window size or layout.

The part runs only when the refs file asks for it: `@parts flows`. Without a `@parts`
line the workflow makes `demo`, `scenes` and `walk` as before.

    printf '%s\n' '@parts flows' "release $(git rev-parse origin/BRANCH)" > .github/ui-screenshots-refs.txt

Results: the images `flow-FLOW-NN-LABEL.png` in the artifact LABEL; in LABEL-logs, under
`flows/`, the text of each image (`FLOW/NN-LABEL.txt`: y, x, words), the steps with what
each found (`FLOW-steps.json`), the output of each window, and `flows-status.txt`. A step
that does not find its text is recorded as MISS with an image, and the flow goes on: the
images are the result, so a flow that is not clean does not fail the job.

## Limits

- Synthetic data only: the seeded vault of the tour and values such as `synthetic-token-0001`.
- No hosted service. `run.sh` runs the flows in a network namespace without a route to
  the internet, and `run_flows.py --offline` refuses to start when it can reach it. Connect
  and the relay are the in-process test servers of the tour scenes on 127.0.0.1
  (`tests/common/fake_connect.rs`, `tests/common/fake_relay.rs`).
- Linux only. No iPhone, no Watch, no Touch ID (the owner check is the passphrase), no
  browser extension, no real e-mail, no real payment.

## A flow file

    # title: One line that says what the person does
    @actor A                       a window on a new HOME with the seeded vault of the tour
    @actor B seed=none connect=A later
    A: tap "Settings"              a step of window A (without a name: the first window)

`@actor NAME` options: `seed=seed|seed-empty|none` (none: no vault, the start screen),
`raw` (do not type the tour passphrase at the start), `scene=NAME` (a Connect scene of the
tour), `relay=on|old|connect` (the relay scene), `connect=ACTOR` (use the test Connect of
that window), `home=ACTOR` (the HOME of another window, after its `stop`), `env=K=V,…`,
`later` (open it at its `start` step).

Steps of the tour, passed on as they are: `click X Y`, `type TEXT`, `paste TEXT`,
`key cmd+2`, `scroll X Y DY`, `wait S`, `size W H`, `ask`, `scene HOOK`, `paste-code`,
`connect-phone`, `access`, `embed on|off`, `minimize`, `restore`, `brain-host STATE`.

Steps of the driver:

| step | what it does |
| --- | --- |
| `shot LABEL` | keep an image of the window and its text |
| `side LABEL` | keep an image of the other windows of the app (the small question window) |
| `hover LABEL` | as `shot`, with the pointer where the last step left it (a tooltip) |
| `tap "TEXT" [options]` | click the text. `#2`: the second match from the top; `last`; `optional`; `in=x0,y0,x1,y1`: only in this part of the window; `row="OTHER"`: on the line of this other text; `field`: the control of the form row with this label; `rightN`, `+DX,DY`: move the click; `move`: only the pointer |
| `expect "TEXT"`, `absent "TEXT"` | a check of the screen, counted in the summary |
| `await "TEXT" [timeout=S]` | wait until the text shows |
| `when "TEXT" STEP`, `unless "TEXT" STEP` | the step only when the text is (is not) on the screen |
| `pass [PASSPHRASE]` | answer the owner check when it shows: the passphrase, then Return |
| `clip NAME` | keep the text that the window copied, as `$NAME` |
| `print NAME`, `ls PATH` | the value of a variable, or the names in a folder, in the log |
| `read NAME REGEX` | keep the first match of REGEX in the text of the screen |
| `file PATH TEXT` | write a synthetic file (`$TMP` is the scratch folder of the flow) |
| `xclick X Y`, `xtype TEXT`, `xkey NAME` | a click or keys of the X server, for the other window of the app (the tour reaches only the main one) |
| `xhide`, `xshow` | take the main window off the screen, and bring it back |
| `start`, `stop` | open or close the window of an actor |
| `sleep S`, `note TEXT` | wait without the window; a line for the log |

`$PASS` is the passphrase of the seeded vault of the tour.

To run only some flows, put their names (without `.flow`) in `only.txt`, one per line.

Several jobs at a time: a refs file with up to four lines runs one job for each. With a
file `shards/LABEL.txt`, the job with that label runs only the flows named there, so
four labels of the same commit share the flows:

    printf '%s\n' '@parts flows' "flows-a $sha" "flows-b $sha" "flows-c $sha" "flows-d $sha" > .github/ui-screenshots-refs.txt
