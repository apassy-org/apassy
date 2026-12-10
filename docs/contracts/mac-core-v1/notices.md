# Notices

A notice gives the owner the result of a host service operation. Use `cli`, `browser`,
or `autofill` as the source. Keep secrets out of the text.

Get a handle while the request still belongs to the current vault epoch. A worker
can keep the handle and post after it releases the Host mutex.

```rust
let notices = host.notices().at_epoch();
// Keep the handle with the request until the result is ready.
notices.post("cli", NoticeKind::Info, "Command line: GitHub is added.");
```

A lock, a vault change, or shutdown clears the list. A handle from a locked vault or
an earlier epoch cannot post. The desk keeps up to five notices. If the list is
full, it removes the oldest Info first, or the oldest Warning if there is no Info.
The desk cuts text after 500 Unicode scalar values and shows hidden characters
as `?`, with the same rules as card text. A notice with the same source, kind,
and display text as an entry in the list does not get a new entry.

| Request | Result |
| --- | --- |
| `{"op":"notices"}` | `{"notices":[{"id":1,"source":"cli","kind":"info","text":"Command line: GitHub is added."}]}`. The newest notice is first. The list is empty when there are no notices. |
| `{"op":"notice_dismiss","id":1}` | `{}`. An unknown ID also returns success. |

`id` is an unsigned 64-bit integer. IDs do not repeat during the life of the desk.
`kind` is `info` or `warning`. A malformed request returns `invalid_input`.
The `notices` topic tells the app to read the list again. A post, dismissal, or
clear sends the topic only when it changes the list. Rust does not set a timer.
The Mac app dismisses an Info notice after it shows for ten seconds in the visible
key window. The timer pauses when the window loses focus or another notice shows.
The owner can dismiss either kind. Neither operation needs an owner check.
