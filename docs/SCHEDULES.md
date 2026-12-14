# Schedules (`exosphere-schedules`)

`crates/exosphere-schedules` holds everything about schedules except storage,
the clock and the actual server control: parsing a cron expression, finding
when it fires next, the model of a schedule and its tasks with validation, and
a deterministic runner that decides what to do and when. It reads no clock,
starts no thread and touches no database or server. The panel stores the
schedules, calls `Scheduler::poll` about once a second with the real time, and
implements the `Executor` trait on top of its power, console and (later)
backup code. The permission checks (`schedules.read`, `schedules.manage`)
belong to the routes.

## What is covered

- **Cron**: `Cron::parse` and `Cron::next_after(after, utc_offset_minutes)`.
- **Model**: `Schedule { id, server_id, name, cron, enabled, only_when_online,
  tasks }` and the tasks `Action::Command(text)`, `Wait { seconds }`,
  `Power(Start | Stop | Restart | Kill)` and `Backup`. `Schedule::validate`
  checks what a user can type. Tasks are stored as JSON:
  `{"type":"command","text":"say hi"}`, `{"type":"wait","seconds":300}`,
  `{"type":"power","action":"restart"}`, `{"type":"backup"}`.
- **Runner**: `Scheduler` with `set_schedules`, `poll`, `next_run`,
  `is_running` and `last_run`. `poll` returns events (`Started`, `Skipped`,
  `TaskDone`, `TaskFailed`, `Finished`) in order of schedule id, then task
  order. The same calls always give the same events.

## The cron dialect

Five fields separated by spaces or tabs (any number of them, also before and
after): minute `0-59`, hour `0-23`, day of month `1-31`, month `1-12` or
`jan`..`dec`, day of week `0-7` or `sun`..`sat` (0 and 7 are both Sunday).
Names are three letters, in any case, and only in the month and day-of-week
fields.

Each field is a comma-separated list of: `*`, a number, a range `a-b`, or a
step `*/n`, `a-b/n` or `a/n`. A step `a/n` runs from `a` to the top of the
field (so `5/20` in minutes is 5, 25, 45, and `1/2` in day of week is 1, 3, 5
and 7, which is Sunday). A step is from 1 to the top of the field (`*/60` is
refused in the minute field).

- **Day of month and day of week** follow Vixie cron: if the text of both
  fields begins with something other than `*`, a day matches when *either*
  matches (`0 0 13 * 5` is the 13th and every Friday). If either field begins
  with `*`, a day must match *both*. Vixie looks at the first character only,
  so `*/2` counts as a star: `0 0 */2 * 1` is Mondays that fall on an odd day.
  A range that covers everything, such as `1-31`, is not a star.
- A range may not be reversed: `5-1` and `mon-sun` are refused (write `1-7`
  for Monday to Sunday). Step 0, numbers out of range, empty fields or list
  parts (`1,,2`, `*/`, `1-`), unknown names, other characters (including
  new lines), the wrong number of fields and more than 200 characters are
  refused. Macros such as `@hourly` are refused, and the error says so.
- Cron errors never repeat the text they were given.
- Seconds are always zero. Parsing never panics, whatever the input.

`next_after` returns the first whole minute strictly after `after`, as unix
seconds (UTC), for a wall clock that is `utc_offset_minutes` ahead of UTC. The
offset is **fixed: there is no daylight-saving handling and no time-zone
database**. A host that moves its clocks twice a year runs one hour off on
one side of the change unless the caller passes a new offset (which today
means building a new `Scheduler`; runs in progress are not carried over).
Every wall-clock minute exists exactly once. The search stops after 8 × 366
days and returns `None` (Feb 30 never fires; Feb 29 combined with a
day-of-week star such as `0 0 29 2 */2` can need more than 8 years).

## Limits (`Schedule::validate`)

Name 1 to 64 characters, no control characters, not only blanks. A valid cron.
1 to 10 tasks. A command is 1 to 500 characters with no new line and no other
control character (this includes the Unicode line and paragraph separators) and
is not only blanks. A Wait is 1 to 3600 seconds, and all the Waits of one
schedule add up to at most 1800 seconds (so, in practice, no single Wait can
be over 1800). Lengths count characters, not bytes. Errors are fixed text and
never repeat the name, the cron text or a command; `Debug` output of a command
shows `Command(<hidden>)`. `id` and `server_id` are not checked here.

## How the runner behaves

- A schedule fires at most once per cron minute. `set_schedules(list, now)`
  computes every next fire time from `now`; after a restart nothing is caught
  up. Call `poll(now)` just before `set_schedules(list, now)` if a fire time
  could fall exactly on `now`.
- A late poll fires once, never once per missed minute. A fire time that is
  more than 60 seconds old when polled is moved forward without firing. Either
  way the next fire time becomes the first one strictly after `now`.
- A disabled schedule never starts and emits nothing (no `Skipped`);
  `SkipReason::Disabled` exists but is never sent. It has no next run.
- With `only_when_online` and a server that is not running, the fire is
  `Skipped { ServerOffline }`. A schedule that fires while its own previous run
  is still going is `Skipped { StillRunning }` (checked first, and a run that
  ends in the same poll still counts as running at that moment). Schedules of
  the same server may overlap; schedules of different servers never wait for
  each other.
- Tasks run in order. A run does at most one `Executor::execute` call per poll,
  so a long list cannot hog the thread; the first task runs in the poll that
  starts the run. `Wait` never blocks and is not passed to the executor: the
  run is parked until a poll with `now` at or after the resume time (counted
  from the poll in which the Wait began), and `TaskDone` for the Wait is sent
  then. A failed task sends `TaskFailed` (the executor's string, unchanged) and
  `Finished { ok: false }`; later tasks do not run. The last task sends
  `Finished { ok: true }` in the same poll.
- A run keeps the tasks and server it started with, even if the schedule is
  edited meanwhile. A run whose schedule was removed or disabled by
  `set_schedules` is dropped without another event.
- `last_run` is the `now` of the poll that last started the schedule; it is
  kept in memory while the id stays in the list. The panel should store it.
- Runs in progress live in memory only. After a restart they are gone and no
  `Finished` is ever sent for them: the panel should record every run it saw
  start but not finish as interrupted.
- If two schedules share an id, the first in the list wins. A cron text that
  does not parse never fires. `set_schedules` does not re-validate tasks.

## What is not covered by the crate

Storage, the real clock, the Tokio task, the routes and permissions, the
audit log, and the power, console and backup code behind the `Executor` are the
panel's (`exosphere-store`, `exosphere-web`; see `docs/API.md`).
Time zones and daylight saving, seconds in cron, `@` macros, `L`, `W`, `#`
and `?`, catching up missed runs after a restart, resuming runs after a
restart, running tasks in parallel, and retrying a failed task.
