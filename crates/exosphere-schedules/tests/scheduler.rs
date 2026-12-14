// SPDX-License-Identifier: AGPL-3.0-only
//! The scheduler: when it fires, what it skips, how runs go on, and that the
//! events are the same every time.

use std::collections::HashSet;

use exosphere_schedules::{
    Action, Event, Executor, PowerAction, Schedule, Scheduler, SkipReason, LATE_GRACE_SECONDS,
};

/// 2024-01-01 00:00:00 UTC, a Monday.
const T0: i64 = 1_704_067_200;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
/// 04:00:00 on the first day.
const FOUR: i64 = T0 + 4 * HOUR;

/// An executor that records what it was asked and can be told to say no.
#[derive(Default)]
struct Fake {
    offline: HashSet<String>,
    calls: Vec<(String, Action)>,
    online_checks: Vec<String>,
    failing: Vec<(Action, String)>,
}

impl Fake {
    fn offline(servers: &[&str]) -> Fake {
        Fake {
            offline: servers.iter().map(|s| s.to_string()).collect(),
            ..Fake::default()
        }
    }

    fn failing(action: Action, error: &str) -> Fake {
        Fake {
            failing: vec![(action, error.to_string())],
            ..Fake::default()
        }
    }

    fn commands(&self) -> Vec<String> {
        self.calls
            .iter()
            .filter_map(|(_, a)| match a {
                Action::Command(c) => Some(c.clone()),
                _ => None,
            })
            .collect()
    }
}

impl Executor for Fake {
    fn is_online(&mut self, server_id: &str) -> bool {
        self.online_checks.push(server_id.to_string());
        !self.offline.contains(server_id)
    }

    fn execute(&mut self, server_id: &str, action: &Action) -> Result<(), String> {
        self.calls.push((server_id.to_string(), action.clone()));
        match self.failing.iter().find(|(a, _)| a == action) {
            Some((_, error)) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

fn cmd(text: &str) -> Action {
    Action::Command(text.to_string())
}

fn wait(seconds: u32) -> Action {
    Action::Wait { seconds }
}

fn sched(id: &str, server: &str, cron: &str, tasks: Vec<Action>) -> Schedule {
    Schedule {
        id: id.into(),
        server_id: server.into(),
        name: format!("schedule {id}"),
        cron: cron.into(),
        enabled: true,
        only_when_online: false,
        tasks,
    }
}

/// A daily 04:00 schedule on server `srv`.
fn daily(id: &str, tasks: Vec<Action>) -> Schedule {
    sched(id, "srv", "0 4 * * *", tasks)
}

fn started(id: &str) -> Event {
    Event::Started {
        schedule_id: id.into(),
    }
}

fn skipped(id: &str, reason: SkipReason) -> Event {
    Event::Skipped {
        schedule_id: id.into(),
        reason,
    }
}

fn done(id: &str, index: usize) -> Event {
    Event::TaskDone {
        schedule_id: id.into(),
        index,
    }
}

fn failed(id: &str, index: usize, error: &str) -> Event {
    Event::TaskFailed {
        schedule_id: id.into(),
        index,
        error: error.into(),
    }
}

fn finished(id: &str, ok: bool) -> Event {
    Event::Finished {
        schedule_id: id.into(),
        ok,
    }
}

/// A scheduler on UTC with these schedules, set at `now`.
fn make(list: Vec<Schedule>, now: i64) -> Scheduler {
    let mut s = Scheduler::new(0);
    s.set_schedules(list, now);
    s
}

// ---------------------------------------------------------------- firing

#[test]
fn a_schedule_fires_once_at_its_cron_minute() {
    let mut s = make(
        vec![daily("a", vec![cmd("say hi")])],
        T0 + 3 * HOUR + 59 * 60,
    );
    let mut x = Fake::default();
    assert_eq!(s.next_run("a"), Some(FOUR));
    assert_eq!(s.poll(FOUR - 1, &mut x), vec![]);
    assert!(x.calls.is_empty());
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![started("a"), done("a", 0), finished("a", true)]
    );
    assert_eq!(x.commands(), vec!["say hi"]);
    assert_eq!(s.next_run("a"), Some(FOUR + DAY));
    // Polling again in the same minute, or later, does nothing.
    for now in [FOUR, FOUR + 1, FOUR + 30, FOUR + 59, FOUR + 60, FOUR + HOUR] {
        assert_eq!(s.poll(now, &mut x), vec![], "now = {now}");
    }
    assert_eq!(x.calls.len(), 1);
    // And it fires again the next day.
    assert_eq!(s.poll(FOUR + DAY, &mut x).len(), 3);
    assert_eq!(x.calls.len(), 2);
}

#[test]
fn a_late_poll_fires_once_not_once_per_missed_minute() {
    // Every minute. Set at 00:00:10, so the first fire time is 00:01:00.
    let mut s = make(
        vec![sched("a", "srv", "* * * * *", vec![cmd("x")])],
        T0 + 10,
    );
    let mut x = Fake::default();
    assert_eq!(s.next_run("a"), Some(T0 + 60));
    // The panel was busy and polls 59 seconds late.
    let events = s.poll(T0 + 119, &mut x);
    assert_eq!(
        events,
        vec![started("a"), done("a", 0), finished("a", true)]
    );
    assert_eq!(x.calls.len(), 1);
    assert_eq!(s.next_run("a"), Some(T0 + 120));
    assert_eq!(s.poll(T0 + 119, &mut x), vec![]);

    // Exactly 60 seconds late: two minutes were missed, one run happens.
    let mut s = make(vec![sched("a", "srv", "* * * * *", vec![cmd("x")])], T0);
    let mut x = Fake::default();
    let events = s.poll(T0 + 120, &mut x);
    assert_eq!(
        events,
        vec![started("a"), done("a", 0), finished("a", true)]
    );
    assert_eq!(x.calls.len(), 1);
    assert_eq!(s.next_run("a"), Some(T0 + 180));
}

#[test]
fn a_fire_time_more_than_60_seconds_old_is_moved_on_without_firing() {
    assert_eq!(LATE_GRACE_SECONDS, 60);
    let mut s = make(vec![sched("a", "srv", "* * * * *", vec![cmd("x")])], T0);
    let mut x = Fake::default();
    assert_eq!(s.next_run("a"), Some(T0 + 60));
    // 61 seconds late: nothing happens, the schedule moves on.
    assert_eq!(s.poll(T0 + 121, &mut x), vec![]);
    assert!(x.calls.is_empty());
    assert_eq!(s.next_run("a"), Some(T0 + 180));
    assert_eq!(s.last_run("a"), None);
    // An hour late (the machine slept): same.
    assert_eq!(s.poll(T0 + HOUR + 5, &mut x), vec![]);
    assert!(x.calls.is_empty());
    assert_eq!(s.next_run("a"), Some(T0 + HOUR + 60));
    // And it carries on firing on time afterwards.
    assert_eq!(s.poll(T0 + HOUR + 60, &mut x).len(), 3);
    assert_eq!(x.calls.len(), 1);
}

#[test]
fn a_stale_schedule_does_not_even_ask_whether_the_server_is_online() {
    let mut list = sched("a", "srv", "* * * * *", vec![cmd("x")]);
    list.only_when_online = true;
    let mut s = make(vec![list], T0);
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 500, &mut x), vec![]);
    assert!(x.online_checks.is_empty());
}

#[test]
fn nothing_is_caught_up_after_a_restart() {
    // The panel starts at 04:30:30; the 04:00 run of today is not made up.
    let mut s = make(vec![daily("a", vec![cmd("x")])], FOUR + 30 * 60 + 30);
    let mut x = Fake::default();
    assert_eq!(s.next_run("a"), Some(FOUR + DAY));
    assert_eq!(s.poll(FOUR + 30 * 60 + 31, &mut x), vec![]);
    assert_eq!(s.poll(FOUR + 5 * HOUR, &mut x), vec![]);
    assert!(x.calls.is_empty());
    assert_eq!(s.last_run("a"), None);
}

#[test]
fn set_schedules_computes_the_next_fire_times_from_now() {
    let list = vec![daily("a", vec![cmd("x")])];
    let mut s = make(list.clone(), T0);
    assert_eq!(s.next_run("a"), Some(FOUR));
    // Setting again later computes again from the later time.
    s.set_schedules(list.clone(), FOUR + 1);
    assert_eq!(s.next_run("a"), Some(FOUR + DAY));
    // A minute that falls exactly on `now` is not fired by the next poll.
    s.set_schedules(list, FOUR);
    assert_eq!(s.next_run("a"), Some(FOUR + DAY));
}

#[test]
fn the_wall_clock_offset_decides_when_it_fires() {
    let list = vec![daily("a", vec![cmd("x")])];
    // UTC+8: 04:00 local is 20:00 UTC the evening before.
    let mut s = Scheduler::new(480);
    s.set_schedules(list.clone(), T0);
    assert_eq!(s.next_run("a"), Some(T0 + 20 * HOUR));
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 20 * HOUR - 1, &mut x), vec![]);
    assert_eq!(s.poll(T0 + 20 * HOUR, &mut x).len(), 3);
    // UTC-5: 04:00 local is 09:00 UTC.
    let mut s = Scheduler::new(-300);
    s.set_schedules(list, T0);
    assert_eq!(s.next_run("a"), Some(T0 + 9 * HOUR));
}

#[test]
fn a_clock_that_goes_backwards_does_not_fire_again() {
    let mut s = make(vec![daily("a", vec![cmd("x")])], T0);
    let mut x = Fake::default();
    assert_eq!(s.poll(FOUR, &mut x).len(), 3);
    assert_eq!(s.poll(FOUR - 3 * HOUR, &mut x), vec![]);
    assert_eq!(s.poll(FOUR, &mut x), vec![]);
    assert_eq!(s.poll(FOUR + 1, &mut x), vec![]);
    assert_eq!(x.calls.len(), 1);
}

// -------------------------------------------------------------- disabled

#[test]
fn a_disabled_schedule_never_starts_and_says_nothing() {
    let mut a = daily("a", vec![cmd("x")]);
    a.enabled = false;
    let mut b = sched("b", "srv", "* * * * *", vec![cmd("y")]);
    b.enabled = false;
    b.only_when_online = true;
    let mut s = make(vec![a, b], T0);
    let mut x = Fake::offline(&["srv"]);
    assert_eq!(s.next_run("a"), None);
    assert_eq!(s.next_run("b"), None);
    for minute in 0..(3 * 24 * 60) {
        let now = T0 + minute * 60;
        assert_eq!(s.poll(now, &mut x), vec![], "now = {now}");
    }
    assert!(x.calls.is_empty());
    assert!(x.online_checks.is_empty());
    assert!(!s.is_running("a"));
    assert_eq!(s.last_run("a"), None);
}

#[test]
fn enabling_a_schedule_makes_it_fire() {
    let mut a = daily("a", vec![cmd("x")]);
    a.enabled = false;
    let mut s = make(vec![a.clone()], T0);
    a.enabled = true;
    s.set_schedules(vec![a], T0 + 60);
    assert_eq!(s.next_run("a"), Some(FOUR));
    let mut x = Fake::default();
    assert_eq!(s.poll(FOUR, &mut x).len(), 3);
}

// --------------------------------------------------------------- offline

#[test]
fn only_when_online_skips_a_server_that_is_not_running() {
    let mut a = sched("a", "srv", "* * * * *", vec![cmd("x")]);
    a.only_when_online = true;
    let mut s = make(vec![a], T0);
    let mut x = Fake::offline(&["srv"]);
    assert_eq!(
        s.poll(T0 + 60, &mut x),
        vec![skipped("a", SkipReason::ServerOffline)]
    );
    assert!(x.calls.is_empty());
    assert!(!s.is_running("a"));
    assert_eq!(s.last_run("a"), None);
    assert_eq!(x.online_checks, vec!["srv"]);
    // Once per cron minute, not once per poll.
    assert_eq!(s.poll(T0 + 60, &mut x), vec![]);
    assert_eq!(s.poll(T0 + 90, &mut x), vec![]);
    assert_eq!(
        s.poll(T0 + 120, &mut x),
        vec![skipped("a", SkipReason::ServerOffline)]
    );
    // When the server is up the schedule runs.
    let mut x = Fake::default();
    assert_eq!(
        s.poll(T0 + 180, &mut x),
        vec![started("a"), done("a", 0), finished("a", true)]
    );
    assert_eq!(x.calls.len(), 1);
}

#[test]
fn a_schedule_without_only_when_online_runs_on_a_stopped_server() {
    // (A power "start" task is the usual reason.)
    let mut s = make(
        vec![sched(
            "a",
            "srv",
            "* * * * *",
            vec![Action::Power(PowerAction::Start)],
        )],
        T0,
    );
    let mut x = Fake::offline(&["srv"]);
    assert_eq!(s.poll(T0 + 60, &mut x).len(), 3);
    assert_eq!(x.calls.len(), 1);
    assert!(x.online_checks.is_empty());
}

#[test]
fn is_online_is_asked_about_the_schedules_own_server_only_when_it_is_due() {
    let mut a = sched("a", "one", "0 4 * * *", vec![cmd("x")]);
    a.only_when_online = true;
    let mut b = sched("b", "two", "0 4 * * *", vec![cmd("y")]);
    b.only_when_online = true;
    let mut s = make(vec![a, b], T0);
    let mut x = Fake::offline(&["one"]);
    s.poll(T0 + HOUR, &mut x);
    assert!(x.online_checks.is_empty());
    let events = s.poll(FOUR, &mut x);
    assert_eq!(x.online_checks, vec!["one", "two"]);
    assert_eq!(
        events,
        vec![
            skipped("a", SkipReason::ServerOffline),
            started("b"),
            done("b", 0),
            finished("b", true)
        ]
    );
}

// ----------------------------------------------------------- still running

#[test]
fn a_schedule_that_fires_while_it_runs_is_skipped_not_started_twice() {
    let mut s = make(
        vec![sched("a", "srv", "* * * * *", vec![wait(150), cmd("z")])],
        T0,
    );
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 60, &mut x), vec![started("a")]);
    assert!(s.is_running("a"));
    assert_eq!(
        s.poll(T0 + 120, &mut x),
        vec![skipped("a", SkipReason::StillRunning)]
    );
    // One event per cron minute.
    assert_eq!(s.poll(T0 + 120, &mut x), vec![]);
    assert_eq!(
        s.poll(T0 + 180, &mut x),
        vec![skipped("a", SkipReason::StillRunning)]
    );
    assert!(s.is_running("a"));
    // The wait began at 00:01:00 and ends at 00:03:30.
    assert_eq!(s.poll(T0 + 209, &mut x), vec![]);
    assert_eq!(
        s.poll(T0 + 210, &mut x),
        vec![done("a", 0), done("a", 1), finished("a", true)]
    );
    assert_eq!(x.commands(), vec!["z"]);
    assert!(!s.is_running("a"));
    // Free again: the next minute starts a new run.
    assert_eq!(s.poll(T0 + 240, &mut x), vec![started("a")]);
    assert_eq!(s.last_run("a"), Some(T0 + 240));
}

#[test]
fn still_running_is_reported_before_the_server_being_offline() {
    let mut a = sched("a", "srv", "* * * * *", vec![wait(300), cmd("z")]);
    a.only_when_online = true;
    let mut s = make(vec![a], T0);
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 60, &mut x), vec![started("a")]);
    // The server goes down while the run waits; the next fire is still
    // "still running", and the executor is not even asked.
    let mut down = Fake::offline(&["srv"]);
    assert_eq!(
        s.poll(T0 + 120, &mut down),
        vec![skipped("a", SkipReason::StillRunning)]
    );
    assert!(down.online_checks.is_empty());
}

#[test]
fn a_run_that_ends_in_the_same_poll_as_the_next_fire_still_counts_as_running() {
    let mut s = make(
        vec![sched("a", "srv", "* * * * *", vec![wait(60), cmd("z")])],
        T0,
    );
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 60, &mut x), vec![started("a")]);
    assert_eq!(
        s.poll(T0 + 120, &mut x),
        vec![
            skipped("a", SkipReason::StillRunning),
            done("a", 0),
            done("a", 1),
            finished("a", true)
        ]
    );
}

// --------------------------------------------------------------- the tasks

#[test]
fn tasks_run_in_order_one_executor_call_per_poll() {
    let tasks = vec![
        cmd("one"),
        Action::Power(PowerAction::Restart),
        Action::Backup,
        cmd("four"),
    ];
    let mut s = make(vec![daily("a", tasks.clone())], T0);
    let mut x = Fake::default();
    assert_eq!(s.poll(FOUR, &mut x), vec![started("a"), done("a", 0)]);
    assert_eq!(x.calls.len(), 1);
    assert_eq!(s.poll(FOUR + 1, &mut x), vec![done("a", 1)]);
    assert_eq!(x.calls.len(), 2);
    assert_eq!(s.poll(FOUR + 1, &mut x), vec![done("a", 2)]);
    assert_eq!(x.calls.len(), 3);
    assert_eq!(
        s.poll(FOUR + 2, &mut x),
        vec![done("a", 3), finished("a", true)]
    );
    assert_eq!(x.calls.len(), 4);
    let seen: Vec<Action> = x.calls.iter().map(|(_, a)| a.clone()).collect();
    assert_eq!(seen, tasks);
    assert!(x.calls.iter().all(|(server, _)| server == "srv"));
    assert!(!s.is_running("a"));
}

#[test]
fn a_long_list_cannot_hog_the_thread() {
    // 25 tasks is more than validate() allows; the runner must still never
    // call the executor more than once per poll for one run.
    let tasks: Vec<Action> = (0..25).map(|i| cmd(&format!("c{i}"))).collect();
    let mut s = make(vec![daily("a", tasks)], T0);
    let mut x = Fake::default();
    for i in 0..25usize {
        let before = x.calls.len();
        let events = s.poll(FOUR + i as i64, &mut x);
        assert_eq!(x.calls.len(), before + 1, "poll {i}");
        assert!(events.contains(&done("a", i)));
    }
    assert!(!s.is_running("a"));
    assert_eq!(x.calls.len(), 25);
}

#[test]
fn a_wait_parks_the_run_until_its_time_and_never_reaches_the_executor() {
    let mut s = make(vec![daily("a", vec![cmd("a"), wait(30), cmd("b")])], T0);
    let mut x = Fake::default();
    // The wait begins in the same poll as the task before it.
    assert_eq!(s.poll(FOUR, &mut x), vec![started("a"), done("a", 0)]);
    assert_eq!(x.commands(), vec!["a"]);
    for now in [FOUR + 1, FOUR + 15, FOUR + 29] {
        assert_eq!(s.poll(now, &mut x), vec![], "now = {now}");
        assert!(s.is_running("a"));
    }
    assert_eq!(x.commands(), vec!["a"]);
    assert_eq!(
        s.poll(FOUR + 30, &mut x),
        vec![done("a", 1), done("a", 2), finished("a", true)]
    );
    assert_eq!(x.commands(), vec!["a", "b"]);
    assert!(x
        .calls
        .iter()
        .all(|(_, a)| !matches!(a, Action::Wait { .. })));
}

#[test]
fn a_late_poll_after_a_wait_just_continues() {
    let mut s = make(vec![daily("a", vec![cmd("a"), wait(30), cmd("b")])], T0);
    let mut x = Fake::default();
    s.poll(FOUR, &mut x);
    assert_eq!(
        s.poll(FOUR + 5000, &mut x),
        vec![done("a", 1), done("a", 2), finished("a", true)]
    );
}

#[test]
fn waits_at_the_start_in_a_row_and_at_the_end() {
    let mut s = make(
        vec![daily("a", vec![wait(5), wait(5), cmd("x"), wait(7)])],
        T0,
    );
    let mut x = Fake::default();
    assert_eq!(s.poll(FOUR, &mut x), vec![started("a")]);
    assert_eq!(s.poll(FOUR + 4, &mut x), vec![]);
    assert_eq!(s.poll(FOUR + 5, &mut x), vec![done("a", 0)]);
    assert_eq!(s.poll(FOUR + 9, &mut x), vec![]);
    assert_eq!(s.poll(FOUR + 10, &mut x), vec![done("a", 1), done("a", 2)]);
    assert_eq!(x.commands(), vec!["x"]);
    assert!(s.is_running("a"));
    assert_eq!(s.poll(FOUR + 16, &mut x), vec![]);
    assert_eq!(
        s.poll(FOUR + 17, &mut x),
        vec![done("a", 3), finished("a", true)]
    );
    assert!(!s.is_running("a"));
}

#[test]
fn a_failed_task_stops_the_run() {
    let error = "  rcon: connection refused\n\u{1F4A5} \"quoted\" — unchanged \r\n ";
    let tasks = vec![cmd("a"), cmd("bad"), cmd("c"), Action::Backup];
    let mut s = make(vec![daily("a", tasks)], T0);
    let mut x = Fake::failing(cmd("bad"), error);
    assert_eq!(s.poll(FOUR, &mut x), vec![started("a"), done("a", 0)]);
    assert_eq!(
        s.poll(FOUR + 1, &mut x),
        vec![failed("a", 1, error), finished("a", false)]
    );
    assert!(!s.is_running("a"));
    // The later tasks never run, however often it is polled.
    for now in 2..10 {
        assert_eq!(s.poll(FOUR + now, &mut x), vec![]);
    }
    assert_eq!(x.commands(), vec!["a", "bad"]);
    assert_eq!(x.calls.len(), 2);
}

#[test]
fn a_failure_in_the_first_task_and_after_a_wait() {
    let mut s = make(vec![daily("a", vec![cmd("bad"), cmd("c")])], T0);
    let mut x = Fake::failing(cmd("bad"), "no");
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![started("a"), failed("a", 0, "no"), finished("a", false)]
    );
    assert_eq!(x.calls.len(), 1);

    let mut s = make(
        vec![daily("a", vec![wait(5), Action::Backup, cmd("c")])],
        T0,
    );
    let mut x = Fake::failing(Action::Backup, "disk full");
    assert_eq!(s.poll(FOUR, &mut x), vec![started("a")]);
    assert_eq!(
        s.poll(FOUR + 5, &mut x),
        vec![
            done("a", 0),
            failed("a", 1, "disk full"),
            finished("a", false)
        ]
    );
    assert!(x.commands().is_empty());
}

#[test]
fn a_failed_run_does_not_stop_the_next_one() {
    let mut s = make(vec![sched("a", "srv", "* * * * *", vec![cmd("bad")])], T0);
    let mut x = Fake::failing(cmd("bad"), "no");
    for minute in 1..=3 {
        assert_eq!(
            s.poll(T0 + minute * 60, &mut x),
            vec![started("a"), failed("a", 0, "no"), finished("a", false)]
        );
    }
}

#[test]
fn a_schedule_without_tasks_starts_and_finishes() {
    let mut s = make(vec![daily("a", vec![])], T0);
    let mut x = Fake::default();
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![started("a"), finished("a", true)]
    );
}

// -------------------------------------------------------------- set_schedules

#[test]
fn a_run_of_a_removed_schedule_is_dropped_without_more_events() {
    let mut s = make(vec![daily("a", vec![cmd("a"), wait(100), cmd("b")])], T0);
    let mut x = Fake::default();
    s.poll(FOUR, &mut x);
    assert!(s.is_running("a"));
    s.set_schedules(vec![], FOUR + 10);
    assert!(!s.is_running("a"));
    assert_eq!(s.next_run("a"), None);
    assert_eq!(s.last_run("a"), None);
    assert_eq!(s.poll(FOUR + 100, &mut x), vec![]);
    assert_eq!(s.poll(FOUR + 1000, &mut x), vec![]);
    assert_eq!(x.commands(), vec!["a"]);
}

#[test]
fn a_run_of_a_disabled_schedule_is_dropped_without_more_events() {
    let mut a = daily("a", vec![cmd("a"), wait(100), cmd("b")]);
    let mut s = make(vec![a.clone()], T0);
    let mut x = Fake::default();
    s.poll(FOUR, &mut x);
    a.enabled = false;
    s.set_schedules(vec![a.clone()], FOUR + 10);
    assert!(!s.is_running("a"));
    assert_eq!(s.poll(FOUR + 100, &mut x), vec![]);
    assert_eq!(x.commands(), vec!["a"]);
    // Enabling it again does not bring the dropped run back.
    a.enabled = true;
    s.set_schedules(vec![a], FOUR + 200);
    assert!(!s.is_running("a"));
    assert_eq!(s.poll(FOUR + 300, &mut x), vec![]);
    assert_eq!(x.commands(), vec!["a"]);
}

#[test]
fn a_run_goes_on_when_its_schedule_is_set_again_and_keeps_its_own_tasks() {
    let original = daily("a", vec![cmd("a"), wait(100), cmd("b")]);
    let mut s = make(vec![original.clone()], T0);
    let mut x = Fake::default();
    s.poll(FOUR, &mut x);
    // The user edits the schedule while it runs: new tasks, new server.
    let mut edited = original.clone();
    edited.tasks = vec![cmd("different")];
    edited.server_id = "other".into();
    s.set_schedules(vec![edited], FOUR + 10);
    assert!(s.is_running("a"));
    assert_eq!(s.last_run("a"), Some(FOUR));
    assert_eq!(s.poll(FOUR + 99, &mut x), vec![]);
    assert_eq!(
        s.poll(FOUR + 100, &mut x),
        vec![done("a", 1), done("a", 2), finished("a", true)]
    );
    assert_eq!(x.commands(), vec!["a", "b"]);
    assert!(x.calls.iter().all(|(server, _)| server == "srv"));
    // The next run uses the edited schedule.
    assert_eq!(s.next_run("a"), Some(FOUR + DAY));
    let events = s.poll(FOUR + DAY, &mut x);
    assert_eq!(
        events,
        vec![started("a"), done("a", 0), finished("a", true)]
    );
    assert_eq!(
        x.calls.last().unwrap(),
        &("other".to_string(), cmd("different"))
    );
}

#[test]
fn a_run_still_blocks_the_next_fire_after_set_schedules() {
    let a = sched("a", "srv", "* * * * *", vec![wait(300), cmd("z")]);
    let mut s = make(vec![a.clone()], T0);
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 60, &mut x), vec![started("a")]);
    s.set_schedules(vec![a], T0 + 61);
    assert_eq!(
        s.poll(T0 + 120, &mut x),
        vec![skipped("a", SkipReason::StillRunning)]
    );
}

#[test]
fn the_first_of_two_schedules_with_the_same_id_wins() {
    let first = sched("a", "one", "0 4 * * *", vec![cmd("first")]);
    let second = sched("a", "two", "0 5 * * *", vec![cmd("second")]);
    let mut s = make(vec![first, second], T0);
    assert_eq!(s.next_run("a"), Some(FOUR));
    let mut x = Fake::default();
    s.poll(FOUR, &mut x);
    assert_eq!(x.calls, vec![("one".to_string(), cmd("first"))]);
}

#[test]
fn a_cron_that_does_not_parse_or_never_fires_never_fires() {
    let list = vec![
        sched("bad", "srv", "61 * * * *", vec![cmd("x")]),
        sched("macro", "srv", "@daily", vec![cmd("x")]),
        sched("feb30", "srv", "0 0 30 2 *", vec![cmd("x")]),
    ];
    let mut s = make(list, T0);
    let mut x = Fake::default();
    for id in ["bad", "macro", "feb30"] {
        assert_eq!(s.next_run(id), None);
    }
    for day in 0..400 {
        assert_eq!(s.poll(T0 + day * DAY, &mut x), vec![]);
    }
    assert!(x.calls.is_empty());
}

#[test]
fn unknown_ids_have_no_state() {
    let s = make(vec![daily("a", vec![cmd("x")])], T0);
    assert_eq!(s.next_run("nope"), None);
    assert!(!s.is_running("nope"));
    assert_eq!(s.last_run("nope"), None);
    assert_eq!(s.next_run(""), None);
}

// ------------------------------------------------------------ last_run

#[test]
fn last_run_is_the_time_of_the_poll_that_started_the_schedule() {
    let mut a = sched("a", "srv", "* * * * *", vec![wait(150), cmd("z")]);
    let mut s = make(vec![a.clone()], T0);
    let mut x = Fake::default();
    assert_eq!(s.last_run("a"), None);
    s.poll(T0 + 75, &mut x); // 15 seconds after the 00:01:00 fire time
    assert_eq!(s.last_run("a"), Some(T0 + 75));
    // A skipped fire does not change it.
    s.poll(T0 + 120, &mut x);
    assert_eq!(s.last_run("a"), Some(T0 + 75));
    // It survives set_schedules while the id is in the list.
    a.name = "renamed".into();
    s.set_schedules(vec![a.clone(), daily("b", vec![cmd("x")])], T0 + 130);
    assert_eq!(s.last_run("a"), Some(T0 + 75));
    assert_eq!(s.last_run("b"), None);
    // Gone once the schedule is removed, even if the id comes back.
    s.set_schedules(vec![], T0 + 140);
    s.set_schedules(vec![a], T0 + 150);
    assert_eq!(s.last_run("a"), None);
}

#[test]
fn last_run_is_set_even_if_the_run_failed() {
    let mut s = make(vec![daily("a", vec![cmd("bad")])], T0);
    let mut x = Fake::failing(cmd("bad"), "no");
    s.poll(FOUR, &mut x);
    assert_eq!(s.last_run("a"), Some(FOUR));
}

// --------------------------------------------------------- independence

#[test]
fn schedules_of_different_servers_do_not_delay_each_other() {
    let list = vec![
        sched("a", "server-a", "0 4 * * *", vec![wait(600), cmd("slow")]),
        sched(
            "b",
            "server-b",
            "0 4 * * *",
            vec![cmd("fast"), Action::Backup],
        ),
    ];
    let mut s = make(list, T0);
    let mut x = Fake::default();
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![started("a"), started("b"), done("b", 0)]
    );
    assert_eq!(
        s.poll(FOUR + 1, &mut x),
        vec![done("b", 1), finished("b", true)]
    );
    assert!(s.is_running("a"));
    assert!(!s.is_running("b"));
    assert_eq!(
        x.calls,
        vec![
            ("server-b".to_string(), cmd("fast")),
            ("server-b".to_string(), Action::Backup)
        ]
    );
    assert_eq!(
        s.poll(FOUR + 600, &mut x),
        vec![done("a", 0), done("a", 1), finished("a", true)]
    );
}

#[test]
fn an_offline_or_failing_server_does_not_hold_back_another() {
    let mut a = sched("a", "down", "0 4 * * *", vec![cmd("x")]);
    a.only_when_online = true;
    let b = sched("b", "up", "0 4 * * *", vec![cmd("bad"), cmd("y")]);
    let c = sched("c", "fine", "0 4 * * *", vec![cmd("z")]);
    let mut s = make(vec![a, b, c], T0);
    let mut x = Fake::offline(&["down"]);
    x.failing.push((cmd("bad"), "boom".into()));
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![
            skipped("a", SkipReason::ServerOffline),
            started("b"),
            failed("b", 0, "boom"),
            finished("b", false),
            started("c"),
            done("c", 0),
            finished("c", true),
        ]
    );
}

#[test]
fn schedules_of_one_server_may_overlap() {
    let list = vec![
        sched("long", "srv", "0 4 * * *", vec![wait(100), cmd("late")]),
        sched("short", "srv", "0 4 * * *", vec![cmd("now")]),
    ];
    let mut s = make(list, T0);
    let mut x = Fake::default();
    // Both start in the same poll; neither is "still running" for the other.
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![
            started("long"),
            started("short"),
            done("short", 0),
            finished("short", true)
        ]
    );
    assert!(s.is_running("long"));
    assert_eq!(x.commands(), vec!["now"]);
    assert_eq!(
        s.poll(FOUR + 100, &mut x),
        vec![done("long", 0), done("long", 1), finished("long", true)]
    );
}

// ---------------------------------------------------- order, determinism

fn busy_list() -> Vec<Schedule> {
    vec![
        sched("c", "s3", "0 4 * * *", vec![cmd("c1"), cmd("c2")]),
        sched("a", "s1", "0 4 * * *", vec![cmd("a1"), wait(3), cmd("a2")]),
        sched("b", "s2", "0 4 * * *", vec![cmd("b1"), cmd("b2")]),
    ]
}

fn run_busy(list: Vec<Schedule>) -> (Vec<Event>, Vec<(String, Action)>) {
    let mut s = make(list, T0);
    let mut x = Fake::default();
    let mut all = Vec::new();
    for now in [
        FOUR - 1,
        FOUR,
        FOUR + 1,
        FOUR + 2,
        FOUR + 3,
        FOUR + 4,
        FOUR + 60,
    ] {
        all.extend(s.poll(now, &mut x));
    }
    (all, x.calls)
}

#[test]
fn events_come_in_order_of_schedule_id_then_task_order() {
    let mut s = make(busy_list(), T0);
    let mut x = Fake::default();
    assert_eq!(
        s.poll(FOUR, &mut x),
        vec![
            started("a"),
            done("a", 0),
            started("b"),
            done("b", 0),
            started("c"),
            done("c", 0)
        ]
    );
    assert_eq!(
        s.poll(FOUR + 1, &mut x),
        vec![
            done("b", 1),
            finished("b", true),
            done("c", 1),
            finished("c", true)
        ]
    );
    assert_eq!(
        s.poll(FOUR + 3, &mut x),
        vec![done("a", 1), done("a", 2), finished("a", true)]
    );
}

#[test]
fn the_same_calls_always_give_the_same_events_whatever_the_list_order() {
    let first = run_busy(busy_list());
    assert_eq!(first, run_busy(busy_list()));
    let mut reversed = busy_list();
    reversed.reverse();
    assert_eq!(first, run_busy(reversed));
    let mut rotated = busy_list();
    rotated.rotate_left(1);
    assert_eq!(first, run_busy(rotated));
    assert!(first.0.len() >= 12);
}

// -------------------------------------------------------------- extremes

#[test]
fn extreme_times_do_not_panic() {
    let mut s = Scheduler::new(i32::MAX);
    s.set_schedules(vec![daily("a", vec![cmd("x"), wait(u32::MAX)])], i64::MIN);
    let mut x = Fake::default();
    for now in [i64::MIN, -1, 0, i64::MAX - 1, i64::MAX] {
        s.poll(now, &mut x);
    }
    let mut s = Scheduler::new(0);
    s.set_schedules(
        vec![sched(
            "a",
            "srv",
            "* * * * *",
            vec![wait(u32::MAX), cmd("x")],
        )],
        i64::MAX - 100,
    );
    for now in [i64::MAX - 100, i64::MAX - 30, i64::MAX] {
        s.poll(now, &mut x);
    }
    // A very long wait does not wrap around: it is still waiting a day later.
    let mut s = Scheduler::new(0);
    s.set_schedules(
        vec![sched(
            "a",
            "srv",
            "* * * * *",
            vec![wait(u32::MAX), cmd("x")],
        )],
        T0,
    );
    let mut x = Fake::default();
    assert_eq!(s.poll(T0 + 60, &mut x), vec![started("a")]);
    assert_eq!(s.poll(T0 + DAY, &mut x), vec![]);
    assert!(s.is_running("a"));
    assert!(x.calls.is_empty());
}
