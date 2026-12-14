// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule model: validation rules and the JSON shape.

use exosphere_schedules::{
    Action, CronError, PowerAction, Schedule, ScheduleError, MAX_COMMAND_CHARS, MAX_NAME_CHARS,
    MAX_TASKS, MAX_TOTAL_WAIT_SECONDS, MAX_WAIT_SECONDS,
};

fn cmd(text: &str) -> Action {
    Action::Command(text.to_string())
}

fn wait(seconds: u32) -> Action {
    Action::Wait { seconds }
}

fn schedule(tasks: Vec<Action>) -> Schedule {
    Schedule {
        id: "s1".into(),
        server_id: "srv".into(),
        name: "Nightly restart".into(),
        cron: "0 4 * * *".into(),
        enabled: true,
        only_when_online: false,
        tasks,
    }
}

fn valid() -> Schedule {
    schedule(vec![
        cmd("say restarting"),
        wait(30),
        Action::Power(PowerAction::Restart),
    ])
}

#[test]
fn a_normal_schedule_is_valid() {
    assert_eq!(valid().validate(), Ok(()));
    let all = schedule(vec![
        cmd("save-all"),
        wait(10),
        Action::Backup,
        Action::Power(PowerAction::Start),
        Action::Power(PowerAction::Stop),
        Action::Power(PowerAction::Kill),
    ]);
    assert_eq!(all.validate(), Ok(()));
}

#[test]
fn the_limits_are_the_documented_numbers() {
    assert_eq!(MAX_NAME_CHARS, 64);
    assert_eq!(MAX_TASKS, 10);
    assert_eq!(MAX_COMMAND_CHARS, 500);
    assert_eq!(MAX_WAIT_SECONDS, 3600);
    assert_eq!(MAX_TOTAL_WAIT_SECONDS, 1800);
}

// ------------------------------------------------------------------ name

#[test]
fn the_name_may_not_be_empty() {
    let mut s = valid();
    s.name = String::new();
    assert_eq!(s.validate(), Err(ScheduleError::NameEmpty));
    // Only spaces is empty on the screen too.
    s.name = "   ".into();
    assert_eq!(s.validate(), Err(ScheduleError::NameEmpty));
    s.name = " x ".into();
    assert_eq!(s.validate(), Ok(()));
}

#[test]
fn the_name_is_at_most_64_characters_not_bytes() {
    let mut s = valid();
    s.name = "a".repeat(64);
    assert_eq!(s.validate(), Ok(()));
    s.name = "a".repeat(65);
    assert_eq!(s.validate(), Err(ScheduleError::NameTooLong));
    s.name = "é".repeat(64); // 128 bytes
    assert_eq!(s.validate(), Ok(()));
    s.name = "日".repeat(65);
    assert_eq!(s.validate(), Err(ScheduleError::NameTooLong));
}

#[test]
fn the_name_may_not_have_control_characters() {
    for bad in [
        "a\nb",
        "a\rb",
        "a\tb",
        "a\u{0}b",
        "a\u{1b}[31mb",
        "a\u{7f}",
        "a\u{85}",
        "a\u{2028}b",
        "a\u{2029}b",
    ] {
        let mut s = valid();
        s.name = bad.into();
        assert_eq!(s.validate(), Err(ScheduleError::NameControl), "{bad:?}");
    }
    let mut s = valid();
    s.name = "Back up 🗄 — nightly (Überwelt)".into();
    assert_eq!(s.validate(), Ok(()));
}

// ------------------------------------------------------------------ cron

#[test]
fn an_invalid_cron_is_refused_with_the_reason() {
    let mut s = valid();
    s.cron = "61 * * * *".into();
    assert!(matches!(
        s.validate(),
        Err(ScheduleError::Cron(CronError::OutOfRange { .. }))
    ));
    s.cron = "@daily".into();
    let e = s.validate().unwrap_err();
    assert_eq!(e, ScheduleError::Cron(CronError::Macro));
    assert!(e.to_string().contains("macro"));
    s.cron = String::new();
    assert!(matches!(s.validate(), Err(ScheduleError::Cron(_))));
    s.cron = "0 4 * * *\n".into();
    assert!(matches!(s.validate(), Err(ScheduleError::Cron(_))));
    s.cron = "0 4 * * *".into();
    assert_eq!(s.validate(), Ok(()));
}

// ----------------------------------------------------------------- tasks

#[test]
fn at_least_one_task_and_at_most_ten() {
    assert_eq!(schedule(vec![]).validate(), Err(ScheduleError::NoTasks));
    assert_eq!(schedule(vec![Action::Backup]).validate(), Ok(()));
    assert_eq!(schedule(vec![Action::Backup; 10]).validate(), Ok(()));
    assert_eq!(
        schedule(vec![Action::Backup; 11]).validate(),
        Err(ScheduleError::TooManyTasks)
    );
    assert_eq!(
        schedule(vec![Action::Backup; 5000]).validate(),
        Err(ScheduleError::TooManyTasks)
    );
}

#[test]
fn a_command_may_not_be_empty() {
    assert_eq!(
        schedule(vec![cmd("")]).validate(),
        Err(ScheduleError::CommandEmpty { index: 0 })
    );
    assert_eq!(
        schedule(vec![Action::Backup, cmd("   ")]).validate(),
        Err(ScheduleError::CommandEmpty { index: 1 })
    );
}

#[test]
fn a_command_is_at_most_500_characters_not_bytes() {
    assert_eq!(schedule(vec![cmd(&"a".repeat(500))]).validate(), Ok(()));
    assert_eq!(
        schedule(vec![cmd(&"a".repeat(501))]).validate(),
        Err(ScheduleError::CommandTooLong { index: 0 })
    );
    assert_eq!(schedule(vec![cmd(&"é".repeat(500))]).validate(), Ok(()));
    assert_eq!(
        schedule(vec![Action::Backup, cmd(&"日".repeat(501))]).validate(),
        Err(ScheduleError::CommandTooLong { index: 1 })
    );
}

#[test]
fn a_command_may_not_have_a_new_line_or_control_character() {
    for bad in [
        "say hi\nstop",
        "say hi\r",
        "say hi\r\nstop",
        "\nstop",
        "say\thi",
        "say \u{0}hi",
        "say \u{1b}[0m",
        "say \u{7f}",
        "say \u{85}hi",
        "say a\u{2028}stop",
        "say a\u{2029}stop",
    ] {
        assert_eq!(
            schedule(vec![Action::Backup, cmd(bad)]).validate(),
            Err(ScheduleError::CommandControl { index: 1 }),
            "{bad:?}"
        );
    }
    assert_eq!(
        schedule(vec![cmd("say héllo wörld — 日本 🎉 §")]).validate(),
        Ok(())
    );
}

#[test]
fn a_wait_is_from_1_second_and_at_most_3600() {
    assert_eq!(
        schedule(vec![wait(0)]).validate(),
        Err(ScheduleError::WaitZero { index: 0 })
    );
    assert_eq!(
        schedule(vec![cmd("a"), wait(0)]).validate(),
        Err(ScheduleError::WaitZero { index: 1 })
    );
    assert_eq!(schedule(vec![wait(1)]).validate(), Ok(()));
    assert_eq!(
        schedule(vec![wait(3601)]).validate(),
        Err(ScheduleError::WaitTooLong { index: 0 })
    );
    assert_eq!(
        schedule(vec![Action::Backup, wait(u32::MAX)]).validate(),
        Err(ScheduleError::WaitTooLong { index: 1 })
    );
}

#[test]
fn a_single_wait_of_3600_passes_its_own_limit_but_not_the_total() {
    // 3600 is allowed per Wait, but the waits of one schedule may add up to
    // 30 minutes only, so the total rule is what stops it.
    assert_eq!(
        schedule(vec![wait(3600)]).validate(),
        Err(ScheduleError::TotalWaitTooLong)
    );
    assert_eq!(
        schedule(vec![wait(1801)]).validate(),
        Err(ScheduleError::TotalWaitTooLong)
    );
}

#[test]
fn the_waits_add_up_to_at_most_30_minutes() {
    assert_eq!(schedule(vec![wait(1800)]).validate(), Ok(()));
    assert_eq!(schedule(vec![wait(900), wait(900)]).validate(), Ok(()));
    assert_eq!(
        schedule(vec![wait(900), wait(901)]).validate(),
        Err(ScheduleError::TotalWaitTooLong)
    );
    // Many small waits add up too (10 tasks of 181 seconds is 1810).
    assert_eq!(
        schedule(vec![wait(181); 10]).validate(),
        Err(ScheduleError::TotalWaitTooLong)
    );
    assert_eq!(schedule(vec![wait(180); 10]).validate(), Ok(()));
    // Waits with other tasks in between still add up.
    assert_eq!(
        schedule(vec![wait(1000), cmd("x"), Action::Backup, wait(801)]).validate(),
        Err(ScheduleError::TotalWaitTooLong)
    );
}

#[test]
fn the_first_problem_is_reported_in_a_fixed_order() {
    let mut s = schedule(vec![cmd(""), wait(0)]);
    s.name = String::new();
    s.cron = "bad".into();
    assert_eq!(s.validate(), Err(ScheduleError::NameEmpty));
    s.name = "ok".into();
    assert!(matches!(s.validate(), Err(ScheduleError::Cron(_))));
    s.cron = "* * * * *".into();
    assert_eq!(s.validate(), Err(ScheduleError::CommandEmpty { index: 0 }));
    s.tasks = vec![wait(0), cmd("")];
    assert_eq!(s.validate(), Err(ScheduleError::WaitZero { index: 0 }));
    // The number of tasks is checked before the tasks themselves.
    s.tasks = vec![cmd(""); 11];
    assert_eq!(s.validate(), Err(ScheduleError::TooManyTasks));
}

#[test]
fn error_messages_do_not_repeat_the_name_cron_or_command() {
    let secret = "hunter2-zq9x";
    let mut bad = Vec::new();
    let mut s = valid();
    s.name = format!("{secret}\n");
    bad.push(s);
    let mut s = valid();
    s.cron = format!("{secret} * * * *");
    bad.push(s);
    bad.push(schedule(vec![cmd(&format!("login {secret}\n"))]));
    bad.push(schedule(vec![cmd(&format!("{}{secret}", "a".repeat(500)))]));
    for s in bad {
        let message = s.validate().unwrap_err().to_string();
        assert!(!message.contains(secret), "{message}");
    }
}

#[test]
fn debug_output_hides_command_text() {
    let secret = "hunter2-zq9x";
    let action = cmd(&format!("login {secret}"));
    assert!(!format!("{action:?}").contains(secret));
    let s = schedule(vec![action, wait(5), Action::Power(PowerAction::Kill)]);
    let shown = format!("{s:?}");
    assert!(!shown.contains(secret));
    assert!(shown.contains("Wait") && shown.contains("Kill"));
}

// ------------------------------------------------------------------ JSON

#[test]
fn tasks_have_the_documented_json_shape() {
    let cases = [
        (cmd("say hi"), r#"{"type":"command","text":"say hi"}"#),
        (wait(300), r#"{"type":"wait","seconds":300}"#),
        (
            Action::Power(PowerAction::Start),
            r#"{"type":"power","action":"start"}"#,
        ),
        (
            Action::Power(PowerAction::Stop),
            r#"{"type":"power","action":"stop"}"#,
        ),
        (
            Action::Power(PowerAction::Restart),
            r#"{"type":"power","action":"restart"}"#,
        ),
        (
            Action::Power(PowerAction::Kill),
            r#"{"type":"power","action":"kill"}"#,
        ),
        (Action::Backup, r#"{"type":"backup"}"#),
    ];
    for (action, json) in cases {
        assert_eq!(serde_json::to_string(&action).unwrap(), json);
        assert_eq!(serde_json::from_str::<Action>(json).unwrap(), action);
    }
}

#[test]
fn a_schedule_round_trips_through_json() {
    let mut s = valid();
    s.tasks.push(Action::Backup);
    s.tasks.push(cmd("say \"quoted\" \\ and 日本 \u{1F389}"));
    let json = serde_json::to_string(&s).unwrap();
    assert!(json.contains(r#""tasks":[{"type":"command","text":"say restarting"},{"type":"wait","seconds":30},{"type":"power","action":"restart"}"#));
    let back: Schedule = serde_json::from_str(&json).unwrap();
    assert_eq!(back, s);
    // A stored schedule that was made invalid by hand is still readable and
    // validate() is what catches it.
    let json = json.replace("0 4 * * *", "99 4 * * *");
    let back: Schedule = serde_json::from_str(&json).unwrap();
    assert!(back.validate().is_err());
}

#[test]
fn unknown_or_malformed_tasks_are_refused_when_reading() {
    for bad in [
        r#"{"type":"explode"}"#,
        r#"{"type":"wait"}"#,
        r#"{"type":"wait","seconds":-1}"#,
        r#"{"type":"wait","seconds":4294967296}"#,
        r#"{"type":"wait","seconds":"5"}"#,
        r#"{"type":"wait","seconds":5,"extra":1}"#,
        r#"{"type":"power","action":"explode"}"#,
        r#"{"type":"power"}"#,
        r#"{"type":"command"}"#,
        r#"{"type":"command","text":5}"#,
        r#"{"text":"say hi"}"#,
        r#""command""#,
        "null",
    ] {
        assert!(serde_json::from_str::<Action>(bad).is_err(), "{bad}");
    }
}
