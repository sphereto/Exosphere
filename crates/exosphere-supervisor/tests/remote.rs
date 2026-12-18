// SPDX-License-Identifier: AGPL-3.0-only
use std::sync::{Arc, Mutex};
use std::time::Duration;

use exosphere_core::launch::StopMethod;
use exosphere_supervisor::{ManagedProcess, Remote, StopOutcome, SupervisorConfig};

/// Prints a line in two halves, then echoes input and exits on "stop".
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<(String, bool)>>);

impl Remote for Fake {
    fn start(&self) -> Result<u64, String> {
        *self.0.lock().unwrap() = ("old\nhello\r\nwor".into(), true);
        Ok(4)
    }
    fn input(&self, line: &str) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        s.0 += "ld\n";
        s.1 = line != "stop";
        Ok(())
    }
    fn kill(&self) -> Result<(), String> {
        self.0.lock().unwrap().1 = false;
        Ok(())
    }
    fn read(&self, since: u64) -> Result<(String, u64, bool, Option<u32>), String> {
        let s = self.0.lock().unwrap();
        let text = s.0[since as usize..].to_string();
        Ok((text, s.0.len() as u64, s.1, (!s.1).then_some(0)))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remote_server_has_a_console_and_stops_politely() {
    let stop = StopMethod::StdinCommand("stop".into());
    let limit = Duration::from_secs(5);
    let p = ManagedProcess::remote(Fake::default(), stop, limit, &SupervisorConfig::default());
    assert!(p.is_running());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(p.stop().await, StopOutcome::Clean(Some(0)));
    let text: Vec<String> = p.subscribe().0.into_iter().map(|l| l.text).collect();
    assert_eq!(text[0], "hello", "{text:?}");
    assert!(text.contains(&"world".to_string()), "{text:?}");
    assert!(!text.contains(&"old".to_string()));
}
