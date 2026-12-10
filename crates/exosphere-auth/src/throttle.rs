// SPDX-License-Identifier: AGPL-3.0-only
//! Slows down password and 2FA guessing.
//!
//! Keep one throttle keyed by account name and another keyed by client
//! address: the first stops a distributed guess at one account, the second
//! stops one machine trying many accounts. Memory use is bounded, and when the
//! table is full new keys are refused rather than evicting old ones, because
//! evicting would let an attacker clear their own lockout by flooding.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Failures allowed before lockouts start.
    pub free_failures: u32,
    pub first_lock_seconds: u64,
    pub max_lock_seconds: u64,
    /// A key with no failures for this long is forgotten.
    pub forget_after_seconds: u64,
    pub max_keys: usize,
}

impl Policy {
    pub const LOGIN: Policy = Policy {
        free_failures: 5,
        first_lock_seconds: 30,
        max_lock_seconds: 15 * 60,
        forget_after_seconds: 3600,
        max_keys: 10_000,
    };
}

/// Returned when the key is locked: seconds until it may try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("too many attempts; retry in {0} seconds")]
pub struct Locked(pub u64);

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    locked_until: u64,
    last_failure: u64,
}

#[derive(Debug)]
pub struct Throttle {
    policy: Policy,
    entries: HashMap<String, Entry>,
}

impl Throttle {
    pub fn new(policy: Policy) -> Self {
        Throttle {
            policy,
            entries: HashMap::new(),
        }
    }

    /// Call before checking the password. `Err` means do not even check it.
    pub fn check(&mut self, key: &str, now: u64) -> Result<(), Locked> {
        match self.entries.get(key) {
            Some(e) if e.locked_until > now => Err(Locked(e.locked_until - now)),
            _ => Ok(()),
        }
    }

    /// Records a wrong password or code. Returns the lock now in force, if any.
    pub fn fail(&mut self, key: &str, now: u64) -> Result<(), Locked> {
        if !self.entries.contains_key(key) && self.entries.len() >= self.policy.max_keys {
            self.prune(now);
            if self.entries.len() >= self.policy.max_keys {
                return Err(Locked(60));
            }
        }
        let p = self.policy;
        let e = self.entries.entry(key.to_string()).or_insert(Entry {
            failures: 0,
            locked_until: 0,
            last_failure: now,
        });
        e.failures = e.failures.saturating_add(1);
        e.last_failure = now;
        if e.failures > p.free_failures {
            let doublings = (e.failures - p.free_failures - 1).min(20);
            let secs = p
                .first_lock_seconds
                .saturating_mul(1u64 << doublings)
                .min(p.max_lock_seconds);
            e.locked_until = now + secs;
            return Err(Locked(secs));
        }
        Ok(())
    }

    /// Call after a fully successful sign-in.
    pub fn success(&mut self, key: &str) {
        self.entries.remove(key);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drops keys that are unlocked and have been quiet for a while.
    pub fn prune(&mut self, now: u64) {
        let forget = self.policy.forget_after_seconds;
        self.entries
            .retain(|_, e| e.locked_until > now || now.saturating_sub(e.last_failure) < forget);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Policy = Policy {
        free_failures: 3,
        first_lock_seconds: 10,
        max_lock_seconds: 60,
        forget_after_seconds: 100,
        max_keys: 3,
    };

    #[test]
    fn free_failures_then_exponential_lockout_up_to_the_cap() {
        let mut t = Throttle::new(P);
        for _ in 0..3 {
            assert_eq!(t.fail("a", 0), Ok(()));
        }
        assert_eq!(t.fail("a", 0), Err(Locked(10)));
        assert_eq!(t.check("a", 4), Err(Locked(6)));
        assert_eq!(t.check("a", 10), Ok(()));
        assert_eq!(t.fail("a", 10), Err(Locked(20)));
        assert_eq!(t.fail("a", 30), Err(Locked(40)));
        assert_eq!(t.fail("a", 70), Err(Locked(60)), "capped");
        assert_eq!(t.fail("a", 130), Err(Locked(60)), "stays capped");
    }

    #[test]
    fn guessing_while_locked_does_not_shorten_or_reset_it() {
        let mut t = Throttle::new(P);
        for _ in 0..4 {
            let _ = t.fail("a", 0);
        }
        assert!(t.check("a", 1).is_err());
        assert!(t.check("a", 9).is_err());
    }

    #[test]
    fn success_clears_and_keys_are_independent() {
        let mut t = Throttle::new(P);
        for _ in 0..4 {
            let _ = t.fail("a", 0);
        }
        assert_eq!(t.check("b", 0), Ok(()));
        t.success("a");
        assert_eq!(t.check("a", 0), Ok(()));
        assert_eq!(t.fail("a", 0), Ok(()), "count restarted");
    }

    #[test]
    fn full_table_fails_closed_and_prunes_quiet_keys() {
        let mut t = Throttle::new(P);
        for k in ["a", "b", "c"] {
            assert_eq!(t.fail(k, 0), Ok(()));
        }
        assert_eq!(t.len(), 3);
        assert_eq!(
            t.fail("d", 1),
            Err(Locked(60)),
            "new key refused while full"
        );
        assert_eq!(t.fail("a", 1), Ok(()), "existing key still tracked");
        // Once old keys have been quiet long enough they are forgotten.
        assert_eq!(t.fail("d", 500), Ok(()));
        assert!(t.len() <= 3);
    }

    #[test]
    fn locked_keys_are_not_pruned_early() {
        let mut t = Throttle::new(P);
        for _ in 0..4 {
            let _ = t.fail("a", 0);
        }
        t.prune(5);
        assert_eq!(t.len(), 1);
        t.prune(1000);
        assert!(t.is_empty());
    }
}
