// SPDX-License-Identifier: AGPL-3.0-only
//! Failure injection for tests: "make the n-th call of this label fail".
//!
//! In a normal build `fail` is an empty function that always succeeds. In a
//! test build a test can arm a label, and the matching call then returns an
//! error, so the clean-up and rollback paths can be proven without needing a
//! disk that really fails.

use std::io;

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn fail(_label: &'static str) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
pub(crate) fn fail(label: &'static str) -> io::Result<()> {
    ARMED.with(|a| {
        let mut a = a.borrow_mut();
        for slot in a.iter_mut().filter(|s| s.label == label) {
            slot.seen += 1;
            if slot.seen == slot.nth {
                return Err(io::Error::other("injected failure"));
            }
        }
        Ok(())
    })
}

#[cfg(test)]
struct Slot {
    label: &'static str,
    nth: usize,
    seen: usize,
}

#[cfg(test)]
thread_local! {
    static ARMED: std::cell::RefCell<Vec<Slot>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Makes the `nth` call (1-based) of `fail(label)` on this thread fail.
#[cfg(test)]
pub(crate) fn arm(label: &'static str, nth: usize) {
    ARMED.with(|a| {
        a.borrow_mut().push(Slot {
            label,
            nth,
            seen: 0,
        })
    });
}

/// Disarms everything on this thread.
#[cfg(test)]
pub(crate) fn clear() {
    ARMED.with(|a| a.borrow_mut().clear());
}
