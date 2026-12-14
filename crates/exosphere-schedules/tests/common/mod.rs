// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the test files.

#![allow(dead_code)]

/// A small deterministic random number generator (xorshift64*), so the
/// "random" tests give the same numbers on every run.
pub struct Rng(pub u64);

impl Rng {
    pub fn step(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number from 0 to `n - 1`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.step() % n
    }
}
