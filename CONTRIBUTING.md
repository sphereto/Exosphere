# Contributing

Thanks for taking the time to contribute!

By contributing you agree that your work is licensed under the project's
license (AGPL-3.0-only with the attribution terms in `NOTICE`).

## Getting set up

1. Fork the repository and clone your fork.
2. Install the stable Rust toolchain with [rustup](https://rustup.rs) (the
   minimum supported version is in `Cargo.toml`, `rust-version`).
3. Run the tests to confirm everything works: `cargo test --workspace`

The supervisor's process tests need a unix shell and are skipped on Windows.
The Windows runtime checks are manual: see `docs/POC-RUNBOOK.md`.

## Making a change

1. Create a branch from `main`: `git checkout -b my-change`
2. Make your change and add or update tests.
3. Run the tests and linters locally.
4. Commit using clear messages (e.g. `fix: handle empty input`).
5. Open a pull request and fill in the template.

Every source file starts with `// SPDX-License-Identifier: AGPL-3.0-only`.

Changes to permissions, the path sandbox, or the agent command list are
security-sensitive: they need tests that show what is refused, not only what
is allowed.

## Reporting bugs and requesting features

Use the issue templates. Include steps to reproduce, what you expected, and
what happened. Report security problems privately: see `SECURITY.md`.

## Code style

Formatting and linting are enforced in CI. Run
`cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings`
before pushing.
