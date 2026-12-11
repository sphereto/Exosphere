// SPDX-License-Identifier: AGPL-3.0-only
//! SQLite storage for Exosphere Panel, and the sign-in flow built on
//! `exosphere-auth`. Every function takes the current time as an argument so
//! expiry and lockout rules can be tested without waiting.

mod auth;
mod servers;
mod store;

pub use auth::{
    AdminError, Auth, AuthConfig, EnrollStart, LoginError, LoginOutcome, SessionError, SessionInfo,
    PENDING_SECONDS,
};
pub use servers::{Member, Server, ServerError, ServerKind};
pub use store::{AuditEntry, Store, StoreError, User, UserId};
