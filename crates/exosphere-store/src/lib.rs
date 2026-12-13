// SPDX-License-Identifier: AGPL-3.0-only
//! SQLite storage for Exosphere Panel, and the sign-in flow built on
//! `exosphere-auth`. Every function takes the current time as an argument so
//! expiry and lockout rules can be tested without waiting.

mod allocations;
mod auth;
mod invites;
mod servers;
mod startup;
mod store;

pub use allocations::{Allocation, MAX_ALLOCATIONS};
pub use auth::{
    AdminError, Auth, AuthConfig, EnrollStart, LoginError, LoginOutcome, ResetError, SessionError,
    SessionInfo, PENDING_SECONDS,
};
pub use invites::{
    AcceptError, Accepted, InviteCreated, InviteOutcome, InvitePreview, PendingInvite,
    ResetRequest, INVITE_TTL, RESET_TTL,
};
pub use servers::{Member, Server, ServerError, ServerKind};
pub use startup::{LaunchConfig, Runtime, RuntimeKind, Startup};
pub use store::{load_or_create_key, normalize_email, AuditEntry, Store, StoreError, User, UserId};
