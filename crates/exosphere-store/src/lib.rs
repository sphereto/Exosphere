// SPDX-License-Identifier: AGPL-3.0-only
//! SQLite storage for Exosphere Panel, and the sign-in flow built on
//! `exosphere-auth`. Every function takes the current time as an argument so
//! expiry and lockout rules can be tested without waiting.

mod activity;
mod allocations;
mod auth;
mod backups;
mod invites;
mod metrics;
mod schedules;
mod servers;
mod startup;
mod store;

pub use activity::{
    category as activity_category, category_names as activity_categories, ActivityEntry,
    ActivityFilter, ActivityPage, DEFAULT_PAGE as ACTIVITY_DEFAULT_PAGE,
    MAX_PAGE as ACTIVITY_MAX_PAGE,
};
pub use allocations::{Allocation, MAX_ALLOCATIONS};
pub use auth::REQUIRE_2FA;
pub use auth::{
    AdminError, Auth, AuthConfig, EnrollStart, LoginError, LoginOutcome, ResetError, SessionError,
    SessionInfo, PENDING_SECONDS,
};
pub use backups::{clean_backup_name, MAX_BACKUP_NAME};
pub use invites::{
    AcceptError, Accepted, InviteCreated, InviteOutcome, InvitePreview, PendingInvite,
    ResetRequest, INVITE_TTL, RESET_TTL,
};
pub use metrics::MetricRow;
pub use schedules::{ScheduleDraft, StoredSchedule, MAX_SCHEDULES};
pub use servers::{Member, Server, ServerError, ServerKind};
pub use startup::{LaunchConfig, Runtime, RuntimeKind, Startup};
pub use store::{load_or_create_key, normalize_email, AuditEntry, Store, StoreError, User, UserId};
