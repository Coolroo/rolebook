//! Roles and permissions for Rust services.
//!
//! You declare your permissions (a [`Permission`] enum with stable ids) and
//! your built-in roles; custom roles and assignments are data in a [`Store`].
//! [`Rolebook`] holds your rules and resolves an [`Access`] to check with.
//!
//! - **One check**: [`Access::may`], a batch form for screens, and
//!   [`Access::explain`] for which role gave a permission.
//!
//! - **Rules built in**: the last holder of a protected role stays; a
//!   [`GivePolicy`] says who gives what; break-glass identities; fresh 2FA.
//!
//! - **Audit**: every change writes an event in the same transaction.
//!
//! - **Migrations built in** with feature `sea-orm` (module `sea`): tables, a
//!   store and migrations for SQLite and Postgres.
//!
//! See the README for a walk-through.

pub mod access;
pub mod assignment;
pub mod audit;
mod book;
pub mod memory;
pub mod moving;
pub mod permission;
pub mod policy;
pub mod role;
pub mod scope;
pub mod store;

#[cfg(feature = "axum")]
pub mod axum;
#[cfg(feature = "sea-orm")]
pub mod sea;

pub use access::{Access, Factor, Gate, HeldRole, Refusal};
pub use assignment::{Assignment, Give};
pub use audit::{Actor, Entry, Event, Filter};
pub use book::Rolebook;
pub use memory::MemoryStore;
pub use permission::{PermSet, Permission};
pub use policy::{AtOrBelow, GivePolicy};
pub use role::{BuiltinRole, Outcome, Refused, Role, RoleFields};
pub use scope::Scope;
pub use store::{NewRole, Store};

#[cfg(feature = "sea-orm")]
pub use sea::{migrate, migrations, migrations_with_prefix};

/// What went wrong outside the rules: storage, or data the library cannot
/// read. A rule's refusal is a [`Refused`], never an error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A stored permission id this build does not know.
    #[error("unknown permission {0:?}")]
    UnknownPermission(String),
    /// Stored data that breaks the library's own rules.
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// The store failed.
    #[error("storage: {0}")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl Error {
    /// Wrap a store's own error.
    pub fn storage(e: impl std::error::Error + Send + Sync + 'static) -> Error {
        Error::Storage(Box::new(e))
    }
}

/// The library's result.
pub type Result<T> = std::result::Result<T, Error>;
