//! Where roles and assignments are kept: a trait the host can implement over
//! any database. [`crate::MemoryStore`] keeps them in memory; with feature
//! `sea-orm`, `rolebook::sea::SeaStore` keeps them in SQLite or Postgres.
//!
//! **Each write is one transaction with its audit event.** A store keeps the
//! data whole: names unique, a held role not deleted, the last holder of a
//! protected role kept. Who may make which change is [`crate::Rolebook`]'s.

use std::future::Future;

use crate::assignment::{Assignment, Give};
use crate::audit::{Actor, Event, Filter};
use crate::moving::Planned;
use crate::permission::{PermSet, Permission};
use crate::role::{Outcome, Role};
use crate::scope::Scope;
use crate::Result;

/// A custom role's stored values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRole<'a, P: Permission> {
    pub id: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub perms: &'a PermSet<P>,
}

/// The storage of custom roles, assignments and the audit log. `now` is
/// unix seconds; an assignment whose end has passed counts for nothing.
pub trait Store<P: Permission>: Send + Sync {
    /// Every custom role. Built-in roles are the host's code, never stored.
    fn custom_roles(&self) -> impl Future<Output = Result<Vec<Role<P>>>> + Send;

    /// One custom role.
    fn custom_role(&self, id: &str) -> impl Future<Output = Result<Option<Role<P>>>> + Send;

    /// The roles `subject` holds now, by id, with where: one read.
    fn held(
        &self,
        subject: &str,
        now: i64,
    ) -> impl Future<Output = Result<Vec<(String, Scope)>>> + Send;

    /// Every assignment that counts now.
    fn assignments(&self, now: i64) -> impl Future<Output = Result<Vec<Assignment>>> + Send;

    /// Make a custom role; `NameTaken` when another custom role has the name.
    fn create_role(
        &self,
        actor: Actor<'_>,
        role: NewRole<'_, P>,
        now: i64,
    ) -> impl Future<Output = Result<Outcome<Role<P>>>> + Send;

    /// Change a custom role, writing what was added and removed.
    fn update_role(
        &self,
        actor: Actor<'_>,
        role: NewRole<'_, P>,
        now: i64,
    ) -> impl Future<Output = Result<Outcome<Role<P>>>> + Send;

    /// Delete a custom role nobody holds (`InUse` otherwise).
    fn delete_role(
        &self,
        actor: Actor<'_>,
        id: &str,
        now: i64,
    ) -> impl Future<Output = Result<Outcome<()>>> + Send;

    /// Give a role, or change the end of one held; the same again changes
    /// nothing.
    fn give(
        &self,
        actor: Actor<'_>,
        give: &Give<'_>,
        now: i64,
    ) -> impl Future<Output = Result<Outcome<Assignment>>> + Send;

    /// Take a role away: `Ok(false)` when not held. With `protected`, the
    /// last holder in that scope stays (`LastHolder`), in one statement.
    fn take(
        &self,
        actor: Actor<'_>,
        give: &Give<'_>,
        protected: bool,
        now: i64,
    ) -> impl Future<Output = Result<Outcome<bool>>> + Send;

    /// Remove each assignment whose end has passed, each with its
    /// `assignment.ended` event. Safe to run again.
    fn end_due(&self, now: i64) -> impl Future<Output = Result<usize>> + Send;

    /// One page of the audit log, newest first.
    fn events(&self, filter: &Filter) -> impl Future<Output = Result<Vec<Event>>> + Send;

    /// Give a move's roles in one transaction, each with its event keyed
    /// [`Planned::key`]; one already held is left. Answers how many were added.
    fn apply_move(
        &self,
        planned: &[Planned],
        plan_hash: &str,
        now: i64,
    ) -> impl Future<Output = Result<usize>> + Send;
}
