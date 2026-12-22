//! Who holds which role, where, and until when.

use crate::permission::Permission;
use crate::role::{Outcome, Refused, Role, TEXT_MAX};
use crate::scope::Scope;

/// One subject's hold on one role in one scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    /// The host's id for a person or an account.
    pub subject: String,
    pub role_id: String,
    pub scope: Scope,
    /// Who gave it: a subject, or an actor such as `migration`.
    pub given_by: String,
    pub given_at: i64,
    /// Unix seconds; it counts for nothing from then on.
    pub ends_at: Option<i64>,
    pub note: Option<String>,
}

impl Assignment {
    /// Whether it still counts at `now`.
    pub fn active(&self, now: i64) -> bool {
        self.ends_at.is_none_or(|e| e > now)
    }
}

/// A role to give, or to take away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Give<'a> {
    pub subject: &'a str,
    pub role_id: &'a str,
    pub scope: &'a Scope,
    pub ends_at: Option<i64>,
    pub note: Option<&'a str>,
}

impl Give<'_> {
    /// The rules a give meets before anything is read: a note within its
    /// limit, an end to come, and no end on a protected role (one that ended
    /// quietly would get round the last-holder rule).
    pub fn checked<P: Permission>(&self, role: &Role<P>, now: i64) -> Outcome<()> {
        if self.note.is_some_and(|n| n.chars().count() > TEXT_MAX) {
            return Err(Refused::Invalid("note"));
        }
        if self.ends_at.is_some_and(|e| e <= now) || (role.protected && self.ends_at.is_some()) {
            return Err(Refused::Invalid("ends_at"));
        }
        Ok(())
    }
}
