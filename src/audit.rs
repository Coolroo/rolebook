//! The audit log: one event per change, written in the same transaction as
//! the change. A retried write with the same key is the same event.

/// The `created_by` of a built-in role.
pub const BUILTIN_ACTOR: &str = "builtin";

pub const ROLE_CREATED: &str = "role.created";
pub const ROLE_CHANGED: &str = "role.changed";
pub const ROLE_DELETED: &str = "role.deleted";
pub const ASSIGNMENT_ADDED: &str = "assignment.added";
pub const ASSIGNMENT_CHANGED: &str = "assignment.changed";
pub const ASSIGNMENT_REMOVED: &str = "assignment.removed";
pub const ASSIGNMENT_ENDED: &str = "assignment.ended";
pub const MOVE_APPLIED: &str = "move.applied";

/// Every kind the library writes. A host may write its own kinds too.
pub const KINDS: [&str; 8] = [
    ROLE_CREATED,
    ROLE_CHANGED,
    ROLE_DELETED,
    ASSIGNMENT_ADDED,
    ASSIGNMENT_CHANGED,
    ASSIGNMENT_REMOVED,
    ASSIGNMENT_ENDED,
    MOVE_APPLIED,
];

/// Who made a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor<'a> {
    /// A subject, by the host's id.
    Subject(&'a str),
    /// A one-time data move ([`crate::moving`]).
    Migration,
    /// The library itself, such as the sweep that ends assignments.
    System,
}

impl Actor<'_> {
    /// The id the log keeps.
    pub fn id(&self) -> &str {
        match self {
            Actor::Subject(id) => id,
            Actor::Migration => "migration",
            Actor::System => "system",
        }
    }

    /// `subject`, `migration` or `system`.
    pub fn kind(&self) -> &'static str {
        match self {
            Actor::Subject(_) => "subject",
            Actor::Migration => "migration",
            Actor::System => "system",
        }
    }
}

/// One event to write.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub kind: &'static str,
    pub at: i64,
    /// The key that makes a retry one row; `None` makes a fresh one.
    pub idem: Option<String>,
    pub role_id: Option<String>,
    pub subject: Option<String>,
    pub scope: Option<String>,
    /// What changed, as codes and values.
    pub detail: Option<serde_json::Value>,
    pub note: Option<String>,
}

impl Entry {
    /// An event of `kind` at `at`, with nothing else set.
    pub fn new(kind: &'static str, at: i64) -> Self {
        Entry {
            kind,
            at,
            idem: None,
            role_id: None,
            subject: None,
            scope: None,
            detail: None,
            note: None,
        }
    }

    /// Set the key.
    pub fn idem(mut self, key: String) -> Self {
        self.idem = Some(key);
        self
    }

    /// Set the role.
    pub fn role(mut self, id: &str) -> Self {
        self.role_id = Some(id.to_string());
        self
    }

    /// Set the subject and the scope.
    pub fn subject(mut self, sub: &str, scope: &crate::Scope) -> Self {
        self.subject = Some(sub.to_string());
        self.scope = Some(scope.as_str().to_string());
        self
    }

    /// Set the detail.
    pub fn detail(mut self, detail: serde_json::Value) -> Self {
        self.detail = Some(detail);
        self
    }

    /// Set the note.
    pub fn note(mut self, note: Option<&str>) -> Self {
        self.note = note.map(str::to_string);
        self
    }
}

/// One event as stored and read back.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// Increasing: newer events have larger ids.
    pub id: i64,
    pub at: i64,
    pub actor: String,
    pub actor_kind: String,
    pub kind: String,
    pub role_id: Option<String>,
    pub subject: Option<String>,
    pub scope: Option<String>,
    pub detail: Option<serde_json::Value>,
    pub note: Option<String>,
}

/// Which events to read: each filter optional, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub subject: Option<String>,
    pub role_id: Option<String>,
    pub kind: Option<String>,
    /// Only events older than this id: the page before's last.
    pub before: Option<i64>,
    pub limit: u64,
}

/// The most events one read answers.
pub const PAGE_MAX: u64 = 200;

impl Filter {
    /// A filter the log can answer; the refusal names the field.
    pub fn checked(self) -> Result<Filter, &'static str> {
        if self.limit == 0 || self.limit > PAGE_MAX {
            return Err("limit");
        }
        Ok(self)
    }
}

/// A fresh key for an event a subject caused.
pub fn fresh_key(at: i64) -> String {
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let h = std::collections::hash_map::RandomState::new().hash_one((at, n));
    format!("op:{at:x}-{n:x}-{h:016x}")
}
