//! Where an assignment applies: everywhere, or one resource.

use serde::{Deserialize, Serialize};

/// Where a role is held. A global assignment applies in every scope; one on
/// a resource (an organization, a project) applies there only.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Scope(String);

impl Scope {
    /// Everywhere.
    pub fn global() -> Scope {
        Scope(String::new())
    }

    /// One resource, by its kind and id: `Scope::of("org", "acme")`.
    pub fn of(kind: &str, id: &str) -> Scope {
        Scope(format!("{kind}:{id}"))
    }

    /// The stored spelling: empty for global, `kind:id` otherwise.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Read back a stored spelling.
    pub fn from_stored(s: &str) -> Scope {
        Scope(s.to_string())
    }

    /// Whether this is the global scope.
    pub fn is_global(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether an assignment held in `self` applies in `at`.
    pub fn covers(&self, at: &Scope) -> bool {
        self.is_global() || self == at
    }
}
