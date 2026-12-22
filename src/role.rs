//! Roles: the host's built-in ones, fixed in code, and custom ones that are
//! data. A role is a name and a set of permissions.

use crate::permission::{PermSet, Permission};

/// The most a custom role's name may be, in characters.
pub const NAME_MAX: usize = 60;

/// The most a description or a note may be, in characters.
pub const TEXT_MAX: usize = 500;

/// A built-in role as the host declares it. Its permissions are always the
/// code's: a release that adds a permission adds it to the right roles here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinRole<P: 'static> {
    /// The stable id; also its storage key.
    pub id: &'static str,
    /// The name a person reads where the host has no words of its own.
    pub name: &'static str,
    pub perms: &'static [P],
    /// The last holder of a protected role is never taken away.
    pub protected: bool,
}

/// A role as the checks and the pages read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role<P: Permission> {
    pub id: String,
    /// The built-in role's id, for one; `None` for a custom role.
    pub builtin: Option<&'static str>,
    pub name: String,
    pub description: String,
    pub perms: PermSet<P>,
    /// See [`BuiltinRole::protected`].
    pub protected: bool,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
    /// One more on each change.
    pub version: i64,
}

impl<P: Permission> Role<P> {
    /// A built-in role as the code holds it.
    pub fn from_builtin(b: &BuiltinRole<P>) -> Role<P> {
        Role {
            id: b.id.into(),
            builtin: Some(b.id),
            name: b.name.into(),
            description: String::new(),
            perms: b.perms.iter().copied().collect(),
            protected: b.protected,
            created_by: crate::audit::BUILTIN_ACTOR.into(),
            created_at: 0,
            updated_at: 0,
            version: 1,
        }
    }

    /// Whether this is the built-in role `id`.
    pub fn is(&self, id: &str) -> bool {
        self.builtin == Some(id)
    }
}

/// A custom role to make, or the new values of one to change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleFields<P: Permission> {
    pub name: String,
    pub description: String,
    pub perms: PermSet<P>,
}

impl<P: Permission> RoleFields<P> {
    /// The name and description as stored: trimmed, within their limits.
    pub fn checked(&self) -> Outcome<(String, String)> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > NAME_MAX {
            return Err(Refused::Invalid("name"));
        }
        let description = self.description.trim();
        if description.chars().count() > TEXT_MAX {
            return Err(Refused::Invalid("description"));
        }
        Ok((name.to_string(), description.to_string()))
    }
}

/// Why a change was not made. Nothing was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No such role.
    UnknownRole,
    /// A built-in role is fixed: no edit, no delete.
    Builtin,
    /// Another role has this name, in any case.
    NameTaken,
    /// Held by this many assignments: take them away first.
    InUse(u64),
    /// The last holder of a protected role is never taken away.
    LastHolder,
    /// The host says the subject does not exist ([`crate::Store`]).
    UnknownSubject,
    /// The policy says this giver may not give, take or define this role.
    NotAllowed,
    /// A field that breaks a rule: its name.
    Invalid(&'static str),
}

/// What a change came back with: done, or refused and nothing written.
pub type Outcome<T> = std::result::Result<T, Refused>;
