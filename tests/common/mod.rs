//! A small host for the tests: a notes app with three permissions and three
//! built-in roles.

#![allow(dead_code)]

use rolebook::{BuiltinRole, Permission};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Perm {
    NotesRead,
    NotesWrite,
    RolesGive,
}

impl Permission for Perm {
    const ALL: &'static [Self] = &[Perm::NotesRead, Perm::NotesWrite, Perm::RolesGive];

    fn id(self) -> &'static str {
        match self {
            Perm::NotesRead => "notes.read",
            Perm::NotesWrite => "notes.write",
            Perm::RolesGive => "roles.give",
        }
    }
}

pub const BUILTINS: &[BuiltinRole<Perm>] = &[
    BuiltinRole {
        id: "owner",
        name: "Owner",
        perms: &[Perm::NotesRead, Perm::NotesWrite, Perm::RolesGive],
        protected: true,
    },
    BuiltinRole {
        id: "editor",
        name: "Editor",
        perms: &[Perm::NotesRead, Perm::NotesWrite],
        protected: false,
    },
    BuiltinRole {
        id: "reader",
        name: "Reader",
        perms: &[Perm::NotesRead],
        protected: false,
    },
];

pub const NOW: i64 = 1_800_000_000;
