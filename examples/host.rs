//! A host in one file: a notes app's permissions and roles, a store in
//! memory, one role given, and the checks a screen and a route would make.
//!
//! Run it with `cargo run --example host`.

use rolebook::{BuiltinRole, Give, MemoryStore, Permission, Rolebook, Scope};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Perm {
    NotesRead,
    NotesWrite,
}

impl Permission for Perm {
    const ALL: &'static [Self] = &[Perm::NotesRead, Perm::NotesWrite];

    fn id(self) -> &'static str {
        match self {
            Perm::NotesRead => "notes.read",
            Perm::NotesWrite => "notes.write",
        }
    }
}

const BUILTINS: &[BuiltinRole<Perm>] = &[
    BuiltinRole {
        id: "owner",
        name: "Owner",
        perms: &[Perm::NotesRead, Perm::NotesWrite],
        protected: true,
    },
    BuiltinRole {
        id: "reader",
        name: "Reader",
        perms: &[Perm::NotesRead],
        protected: false,
    },
];

#[tokio::main]
async fn main() -> Result<(), rolebook::Error> {
    let book = Rolebook::new(BUILTINS)
        .break_glass("admin@example.com", "owner")
        .second_factor(true, 10);
    let store = MemoryStore::new();
    let now = 1_800_000_000;
    let admin = book
        .access(&store, "admin@example.com", Scope::global(), Some(2), now)
        .await?;
    let give = Give {
        subject: "ann",
        role_id: "reader",
        scope: &Scope::global(),
        ends_at: None,
        note: None,
    };
    book.give(&store, &admin, &give, now)
        .await?
        .expect("the policy lets an owner give it");

    let ann = book
        .access(&store, "ann", Scope::global(), Some(30), now)
        .await?;
    println!("ann may read: {:?}", ann.may(Perm::NotesRead));
    println!("ann may write: {:?}", ann.may(Perm::NotesWrite));
    println!("ann's screen: {:?}", ann.batch());
    println!("why ann reads: {:?}", ann.explain(Perm::NotesRead));
    Ok(())
}
