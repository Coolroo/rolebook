# rolebook

Roles and permissions for Rust services, with the database part built in.

You declare **your** permissions and **your** built-in roles in code.
Custom roles and who holds what are data. rolebook resolves what a person
may do, checks it in one call, enforces the rules that keep you from
locking yourself out, and writes an audit event for every change in the
same transaction as the change.

- **Your permission list**: an enum with stable string ids (`Permission`).
- **Built-in and custom roles**: built-in roles are code; custom roles are
  rows anyone with the right to define roles can make.
- **Scopes**: a role is held everywhere, or on one resource
  (`Scope::of("org", "acme")`).
- **One check**: `access.may(p)`, `access.batch()` for a screen,
  `access.explain(p)` for which role gave it.
- **Rules built in**: the last holder of a protected role is never taken
  away; a `GivePolicy` says who may give which role (default: only roles at
  or below what you hold); break-glass identities from your config always
  hold a role; a second factor, and a recent one for risky changes.
- **Audit**: every change writes an event in the same transaction.
- **Database migrations built in** (feature `sea-orm`): tables, a store and
  migrations for SQLite and Postgres, with a table prefix you choose.
- **No web framework in the core**; feature `axum` adds a route layer.
- **A data move helper**: give a list of assignments with a dry run and a
  check that nobody loses access.

## Install

```toml
[dependencies]
rolebook = { version = "0.1", features = ["sea-orm"] }
```

Features: `sea-orm` (tables, migrations, `SeaStore`), `postgres` (the
Postgres driver for it), `axum` (a route layer).

## Declare your permissions and roles

```rust
use rolebook::{BuiltinRole, Permission};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Perm { NotesRead, NotesWrite, RolesGive }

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

const BUILTINS: &[BuiltinRole<Perm>] = &[
    BuiltinRole { id: "owner", name: "Owner",
        perms: &[Perm::NotesRead, Perm::NotesWrite, Perm::RolesGive], protected: true },
    BuiltinRole { id: "reader", name: "Reader", perms: &[Perm::NotesRead], protected: false },
];
```

Ids are what storage keeps: never rename one once shipped. A stored id
your build does not know is an error, never silently dropped.

## Set up and check

```rust,ignore
let book = rolebook::Rolebook::new(BUILTINS)
    .break_glass("admin@example.com", "owner") // from your config
    .second_factor(true, 10);                  // 2FA required; fresh = 10 min

let store = rolebook::sea::SeaStore::<Perm>::new(db.clone());
// Once per request: the subject, the scope, and the session's factor age.
let access = book.access(&store, &user_id, Scope::global(), factor_age, now).await?;

access.may(Perm::NotesWrite)?;                     // the check
Gate::Fresh(Perm::RolesGive).check(&access)?;      // a risky change
let screen = access.batch();                       // what to show
```

## Change roles

Every change goes through the `Rolebook`, which applies the policy first,
then through the store, which writes the change and its audit event in one
transaction:

```rust,ignore
let give = Give { subject: "ann", role_id: "reader", scope: &Scope::global(),
                  ends_at: None, note: Some("onboarding") };
match book.give(&store, &access, &give, now).await? {
    Ok(assignment) => { /* given */ }
    Err(Refused::NotAllowed) => { /* the policy said no */ }
    Err(other) => { /* UnknownRole, Invalid("ends_at"), ... */ }
}
book.take(&store, &access, &give, now).await?;     // LastHolder for a protected role
book.create_role(&store, &access, &fields, now).await?;
store.end_due(now).await?;                         // run every minute: records ended roles
store.events(&Filter { limit: 50, ..Default::default() }).await?;
```

Write your own `GivePolicy` to change who gives what.

## Migrations

With your own `sea-orm-migration` Migrator, add rolebook's migrations to
your list so one run and one tracking table cover both:

```rust,ignore
fn migrations() -> Vec<Box<dyn MigrationTrait>> {
    let mut list = vec![/* yours */];
    list.extend(rolebook::migrations());          // or migrations_with_prefix("acl_")
    list
}
```

With none, call `rolebook::migrate(&db).await?` at start; it tracks itself
in `rolebook_migrations`. Tables: `<prefix>roles`, `<prefix>assignments`,
`<prefix>events`. Released migrations are never edited.

Keeping a copy of who holds what in your own tables? Give the store a
`sea::Hook`: it runs inside each assignment change's transaction.

## Your own database layer

Implement `Store` for it. `MemoryStore` is a complete example and is what
the tests and `examples/host.rs` use.

## axum

```rust,ignore
use rolebook::axum::gated;
Router::new().route("/notes", gated(post(write_note), Gate::Holds(Perm::NotesWrite), deny))
```

Your own layer puts the caller's `Access` in the request's extensions;
`deny` turns a refusal into your response.

## Moving from your own admin flags

`rolebook::moving` plans a list of assignments against what each subject
reaches today (in your words), refuses when anyone would lose access, and
asks you to accept any gain by a hash the dry run prints. It applies in
one transaction and checks again after.

## Licence

MIT. See [LICENSE](LICENSE).
