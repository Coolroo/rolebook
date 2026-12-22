//! The SeaORM store on SQLite, and on Postgres when
//! `ROLEBOOK_TEST_POSTGRES_URL` names an empty database it may use.

mod common;

use std::sync::{Arc, Mutex};

use common::{Perm, BUILTINS, NOW};
use rolebook::sea::{Change, Hook, HookFuture, SeaStore};
use rolebook::{Filter, Give, Refused, RoleFields, Rolebook, Scope, Store};
use sea_orm::{Database, DatabaseConnection, DatabaseTransaction};
use sea_orm_migration::{MigrationTrait, MigratorTrait};

async fn sqlite() -> DatabaseConnection {
    Database::connect("sqlite::memory:").await.unwrap()
}

/// Records each change it sees, as a host's own copy would.
#[derive(Default)]
struct Seen(Mutex<Vec<String>>);

impl Hook for Seen {
    fn after<'a>(&'a self, _: &'a DatabaseTransaction, c: Change<'a>) -> HookFuture<'a> {
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {}", c.subject, c.role_id));
        Box::pin(async { Ok(()) })
    }
}

/// The whole round on one database: migrate, give, the last holder, a
/// custom role, an end, the log, the hook.
async fn round(db: DatabaseConnection, prefix: &str) {
    let seen = Arc::new(Seen::default());
    let store = SeaStore::<Perm>::with_prefix(db, prefix).with_hook(seen.clone());
    let book = Rolebook::new(BUILTINS).break_glass("root", "owner");
    let g = Scope::global();
    let give = |subject, role_id| Give {
        subject,
        role_id,
        scope: &g,
        ends_at: None,
        note: None,
    };
    let root = book
        .access(&store, "root", g.clone(), None, NOW)
        .await
        .unwrap();
    book.give(&store, &root, &give("ann", "owner"), NOW)
        .await
        .unwrap()
        .unwrap();
    let again = book
        .give(&store, &root, &give("ann", "owner"), NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.given_at, NOW, "giving again changes nothing");
    let last = book
        .take(&store, &root, &give("ann", "owner"), NOW)
        .await
        .unwrap();
    assert_eq!(last, Err(Refused::LastHolder));
    book.give(&store, &root, &give("bob", "owner"), NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        book.take(&store, &root, &give("ann", "owner"), NOW)
            .await
            .unwrap(),
        Ok(true)
    );

    let f = RoleFields {
        name: "Guests".into(),
        description: "d".into(),
        perms: [Perm::NotesRead].into(),
    };
    let made = book
        .create_role(&store, &root, &f, NOW)
        .await
        .unwrap()
        .unwrap();
    let dup = book
        .create_role(
            &store,
            &root,
            &RoleFields {
                name: "guests".into(),
                ..f.clone()
            },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(dup, Err(Refused::NameTaken));
    let wider = RoleFields {
        perms: [Perm::NotesRead, Perm::NotesWrite].into(),
        ..f
    };
    let changed = book
        .update_role(&store, &root, &made.id, &wider, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((changed.version, changed.perms.len()), (2, 2));
    let dated = Give {
        ends_at: Some(NOW + 60),
        ..give("cat", &made.id)
    };
    book.give(&store, &root, &dated, NOW)
        .await
        .unwrap()
        .unwrap();
    let cat = book
        .access(&store, "cat", g.clone(), None, NOW)
        .await
        .unwrap();
    assert!(cat.may(Perm::NotesWrite).is_ok());
    assert_eq!(store.end_due(NOW + 61).await.unwrap(), 1);
    assert_eq!(store.end_due(NOW + 61).await.unwrap(), 0);
    book.delete_role(&store, &root, &made.id, NOW)
        .await
        .unwrap()
        .unwrap();

    let all = store
        .events(&Filter {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let kinds: Vec<&str> = all.iter().rev().map(|e| e.kind.as_str()).collect();
    let want = [
        "assignment.added",
        "assignment.added",
        "assignment.removed",
        "role.created",
        "role.changed",
        "assignment.added",
        "assignment.ended",
        "role.deleted",
    ];
    assert_eq!(kinds, want);
    let page = store
        .events(&Filter {
            limit: 2,
            subject: Some("ann".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(
        seen.0.lock().unwrap().len(),
        5,
        "every assignment change, in its transaction"
    );
}

#[tokio::test]
async fn the_store_on_sqlite_with_the_standalone_migrator() {
    let db = sqlite().await;
    rolebook::migrate(&db).await.unwrap();
    rolebook::migrate(&db).await.unwrap();
    round(db, "rolebook_").await;
}

/// A host's own Migrator, with a prefix of its own.
struct HostMigrator;

#[sea_orm_migration::async_trait::async_trait]
impl MigratorTrait for HostMigrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        rolebook::migrations_with_prefix("acl_")
    }
}

#[tokio::test]
async fn the_migrations_in_a_hosts_migrator_with_a_prefix() {
    let db = sqlite().await;
    HostMigrator::up(&db, None).await.unwrap();
    round(db.clone(), "acl_").await;
    HostMigrator::down(&db, None).await.unwrap();
    HostMigrator::up(&db, None).await.unwrap();
}

#[tokio::test]
async fn the_store_on_postgres_when_one_is_named() {
    let Ok(url) = std::env::var("ROLEBOOK_TEST_POSTGRES_URL") else {
        eprintln!("SKIPPED: set ROLEBOOK_TEST_POSTGRES_URL to test on Postgres");
        return;
    };
    let db = Database::connect(&url).await.unwrap();
    HostMigrator::down(&db, None).await.ok();
    HostMigrator::up(&db, None).await.unwrap();
    round(db.clone(), "acl_").await;
    HostMigrator::down(&db, None).await.unwrap();
}
