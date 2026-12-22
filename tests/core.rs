//! The rules on the in-memory store: no database.

mod common;

use std::collections::BTreeMap;

use common::{Perm, BUILTINS, NOW};
use rolebook::moving::{self, MoveRefused, Planned};
use rolebook::{
    Access, Filter, Gate, Give, GivePolicy, MemoryStore, PermSet, Refusal, Refused, Role,
    RoleFields, Rolebook, Scope,
};

fn give<'a>(subject: &'a str, role_id: &'a str, scope: &'a Scope) -> Give<'a> {
    Give {
        subject,
        role_id,
        scope,
        ends_at: None,
        note: None,
    }
}

async fn seeded() -> (Rolebook<Perm>, MemoryStore<Perm>) {
    let book = Rolebook::new(BUILTINS).break_glass("root", "owner");
    let store = MemoryStore::new();
    let root = book
        .access(&store, "root", Scope::global(), None, NOW)
        .await
        .unwrap();
    let g = Scope::global();
    book.give(&store, &root, &give("ann", "owner", &g), NOW)
        .await
        .unwrap()
        .unwrap();
    book.give(&store, &root, &give("bob", "editor", &g), NOW)
        .await
        .unwrap()
        .unwrap();
    (book, store)
}

#[tokio::test]
async fn may_batch_and_explain() {
    let (book, store) = seeded().await;
    let bob = book
        .access(&store, "bob", Scope::global(), None, NOW)
        .await
        .unwrap();
    assert_eq!(bob.may(Perm::NotesWrite), Ok(()));
    assert_eq!(
        bob.may(Perm::RolesGive),
        Err(Refusal::Missing(Perm::RolesGive))
    );
    let batch = bob.batch();
    assert!(batch[&Perm::NotesRead]);
    assert!(!batch[&Perm::RolesGive]);
    assert_eq!(bob.explain(Perm::NotesRead), ["editor".to_string()]);
}

/// A scoped role applies in its scope only; a global one everywhere.
#[tokio::test]
async fn a_scoped_role_applies_in_its_scope() {
    let (book, store) = seeded().await;
    let ann = book
        .access(&store, "ann", Scope::global(), None, NOW)
        .await
        .unwrap();
    let team = Scope::of("team", "a");
    book.give(&store, &ann, &give("cat", "editor", &team), NOW)
        .await
        .unwrap()
        .unwrap();
    let here = book
        .access(&store, "cat", team.clone(), None, NOW)
        .await
        .unwrap();
    let there = book
        .access(&store, "cat", Scope::of("team", "b"), None, NOW)
        .await
        .unwrap();
    assert!(here.may(Perm::NotesWrite).is_ok());
    assert!(there.may(Perm::NotesRead).is_err());
    let bob = book.access(&store, "bob", team, None, NOW).await.unwrap();
    assert!(
        bob.may(Perm::NotesWrite).is_ok(),
        "a global role reaches every scope"
    );
}

/// The break-glass list holds its role whatever the store says.
#[tokio::test]
async fn break_glass_is_always_its_role() {
    let (book, store) = seeded().await;
    let root = book
        .access(&store, "root", Scope::global(), None, NOW)
        .await
        .unwrap();
    assert!(root.holds("owner") && root.roles[0].break_glass);
    assert!(book.is_break_glass("root") && !book.is_break_glass("ann"));
}

/// A second factor where one is asked, and a recent one for a fresh change.
#[tokio::test]
async fn the_second_factor_rules() {
    let (book, store) = seeded().await;
    let book = book.second_factor(true, 10);
    let at = |age| book.access(&store, "ann", Scope::global(), age, NOW);
    assert_eq!(
        at(None).await.unwrap().may(Perm::NotesRead),
        Err(Refusal::SecondFactor)
    );
    let old = at(Some(11)).await.unwrap();
    assert_eq!(old.may(Perm::RolesGive), Ok(()));
    let fresh = Err(Refusal::Fresh {
        max_age_minutes: 10,
    });
    assert_eq!(Gate::Fresh(Perm::RolesGive).check(&old), fresh);
    assert_eq!(
        Gate::Fresh(Perm::RolesGive).check(&at(Some(10)).await.unwrap()),
        Ok(())
    );
}

/// By default a giver gives only roles at or below what they hold.
#[tokio::test]
async fn at_or_below_is_the_default_policy() {
    let (book, store) = seeded().await;
    let bob = book
        .access(&store, "bob", Scope::global(), None, NOW)
        .await
        .unwrap();
    let g = Scope::global();
    let up = book
        .give(&store, &bob, &give("cat", "owner", &g), NOW)
        .await
        .unwrap();
    assert_eq!(up, Err(Refused::NotAllowed));
    let down = book
        .give(&store, &bob, &give("cat", "reader", &g), NOW)
        .await
        .unwrap();
    assert!(down.is_ok());
    let wider = RoleFields {
        name: "Giver".into(),
        description: String::new(),
        perms: [Perm::RolesGive].into_iter().collect(),
    };
    let made = book.create_role(&store, &bob, &wider, NOW).await.unwrap();
    assert_eq!(made, Err(Refused::NotAllowed));
}

/// A host's own policy: only the `owner` role gives anything.
struct OwnersOnly;

impl GivePolicy<Perm> for OwnersOnly {
    fn may_give(&self, giver: &Access<Perm>, _: &Role<Perm>) -> bool {
        giver.holds("owner")
    }

    fn may_define(&self, giver: &Access<Perm>, _: &PermSet<Perm>) -> bool {
        giver.holds("owner")
    }
}

#[tokio::test]
async fn a_host_sets_its_own_policy() {
    let (book, store) = seeded().await;
    let book = book.policy(OwnersOnly);
    let bob = book
        .access(&store, "bob", Scope::global(), None, NOW)
        .await
        .unwrap();
    let g = Scope::global();
    let r = book
        .give(&store, &bob, &give("cat", "reader", &g), NOW)
        .await
        .unwrap();
    assert_eq!(r, Err(Refused::NotAllowed));
}

/// The last holder of a protected role stays; it never has an end date.
#[tokio::test]
async fn the_last_holder_of_a_protected_role_stays() {
    let (book, store) = seeded().await;
    let ann = book
        .access(&store, "ann", Scope::global(), None, NOW)
        .await
        .unwrap();
    let g = Scope::global();
    let r = book
        .take(&store, &ann, &give("ann", "owner", &g), NOW)
        .await
        .unwrap();
    assert_eq!(r, Err(Refused::LastHolder));
    let dated = Give {
        ends_at: Some(NOW + 60),
        ..give("bob", "owner", &g)
    };
    let r = book.give(&store, &ann, &dated, NOW).await.unwrap();
    assert_eq!(r, Err(Refused::Invalid("ends_at")));
}

/// Custom roles: made, refused a built-in name, changed, held, deleted,
/// each with its event; an ended role recorded once.
#[tokio::test]
async fn custom_roles_and_the_audit_log() {
    let (book, store) = seeded().await;
    let ann = book
        .access(&store, "ann", Scope::global(), None, NOW)
        .await
        .unwrap();
    let fields = |name: &str| RoleFields {
        name: name.into(),
        description: String::new(),
        perms: [Perm::NotesRead].into_iter().collect(),
    };
    let clash = book
        .create_role(&store, &ann, &fields("EDITOR"), NOW)
        .await
        .unwrap();
    assert_eq!(clash, Err(Refused::NameTaken));
    let made = book
        .create_role(&store, &ann, &fields("Guests"), NOW)
        .await
        .unwrap()
        .unwrap();
    let g = Scope::global();
    let dated = Give {
        ends_at: Some(NOW + 60),
        ..give("dan", &made.id, &g)
    };
    book.give(&store, &ann, &dated, NOW).await.unwrap().unwrap();
    let held = book.delete_role(&store, &ann, &made.id, NOW).await.unwrap();
    assert_eq!(held, Err(Refused::InUse(1)));
    assert_eq!(rolebook::Store::end_due(&store, NOW + 61).await.unwrap(), 1);
    assert_eq!(rolebook::Store::end_due(&store, NOW + 62).await.unwrap(), 0);
    book.delete_role(&store, &ann, &made.id, NOW)
        .await
        .unwrap()
        .unwrap();
    let f = Filter {
        limit: 50,
        ..Default::default()
    };
    let kinds: Vec<String> = rolebook::Store::events(&store, &f)
        .await
        .unwrap()
        .into_iter()
        .rev()
        .map(|e| e.kind)
        .collect();
    let want = [
        "assignment.added",
        "assignment.added",
        "role.created",
        "assignment.added",
        "assignment.ended",
        "role.deleted",
    ];
    assert_eq!(kinds, want);
}

/// A move: planned from old flags, nothing lost, gains by their hash, once.
#[tokio::test]
async fn a_move_proves_nothing_is_lost() {
    let (book, store) = seeded().await;
    let reach = |a: &Access<Perm>| {
        a.perms
            .iter()
            .map(|p| rolebook::Permission::id(*p).to_string())
            .collect()
    };
    let before: BTreeMap<String, moving::Reach> =
        [("eve".to_string(), ["notes.read".to_string()].into())].into();
    let wanted = vec![Planned {
        subject: "eve".into(),
        role_id: "editor".into(),
        scope: Scope::global(),
        given_at: NOW,
        source: "old_flag".into(),
    }];
    let plan = moving::plan(&book, &store, &wanted, &before, reach, NOW)
        .await
        .unwrap();
    assert_eq!((plan.lost(), plan.gained()), (0, 1));
    assert!(matches!(
        moving::check(&plan, None),
        Err(MoveRefused::Gains { .. })
    ));
    assert_eq!(moving::check(&plan, Some(&plan.hash)), Ok(()));
    assert_eq!(
        moving::apply(&book, &store, &plan, reach, NOW)
            .await
            .unwrap(),
        1
    );
    let again = moving::plan(&book, &store, &wanted, &before, reach, NOW)
        .await
        .unwrap();
    assert!(again.planned.is_empty());

    let worse = vec![Planned {
        role_id: "reader".into(),
        ..wanted[0].clone()
    }];
    let lost: BTreeMap<String, moving::Reach> =
        [("fay".to_string(), ["notes.write".to_string()].into())].into();
    let plan = moving::plan(&book, &store, &worse, &lost, reach, NOW)
        .await
        .unwrap();
    assert_eq!(
        moving::check(&plan, Some(&plan.hash)),
        Err(MoveRefused::Loses(1))
    );
}
