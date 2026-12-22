//! Feature `sea-orm`: rolebook's own tables, their migrations, and a
//! [`SeaStore`] over them, for SQLite and Postgres.
//!
//! Put [`migrations()`] in your own `sea-orm-migration` Migrator (one run,
//! one tracking table), or call [`migrate`] if you have none. Migrations are
//! append-only: a released one is never edited.
//!
//! Table names carry a prefix, `rolebook_` unless you pass your own to
//! [`migrations_with_prefix`] and [`SeaStore::with_prefix`].

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;

use sea_orm::sea_query::{
    Alias, ColumnDef, Condition, Expr, Index, OnConflict, Order, Query, SelectStatement, Table,
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, QueryResult, Statement,
    TransactionTrait,
};
use sea_orm_migration::{MigrationName, MigrationTrait, MigratorTrait, SchemaManager};

use crate::assignment::{Assignment, Give};
use crate::audit::{self, Actor, Entry, Event, Filter};
use crate::moving::Planned;
use crate::permission::{decode, encode, ids, Permission};
use crate::role::{Outcome, Refused, Role};
use crate::scope::Scope;
use crate::store::{NewRole, Store};
use crate::{Error, Result};

/// The table prefix when you name none.
pub const DEFAULT_PREFIX: &str = "rolebook_";

/// The table names for one prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tables {
    pub roles: String,
    pub assignments: String,
    pub events: String,
}

impl Tables {
    /// The tables for `prefix`: `<prefix>roles`, `<prefix>assignments`,
    /// `<prefix>events`.
    pub fn new(prefix: &str) -> Tables {
        Tables {
            roles: format!("{prefix}roles"),
            assignments: format!("{prefix}assignments"),
            events: format!("{prefix}events"),
        }
    }
}

fn a(name: &str) -> Alias {
    Alias::new(name)
}

fn db_err(e: sea_orm::DbErr) -> Error {
    Error::storage(e)
}

/// The migrations, with the default prefix, for your Migrator's list.
pub fn migrations() -> Vec<Box<dyn MigrationTrait>> {
    migrations_with_prefix(DEFAULT_PREFIX)
}

/// The migrations for tables with this prefix. Their names carry the prefix,
/// so two rolebooks in one database each track their own.
pub fn migrations_with_prefix(prefix: &str) -> Vec<Box<dyn MigrationTrait>> {
    vec![Box::new(M0001 {
        name: format!("{prefix}m0001_tables"),
        t: Tables::new(prefix),
    })]
}

/// The first tables: roles, assignments and events.
struct M0001 {
    name: String,
    t: Tables,
}

impl MigrationName for M0001 {
    fn name(&self) -> &str {
        &self.name
    }
}

#[sea_orm_migration::async_trait::async_trait]
impl MigrationTrait for M0001 {
    async fn up(&self, m: &SchemaManager) -> std::result::Result<(), sea_orm::DbErr> {
        let t = &self.t;
        let text = |c: &str| ColumnDef::new(a(c)).string().not_null().to_owned();
        let int = |c: &str| ColumnDef::new(a(c)).big_integer().not_null().to_owned();
        m.create_table(
            Table::create()
                .table(a(&t.roles))
                .col(text("id").primary_key())
                .col(text("name"))
                .col(ColumnDef::new(a("description")).text().not_null())
                .col(ColumnDef::new(a("permissions")).text().not_null())
                .col(text("created_by"))
                .col(int("created_at"))
                .col(int("updated_at"))
                .col(int("version"))
                .to_owned(),
        )
        .await?;
        let named = format!("idx_{}_name", t.roles);
        m.create_index(
            Index::create()
                .name(named)
                .table(a(&t.roles))
                .col(a("name"))
                .unique()
                .to_owned(),
        )
        .await?;
        m.create_table(
            Table::create()
                .table(a(&t.assignments))
                .col(text("subject"))
                .col(text("role_id"))
                .col(text("scope"))
                .col(text("given_by"))
                .col(int("given_at"))
                .col(ColumnDef::new(a("ends_at")).big_integer().null())
                .col(ColumnDef::new(a("note")).text().null())
                .primary_key(
                    Index::create()
                        .col(a("subject"))
                        .col(a("role_id"))
                        .col(a("scope")),
                )
                .to_owned(),
        )
        .await?;
        let by_role = format!("idx_{}_role", t.assignments);
        m.create_index(
            Index::create()
                .name(by_role)
                .table(a(&t.assignments))
                .col(a("role_id"))
                .to_owned(),
        )
        .await?;
        let opt = |c: &str| ColumnDef::new(a(c)).text().null().to_owned();
        m.create_table(
            Table::create()
                .table(a(&t.events))
                .col(
                    ColumnDef::new(a("id"))
                        .integer()
                        .not_null()
                        .auto_increment()
                        .primary_key(),
                )
                .col(text("idem").unique_key())
                .col(int("at"))
                .col(text("actor"))
                .col(text("actor_kind"))
                .col(text("kind"))
                .col(opt("role_id"))
                .col(opt("subject"))
                .col(opt("scope"))
                .col(opt("detail"))
                .col(opt("note"))
                .to_owned(),
        )
        .await?;
        let by_subject = format!("idx_{}_subject", t.events);
        m.create_index(
            Index::create()
                .name(by_subject)
                .table(a(&t.events))
                .col(a("subject"))
                .to_owned(),
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> std::result::Result<(), sea_orm::DbErr> {
        for name in [&self.t.events, &self.t.assignments, &self.t.roles] {
            m.drop_table(Table::drop().table(a(name)).to_owned())
                .await?;
        }
        Ok(())
    }
}

/// A Migrator of rolebook's tables alone, tracked in `rolebook_migrations`.
struct Standalone;

#[sea_orm_migration::async_trait::async_trait]
impl MigratorTrait for Standalone {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        migrations()
    }

    fn migration_table_name() -> sea_orm::DynIden {
        sea_orm::sea_query::IntoIden::into_iden(a("rolebook_migrations"))
    }
}

/// Bring the default-prefix tables up to date, for a host with no Migrator
/// of its own. Safe to run at every start.
pub async fn migrate(db: &DatabaseConnection) -> Result<()> {
    Standalone::up(db, None).await.map_err(db_err)
}

/// A change to one subject's roles, as a [`Hook`] sees it.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    pub subject: &'a str,
    pub role_id: &'a str,
    pub scope: &'a Scope,
    pub now: i64,
}

/// The future a [`Hook`] returns.
pub type HookFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// Runs inside the transaction of each assignment change, after it: for a
/// host that keeps a copy of who holds what in its own tables.
pub trait Hook: Send + Sync {
    /// Called once per assignment added, changed, removed or ended.
    fn after<'a>(&'a self, tx: &'a DatabaseTransaction, change: Change<'a>) -> HookFuture<'a>;
}

/// The [`Store`] over rolebook's tables.
pub struct SeaStore<P: Permission> {
    db: DatabaseConnection,
    t: Tables,
    hook: Option<Arc<dyn Hook>>,
    _p: PhantomData<fn() -> P>,
}

impl<P: Permission> SeaStore<P> {
    /// The store over the default-prefix tables.
    pub fn new(db: DatabaseConnection) -> Self {
        Self::with_prefix(db, DEFAULT_PREFIX)
    }

    /// The store over tables made by [`migrations_with_prefix`].
    pub fn with_prefix(db: DatabaseConnection, prefix: &str) -> Self {
        SeaStore {
            db,
            t: Tables::new(prefix),
            hook: None,
            _p: PhantomData,
        }
    }

    /// Run `hook` inside each assignment change's transaction.
    pub fn with_hook(mut self, hook: Arc<dyn Hook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// The connection.
    pub fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    fn stmt<S: sea_orm::StatementBuilder>(&self, s: &S) -> Statement {
        self.db.get_database_backend().build(s)
    }

    async fn rows<C: ConnectionTrait>(
        &self,
        c: &C,
        s: &SelectStatement,
    ) -> Result<Vec<QueryResult>> {
        c.query_all(self.stmt(s)).await.map_err(db_err)
    }

    async fn exec<C: ConnectionTrait, S: sea_orm::StatementBuilder>(
        &self,
        c: &C,
        s: &S,
    ) -> Result<u64> {
        Ok(c.execute(self.stmt(s))
            .await
            .map_err(db_err)?
            .rows_affected())
    }

    async fn begin(&self) -> Result<DatabaseTransaction> {
        self.db.begin().await.map_err(db_err)
    }

    async fn after(&self, tx: &DatabaseTransaction, change: Change<'_>) -> Result<()> {
        match &self.hook {
            Some(h) => h.after(tx, change).await,
            None => Ok(()),
        }
    }

    /// Write one event inside `tx`; a key written before adds nothing.
    pub async fn record(
        &self,
        tx: &DatabaseTransaction,
        actor: Actor<'_>,
        e: Entry,
    ) -> Result<bool> {
        let idem = e.idem.unwrap_or_else(|| audit::fresh_key(e.at));
        let detail = e.detail.map(|d| d.to_string());
        let q = Query::insert()
            .into_table(a(&self.t.events))
            .columns(
                [
                    "idem",
                    "at",
                    "actor",
                    "actor_kind",
                    "kind",
                    "role_id",
                    "subject",
                    "scope",
                    "detail",
                    "note",
                ]
                .map(a),
            )
            .values_panic([
                idem.into(),
                e.at.into(),
                actor.id().into(),
                actor.kind().into(),
                e.kind.into(),
                e.role_id.into(),
                e.subject.into(),
                e.scope.into(),
                detail.into(),
                e.note.into(),
            ])
            .on_conflict(OnConflict::column(a("idem")).do_nothing().to_owned())
            .to_owned();
        Ok(self.exec(tx, &q).await? > 0)
    }

    fn role_cols() -> [Alias; 8] {
        [
            "id",
            "name",
            "description",
            "permissions",
            "created_by",
            "created_at",
            "updated_at",
            "version",
        ]
        .map(a)
    }

    fn role_of(r: &QueryResult) -> Result<Role<P>> {
        let s = |c: &str| r.try_get::<String>("", c).map_err(db_err);
        let n = |c: &str| r.try_get::<i64>("", c).map_err(db_err);
        Ok(Role {
            id: s("id")?,
            builtin: None,
            name: s("name")?,
            description: s("description")?,
            perms: decode(&s("permissions")?)?,
            protected: false,
            created_by: s("created_by")?,
            created_at: n("created_at")?,
            updated_at: n("updated_at")?,
            version: n("version")?,
        })
    }

    fn assignment_of(r: &QueryResult) -> Result<Assignment> {
        let s = |c: &str| r.try_get::<String>("", c).map_err(db_err);
        Ok(Assignment {
            subject: s("subject")?,
            role_id: s("role_id")?,
            scope: Scope::from_stored(&s("scope")?),
            given_by: s("given_by")?,
            given_at: r.try_get::<i64>("", "given_at").map_err(db_err)?,
            ends_at: r.try_get::<Option<i64>>("", "ends_at").map_err(db_err)?,
            note: r.try_get::<Option<String>>("", "note").map_err(db_err)?,
        })
    }

    fn active(now: i64) -> Condition {
        Condition::any()
            .add(Expr::col(a("ends_at")).is_null())
            .add(Expr::col(a("ends_at")).gt(now))
    }

    fn one(sub: &str, role_id: &str, scope: &Scope) -> Condition {
        Condition::all()
            .add(Expr::col(a("subject")).eq(sub))
            .add(Expr::col(a("role_id")).eq(role_id))
            .add(Expr::col(a("scope")).eq(scope.as_str()))
    }

    async fn assignment<C: ConnectionTrait>(
        &self,
        c: &C,
        cond: Condition,
    ) -> Result<Option<Assignment>> {
        let q = Query::select()
            .columns(
                [
                    "subject", "role_id", "scope", "given_by", "given_at", "ends_at", "note",
                ]
                .map(a),
            )
            .from(a(&self.t.assignments))
            .cond_where(cond)
            .to_owned();
        self.rows(c, &q)
            .await?
            .first()
            .map(Self::assignment_of)
            .transpose()
    }

    async fn custom<C: ConnectionTrait>(&self, c: &C, cond: Condition) -> Result<Vec<Role<P>>> {
        let q = Query::select()
            .columns(Self::role_cols())
            .from(a(&self.t.roles))
            .cond_where(cond)
            .to_owned();
        self.rows(c, &q).await?.iter().map(Self::role_of).collect()
    }

    async fn name_taken<C: ConnectionTrait>(&self, c: &C, name: &str, not: &str) -> Result<bool> {
        let all = self.custom(c, Condition::all()).await?;
        let lower = name.to_lowercase();
        Ok(all
            .iter()
            .any(|r| r.id != not && r.name.to_lowercase() == lower))
    }
}

mod store_impl;
