//! [`Store`] for [`SeaStore`]: each write one transaction with its event.

use super::*;

impl<P: Permission> Store<P> for SeaStore<P> {
    async fn custom_roles(&self) -> Result<Vec<Role<P>>> {
        self.custom(&self.db, Condition::all()).await
    }

    async fn custom_role(&self, id: &str) -> Result<Option<Role<P>>> {
        let cond = Condition::all().add(Expr::col(a("id")).eq(id));
        Ok(self.custom(&self.db, cond).await?.into_iter().next())
    }

    async fn held(&self, subject: &str, now: i64) -> Result<Vec<(String, Scope)>> {
        let q = Query::select()
            .columns([a("role_id"), a("scope")])
            .from(a(&self.t.assignments))
            .and_where(Expr::col(a("subject")).eq(subject))
            .cond_where(Self::active(now))
            .to_owned();
        let rows = self.rows(&self.db, &q).await?;
        rows.iter()
            .map(|r| {
                let role: String = r.try_get("", "role_id").map_err(db_err)?;
                let scope: String = r.try_get("", "scope").map_err(db_err)?;
                Ok((role, Scope::from_stored(&scope)))
            })
            .collect()
    }

    async fn assignments(&self, now: i64) -> Result<Vec<Assignment>> {
        let q = Query::select()
            .columns(
                [
                    "subject", "role_id", "scope", "given_by", "given_at", "ends_at", "note",
                ]
                .map(a),
            )
            .from(a(&self.t.assignments))
            .cond_where(Self::active(now))
            .order_by(a("subject"), Order::Asc)
            .order_by(a("role_id"), Order::Asc)
            .to_owned();
        self.rows(&self.db, &q)
            .await?
            .iter()
            .map(Self::assignment_of)
            .collect()
    }

    async fn create_role(
        &self,
        actor: Actor<'_>,
        r: NewRole<'_, P>,
        now: i64,
    ) -> Result<Outcome<Role<P>>> {
        let tx = self.begin().await?;
        if self.name_taken(&tx, r.name, r.id).await? {
            return Ok(Err(Refused::NameTaken));
        }
        let q = Query::insert()
            .into_table(a(&self.t.roles))
            .columns(Self::role_cols())
            .values_panic([
                r.id.into(),
                r.name.into(),
                r.description.into(),
                encode(r.perms).into(),
                actor.id().into(),
                now.into(),
                now.into(),
                1i64.into(),
            ])
            .to_owned();
        self.exec(&tx, &q).await?;
        let detail = serde_json::json!({ "name": r.name, "permissions": ids(r.perms) });
        self.record(
            &tx,
            actor,
            Entry::new(audit::ROLE_CREATED, now)
                .role(r.id)
                .detail(detail),
        )
        .await?;
        let cond = Condition::all().add(Expr::col(a("id")).eq(r.id));
        let made = self.custom(&tx, cond).await?.into_iter().next();
        tx.commit().await.map_err(db_err)?;
        made.map(Ok)
            .ok_or_else(|| Error::Corrupt("a new role read back as none".into()))
    }

    async fn update_role(
        &self,
        actor: Actor<'_>,
        r: NewRole<'_, P>,
        now: i64,
    ) -> Result<Outcome<Role<P>>> {
        let tx = self.begin().await?;
        let cond = || Condition::all().add(Expr::col(a("id")).eq(r.id));
        let Some(before) = self.custom(&tx, cond()).await?.into_iter().next() else {
            return Ok(Err(Refused::UnknownRole));
        };
        if self.name_taken(&tx, r.name, r.id).await? {
            return Ok(Err(Refused::NameTaken));
        }
        let q = Query::update()
            .table(a(&self.t.roles))
            .value(a("name"), r.name)
            .value(a("description"), r.description)
            .value(a("permissions"), encode(r.perms))
            .value(a("updated_at"), now)
            .value(a("version"), before.version + 1)
            .cond_where(cond())
            .to_owned();
        self.exec(&tx, &q).await?;
        let added: Vec<_> = r.perms.difference(&before.perms).map(|p| p.id()).collect();
        let removed: Vec<_> = before.perms.difference(r.perms).map(|p| p.id()).collect();
        let renamed = (before.name != r.name).then_some(&before.name);
        let detail = serde_json::json!({
            "added": added, "removed": removed, "name": r.name, "name_before": renamed,
        });
        self.record(
            &tx,
            actor,
            Entry::new(audit::ROLE_CHANGED, now)
                .role(r.id)
                .detail(detail),
        )
        .await?;
        let after = self.custom(&tx, cond()).await?.into_iter().next();
        tx.commit().await.map_err(db_err)?;
        after
            .map(Ok)
            .ok_or_else(|| Error::Corrupt("a changed role read back as none".into()))
    }

    async fn delete_role(&self, actor: Actor<'_>, id: &str, now: i64) -> Result<Outcome<()>> {
        let tx = self.begin().await?;
        let cond = || Condition::all().add(Expr::col(a("id")).eq(id));
        let Some(before) = self.custom(&tx, cond()).await?.into_iter().next() else {
            return Ok(Err(Refused::UnknownRole));
        };
        // Every assignment, ended or not: one nobody swept yet still names it.
        let q = Query::select()
            .column(a("subject"))
            .from(a(&self.t.assignments))
            .and_where(Expr::col(a("role_id")).eq(id))
            .to_owned();
        let held = self.rows(&tx, &q).await?.len() as u64;
        if held > 0 {
            return Ok(Err(Refused::InUse(held)));
        }
        let q = Query::delete()
            .from_table(a(&self.t.roles))
            .cond_where(cond())
            .to_owned();
        self.exec(&tx, &q).await?;
        let detail = serde_json::json!({ "name": before.name, "permissions": ids(&before.perms) });
        self.record(
            &tx,
            actor,
            Entry::new(audit::ROLE_DELETED, now).role(id).detail(detail),
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Ok(()))
    }

    async fn give(&self, actor: Actor<'_>, g: &Give<'_>, now: i64) -> Result<Outcome<Assignment>> {
        let tx = self.begin().await?;
        let this = || Self::one(g.subject, g.role_id, g.scope);
        let before = self.assignment(&tx, this()).await?;
        let kind = match &before {
            Some(b) if b.ends_at == g.ends_at => return Ok(Ok(b.clone())),
            Some(_) => {
                let q = Query::update()
                    .table(a(&self.t.assignments))
                    .value(a("ends_at"), g.ends_at)
                    .value(a("note"), g.note)
                    .cond_where(this())
                    .to_owned();
                self.exec(&tx, &q).await?;
                audit::ASSIGNMENT_CHANGED
            }
            None => {
                let q = Query::insert()
                    .into_table(a(&self.t.assignments))
                    .columns(
                        [
                            "subject", "role_id", "scope", "given_by", "given_at", "ends_at",
                            "note",
                        ]
                        .map(a),
                    )
                    .values_panic([
                        g.subject.into(),
                        g.role_id.into(),
                        g.scope.as_str().into(),
                        actor.id().into(),
                        now.into(),
                        g.ends_at.into(),
                        g.note.into(),
                    ])
                    .to_owned();
                self.exec(&tx, &q).await?;
                audit::ASSIGNMENT_ADDED
            }
        };
        let was = before.as_ref().and_then(|b| b.ends_at);
        let detail = serde_json::json!({ "ends_at": g.ends_at, "ends_at_before": was });
        let e = Entry::new(kind, now)
            .role(g.role_id)
            .subject(g.subject, g.scope);
        self.record(&tx, actor, e.detail(detail).note(g.note))
            .await?;
        let change = Change {
            subject: g.subject,
            role_id: g.role_id,
            scope: g.scope,
            now,
        };
        self.after(&tx, change).await?;
        let after = self.assignment(&tx, this()).await?;
        tx.commit().await.map_err(db_err)?;
        after
            .map(Ok)
            .ok_or_else(|| Error::Corrupt("a given role read back as none".into()))
    }

    async fn take(
        &self,
        actor: Actor<'_>,
        g: &Give<'_>,
        protected: bool,
        now: i64,
    ) -> Result<Outcome<bool>> {
        let tx = self.begin().await?;
        let this = || Self::one(g.subject, g.role_id, g.scope);
        let Some(before) = self.assignment(&tx, this()).await? else {
            return Ok(Ok(false));
        };
        let mut cond = this();
        if protected {
            // One statement, so no other removal slips between a count and
            // the delete: it deletes only while another holder stays.
            let others = Query::select()
                .expr(Expr::val(1))
                .from(a(&self.t.assignments))
                .and_where(Expr::col(a("role_id")).eq(g.role_id))
                .and_where(Expr::col(a("scope")).eq(g.scope.as_str()))
                .and_where(Expr::col(a("subject")).ne(g.subject))
                .to_owned();
            cond = cond.add(Expr::exists(others));
        }
        let q = Query::delete()
            .from_table(a(&self.t.assignments))
            .cond_where(cond)
            .to_owned();
        if self.exec(&tx, &q).await? == 0 {
            return Ok(Err(Refused::LastHolder));
        }
        let detail = serde_json::json!({ "given_at": before.given_at });
        let e = Entry::new(audit::ASSIGNMENT_REMOVED, now)
            .role(g.role_id)
            .subject(g.subject, g.scope);
        self.record(&tx, actor, e.detail(detail).note(g.note))
            .await?;
        let change = Change {
            subject: g.subject,
            role_id: g.role_id,
            scope: g.scope,
            now,
        };
        self.after(&tx, change).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Ok(true))
    }

    async fn end_due(&self, now: i64) -> Result<usize> {
        let q = Query::select()
            .columns(
                [
                    "subject", "role_id", "scope", "given_by", "given_at", "ends_at", "note",
                ]
                .map(a),
            )
            .from(a(&self.t.assignments))
            .and_where(Expr::col(a("ends_at")).lte(now))
            .to_owned();
        let due: Vec<Assignment> = self
            .rows(&self.db, &q)
            .await?
            .iter()
            .map(Self::assignment_of)
            .collect::<Result<_>>()?;
        let mut ended = 0;
        for d in due {
            let Some(ends_at) = d.ends_at else { continue };
            let tx = self.begin().await?;
            let cond = Self::one(&d.subject, &d.role_id, &d.scope)
                .add(Expr::col(a("ends_at")).eq(ends_at));
            let q = Query::delete()
                .from_table(a(&self.t.assignments))
                .cond_where(cond)
                .to_owned();
            if self.exec(&tx, &q).await? == 0 {
                continue;
            }
            let key = format!(
                "ended:{}:{}:{}:{ends_at}",
                d.subject,
                d.role_id,
                d.scope.as_str()
            );
            let detail = serde_json::json!({ "ends_at": ends_at, "given_at": d.given_at });
            let e = Entry::new(audit::ASSIGNMENT_ENDED, now)
                .idem(key)
                .role(&d.role_id);
            self.record(
                &tx,
                Actor::System,
                e.subject(&d.subject, &d.scope).detail(detail),
            )
            .await?;
            let change = Change {
                subject: &d.subject,
                role_id: &d.role_id,
                scope: &d.scope,
                now,
            };
            self.after(&tx, change).await?;
            tx.commit().await.map_err(db_err)?;
            ended += 1;
        }
        Ok(ended)
    }

    async fn events(&self, f: &Filter) -> Result<Vec<Event>> {
        let mut q = Query::select();
        q.columns(
            [
                "id",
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
        .from(a(&self.t.events));
        for (col, v) in [
            ("subject", &f.subject),
            ("role_id", &f.role_id),
            ("kind", &f.kind),
        ] {
            if let Some(v) = v {
                q.and_where(Expr::col(a(col)).eq(v.as_str()));
            }
        }
        if let Some(b) = f.before {
            q.and_where(Expr::col(a("id")).lt(b));
        }
        q.order_by(a("id"), Order::Desc).limit(f.limit);
        let rows = self.rows(&self.db, &q).await?;
        rows.iter()
            .map(|r| {
                let s = |c: &str| r.try_get::<String>("", c).map_err(db_err);
                let o = |c: &str| r.try_get::<Option<String>>("", c).map_err(db_err);
                let detail = o("detail")?.and_then(|d| serde_json::from_str(&d).ok());
                Ok(Event {
                    id: i64::from(r.try_get::<i32>("", "id").map_err(db_err)?),
                    at: r.try_get::<i64>("", "at").map_err(db_err)?,
                    actor: s("actor")?,
                    actor_kind: s("actor_kind")?,
                    kind: s("kind")?,
                    role_id: o("role_id")?,
                    subject: o("subject")?,
                    scope: o("scope")?,
                    detail,
                    note: o("note")?,
                })
            })
            .collect()
    }

    async fn apply_move(&self, planned: &[Planned], hash: &str, now: i64) -> Result<usize> {
        let tx = self.begin().await?;
        let mut added = 0;
        for p in planned {
            let q = Query::insert()
                .into_table(a(&self.t.assignments))
                .columns(["subject", "role_id", "scope", "given_by", "given_at"].map(a))
                .values_panic([
                    p.subject.as_str().into(),
                    p.role_id.as_str().into(),
                    p.scope.as_str().into(),
                    Actor::Migration.id().into(),
                    p.given_at.into(),
                ])
                .on_conflict(
                    OnConflict::columns(["subject", "role_id", "scope"].map(a))
                        .do_nothing()
                        .to_owned(),
                )
                .to_owned();
            if self.exec(&tx, &q).await? == 0 {
                continue;
            }
            added += 1;
            let detail = serde_json::json!({ "source": p.source });
            let e = Entry::new(audit::ASSIGNMENT_ADDED, now)
                .idem(p.key())
                .role(&p.role_id);
            self.record(
                &tx,
                Actor::Migration,
                e.subject(&p.subject, &p.scope).detail(detail),
            )
            .await?;
            let change = Change {
                subject: &p.subject,
                role_id: &p.role_id,
                scope: &p.scope,
                now,
            };
            self.after(&tx, change).await?;
        }
        if added > 0 {
            let e = Entry::new(audit::MOVE_APPLIED, now).idem(format!("move:applied:{hash}"));
            let detail = serde_json::json!({ "added": added, "plan": hash });
            self.record(&tx, Actor::Migration, e.detail(detail)).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(added)
    }
}
