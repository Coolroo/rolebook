//! A store in memory, for tests and examples. Each write takes one lock, so
//! a change and its audit event land together, as a database transaction.

use std::sync::Mutex;

use crate::assignment::{Assignment, Give};
use crate::audit::{self, Actor, Entry, Event, Filter};
use crate::moving::Planned;
use crate::permission::{ids, Permission};
use crate::role::{Outcome, Refused, Role};
use crate::scope::Scope;
use crate::store::{NewRole, Store};
use crate::Result;

struct State<P: Permission> {
    roles: Vec<Role<P>>,
    held: Vec<Assignment>,
    events: Vec<Event>,
    keys: std::collections::HashSet<String>,
}

/// Custom roles, assignments and the audit log, in memory.
pub struct MemoryStore<P: Permission> {
    state: Mutex<State<P>>,
}

impl<P: Permission> Default for MemoryStore<P> {
    fn default() -> Self {
        let state = State {
            roles: Vec::new(),
            held: Vec::new(),
            events: Vec::new(),
            keys: Default::default(),
        };
        MemoryStore {
            state: Mutex::new(state),
        }
    }
}

impl<P: Permission> MemoryStore<P> {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State<P>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<P: Permission> State<P> {
    /// Write an event unless its key was written before.
    fn record(&mut self, actor: Actor<'_>, e: Entry) -> bool {
        let idem = e.idem.clone().unwrap_or_else(|| audit::fresh_key(e.at));
        if !self.keys.insert(idem) {
            return false;
        }
        let id = self.events.len() as i64 + 1;
        self.events.push(Event {
            id,
            at: e.at,
            actor: actor.id().into(),
            actor_kind: actor.kind().into(),
            kind: e.kind.into(),
            role_id: e.role_id,
            subject: e.subject,
            scope: e.scope,
            detail: e.detail,
            note: e.note,
        });
        true
    }
}

impl<P: Permission> Store<P> for MemoryStore<P> {
    async fn custom_roles(&self) -> Result<Vec<Role<P>>> {
        Ok(self.lock().roles.clone())
    }

    async fn custom_role(&self, id: &str) -> Result<Option<Role<P>>> {
        Ok(self.lock().roles.iter().find(|r| r.id == id).cloned())
    }

    async fn held(&self, subject: &str, now: i64) -> Result<Vec<(String, Scope)>> {
        let s = self.lock();
        let mine = s
            .held
            .iter()
            .filter(|a| a.subject == subject && a.active(now));
        Ok(mine.map(|a| (a.role_id.clone(), a.scope.clone())).collect())
    }

    async fn assignments(&self, now: i64) -> Result<Vec<Assignment>> {
        Ok(self
            .lock()
            .held
            .iter()
            .filter(|a| a.active(now))
            .cloned()
            .collect())
    }

    async fn create_role(
        &self,
        actor: Actor<'_>,
        r: NewRole<'_, P>,
        now: i64,
    ) -> Result<Outcome<Role<P>>> {
        let mut s = self.lock();
        if s.roles
            .iter()
            .any(|x| x.name.to_lowercase() == r.name.to_lowercase())
        {
            return Ok(Err(Refused::NameTaken));
        }
        let role = Role {
            id: r.id.into(),
            builtin: None,
            name: r.name.into(),
            description: r.description.into(),
            perms: r.perms.clone(),
            protected: false,
            created_by: actor.id().into(),
            created_at: now,
            updated_at: now,
            version: 1,
        };
        s.roles.push(role.clone());
        let detail = serde_json::json!({ "name": r.name, "permissions": ids(r.perms) });
        s.record(
            actor,
            Entry::new(audit::ROLE_CREATED, now)
                .role(r.id)
                .detail(detail),
        );
        Ok(Ok(role))
    }

    async fn update_role(
        &self,
        actor: Actor<'_>,
        r: NewRole<'_, P>,
        now: i64,
    ) -> Result<Outcome<Role<P>>> {
        let mut s = self.lock();
        let lower = r.name.to_lowercase();
        if s.roles
            .iter()
            .any(|x| x.id != r.id && x.name.to_lowercase() == lower)
        {
            return Ok(Err(Refused::NameTaken));
        }
        let Some(role) = s.roles.iter_mut().find(|x| x.id == r.id) else {
            return Ok(Err(Refused::UnknownRole));
        };
        let added: Vec<_> = r.perms.difference(&role.perms).map(|p| p.id()).collect();
        let removed: Vec<_> = role.perms.difference(r.perms).map(|p| p.id()).collect();
        role.name = r.name.into();
        role.description = r.description.into();
        role.perms = r.perms.clone();
        role.updated_at = now;
        role.version += 1;
        let out = role.clone();
        let detail = serde_json::json!({ "added": added, "removed": removed, "name": r.name });
        s.record(
            actor,
            Entry::new(audit::ROLE_CHANGED, now)
                .role(r.id)
                .detail(detail),
        );
        Ok(Ok(out))
    }

    async fn delete_role(&self, actor: Actor<'_>, id: &str, now: i64) -> Result<Outcome<()>> {
        let mut s = self.lock();
        let n = s.held.iter().filter(|a| a.role_id == id).count() as u64;
        if n > 0 {
            return Ok(Err(Refused::InUse(n)));
        }
        let before = s.roles.len();
        s.roles.retain(|r| r.id != id);
        if s.roles.len() == before {
            return Ok(Err(Refused::UnknownRole));
        }
        s.record(actor, Entry::new(audit::ROLE_DELETED, now).role(id));
        Ok(Ok(()))
    }

    async fn give(&self, actor: Actor<'_>, g: &Give<'_>, now: i64) -> Result<Outcome<Assignment>> {
        let mut s = self.lock();
        let same = |a: &Assignment| {
            a.subject == g.subject && a.role_id == g.role_id && a.scope == *g.scope
        };
        let kind = match s.held.iter_mut().find(|a| same(a)) {
            Some(a) if a.ends_at == g.ends_at => return Ok(Ok(a.clone())),
            Some(a) => {
                a.ends_at = g.ends_at;
                a.note = g.note.map(str::to_string);
                audit::ASSIGNMENT_CHANGED
            }
            None => {
                s.held.push(Assignment {
                    subject: g.subject.into(),
                    role_id: g.role_id.into(),
                    scope: g.scope.clone(),
                    given_by: actor.id().into(),
                    given_at: now,
                    ends_at: g.ends_at,
                    note: g.note.map(str::to_string),
                });
                audit::ASSIGNMENT_ADDED
            }
        };
        let detail = serde_json::json!({ "ends_at": g.ends_at });
        let e = Entry::new(kind, now)
            .role(g.role_id)
            .subject(g.subject, g.scope);
        s.record(actor, e.detail(detail).note(g.note));
        Ok(Ok(s
            .held
            .iter()
            .find(|a| same(a))
            .cloned()
            .expect("just written")))
    }

    async fn take(
        &self,
        actor: Actor<'_>,
        g: &Give<'_>,
        protected: bool,
        now: i64,
    ) -> Result<Outcome<bool>> {
        let mut s = self.lock();
        let same = |a: &Assignment| {
            a.subject == g.subject && a.role_id == g.role_id && a.scope == *g.scope
        };
        if !s.held.iter().any(same) {
            return Ok(Ok(false));
        }
        let others = s
            .held
            .iter()
            .filter(|a| a.role_id == g.role_id && a.scope == *g.scope)
            .count();
        if protected && others <= 1 {
            return Ok(Err(Refused::LastHolder));
        }
        s.held.retain(|a| !same(a));
        let e = Entry::new(audit::ASSIGNMENT_REMOVED, now)
            .role(g.role_id)
            .subject(g.subject, g.scope);
        s.record(actor, e.note(g.note));
        Ok(Ok(true))
    }

    async fn end_due(&self, now: i64) -> Result<usize> {
        let mut s = self.lock();
        let due: Vec<Assignment> = s.held.iter().filter(|a| !a.active(now)).cloned().collect();
        s.held.retain(|a| a.active(now));
        for a in &due {
            let key = format!(
                "ended:{}:{}:{}:{}",
                a.subject,
                a.role_id,
                a.scope.as_str(),
                a.ends_at.unwrap_or(0)
            );
            let e = Entry::new(audit::ASSIGNMENT_ENDED, now)
                .idem(key)
                .role(&a.role_id);
            s.record(Actor::System, e.subject(&a.subject, &a.scope));
        }
        Ok(due.len())
    }

    async fn events(&self, f: &Filter) -> Result<Vec<Event>> {
        let s = self.lock();
        let keep = |e: &&Event| {
            f.subject
                .as_ref()
                .is_none_or(|x| e.subject.as_ref() == Some(x))
                && f.role_id
                    .as_ref()
                    .is_none_or(|x| e.role_id.as_ref() == Some(x))
                && f.kind.as_ref().is_none_or(|x| &e.kind == x)
                && f.before.is_none_or(|b| e.id < b)
        };
        let limit = usize::try_from(f.limit).unwrap_or(usize::MAX);
        Ok(s.events
            .iter()
            .rev()
            .filter(keep)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn apply_move(&self, planned: &[Planned], hash: &str, now: i64) -> Result<usize> {
        let mut s = self.lock();
        let mut added = 0;
        for p in planned {
            let held = s
                .held
                .iter()
                .any(|a| a.subject == p.subject && a.role_id == p.role_id && a.scope == p.scope);
            if held {
                continue;
            }
            s.held.push(Assignment {
                subject: p.subject.clone(),
                role_id: p.role_id.clone(),
                scope: p.scope.clone(),
                given_by: Actor::Migration.id().into(),
                given_at: p.given_at,
                ends_at: None,
                note: None,
            });
            let detail = serde_json::json!({ "source": p.source });
            let e = Entry::new(audit::ASSIGNMENT_ADDED, now)
                .idem(p.key())
                .role(&p.role_id);
            s.record(
                Actor::Migration,
                e.subject(&p.subject, &p.scope).detail(detail),
            );
            added += 1;
        }
        if added > 0 {
            let e = Entry::new(audit::MOVE_APPLIED, now).idem(format!("move:applied:{hash}"));
            s.record(
                Actor::Migration,
                e.detail(serde_json::json!({ "added": added })),
            );
        }
        Ok(added)
    }
}
