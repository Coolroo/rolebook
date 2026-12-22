//! **The one check**: what a subject may do in a scope, resolved once from
//! the roles it holds, and asked with [`Access::may`].
//!
//! The second factor: where the host asks for one, a session without it acts
//! with no permission at all; a [`Gate::Fresh`] change asks for a recent one.

use std::collections::BTreeMap;

use crate::permission::{PermSet, Permission};
use crate::role::Role;
use crate::scope::Scope;

/// A role the subject holds, as a page or an audit names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRole {
    pub id: String,
    pub name: String,
    pub builtin: Option<&'static str>,
    /// Where it is held.
    pub scope: Scope,
    /// Given by the host's break-glass list, not by an assignment.
    pub break_glass: bool,
}

/// What a session's second factor proves, and what the host asks of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Factor {
    /// Minutes since the session's second factor; `None` is none at all.
    pub age_minutes: Option<u32>,
    /// Whether the host asks for a second factor before any permission.
    pub required: bool,
    /// How recent a [`Gate::Fresh`] change needs it; 0 asks for none.
    pub fresh_minutes: u32,
}

impl Factor {
    /// Whether a session acts with its roles at all.
    pub fn active(&self) -> bool {
        !self.required || self.age_minutes.is_some()
    }

    /// Whether it is recent enough for a fresh change.
    pub fn fresh(&self) -> bool {
        self.fresh_minutes == 0 || self.age_minutes.is_some_and(|a| a <= self.fresh_minutes)
    }
}

/// What one subject may do in one scope, with this session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access<P: Permission> {
    pub subject: String,
    pub scope: Scope,
    pub roles: Vec<HeldRole>,
    /// What the roles hold together, whether or not the session is active.
    pub perms: PermSet<P>,
    /// Which roles gave each permission, for [`Access::explain`].
    pub sources: BTreeMap<P, Vec<String>>,
    pub factor: Factor,
}

/// Why [`Access::may`] says no.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal<P> {
    /// No role the subject holds here has it.
    Missing(P),
    /// One does, but this session has no second factor where one is asked.
    SecondFactor,
    /// One does, but this change asks for a factor from the last minutes.
    Fresh { max_age_minutes: u32 },
}

impl<P: Permission> Access<P> {
    /// Nobody: no roles, no permissions.
    pub fn none(subject: &str, scope: Scope) -> Access<P> {
        Access {
            subject: subject.into(),
            scope,
            roles: Vec::new(),
            perms: PermSet::new(),
            sources: BTreeMap::new(),
            factor: Factor::default(),
        }
    }

    /// The access these held roles give. `held` pairs each role with where
    /// it is held; `break_glass` roles come from the host's list.
    pub fn from_roles(
        subject: &str,
        scope: Scope,
        held: &[(Role<P>, Scope)],
        break_glass: &[Role<P>],
    ) -> Access<P> {
        let mut a = Access::none(subject, scope.clone());
        for (r, at) in held.iter().filter(|(_, at)| at.covers(&scope)) {
            a.add(r, at.clone(), false);
        }
        for r in break_glass {
            if !a.holds(&r.id) {
                a.add(r, Scope::global(), true);
            }
        }
        a
    }

    fn add(&mut self, r: &Role<P>, scope: Scope, break_glass: bool) {
        for p in &r.perms {
            self.perms.insert(*p);
            self.sources.entry(*p).or_default().push(r.id.clone());
        }
        let (id, name, builtin) = (r.id.clone(), r.name.clone(), r.builtin);
        self.roles.push(HeldRole {
            id,
            name,
            builtin,
            scope,
            break_glass,
        });
    }

    /// The same, as one session acts with it.
    pub fn with_factor(mut self, factor: Factor) -> Self {
        self.factor = factor;
        self
    }

    /// Whether the subject holds the role `id` here.
    pub fn holds(&self, id: &str) -> bool {
        self.roles.iter().any(|r| r.id == id)
    }

    /// Whether the subject holds any role at all.
    pub fn has_roles(&self) -> bool {
        !self.roles.is_empty()
    }

    /// **The check**: whether this session may use `p` here.
    pub fn may(&self, p: P) -> Result<(), Refusal<P>> {
        if !self.perms.contains(&p) {
            return Err(Refusal::Missing(p));
        }
        if !self.factor.active() {
            return Err(Refusal::SecondFactor);
        }
        Ok(())
    }

    /// [`Access::may`], and a second factor from the last few minutes.
    pub fn may_fresh(&self, p: P) -> Result<(), Refusal<P>> {
        self.may(p)?;
        if !self.factor.fresh() {
            let max_age_minutes = self.factor.fresh_minutes;
            return Err(Refusal::Fresh { max_age_minutes });
        }
        Ok(())
    }

    /// Every permission of the host's list, and whether this session may use
    /// it: for hiding what a screen would refuse.
    pub fn batch(&self) -> BTreeMap<P, bool> {
        P::ALL.iter().map(|p| (*p, self.may(*p).is_ok())).collect()
    }

    /// Which held roles give `p`: for audits and support.
    pub fn explain(&self, p: P) -> &[String] {
        self.sources.get(&p).map_or(&[], Vec::as_slice)
    }
}

/// What one route or action needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate<P: 'static> {
    /// The permission.
    Holds(P),
    /// The permission, with a recent second factor.
    Fresh(P),
    /// Any one of these.
    AnyOf(&'static [P]),
}

impl<P: Permission> Gate<P> {
    /// Whether `a` passes.
    pub fn check(self, a: &Access<P>) -> Result<(), Refusal<P>> {
        match self {
            Gate::Holds(p) => a.may(p),
            Gate::Fresh(p) => a.may_fresh(p),
            Gate::AnyOf(list) => {
                if list.iter().any(|p| a.may(*p).is_ok()) {
                    return Ok(());
                }
                // A held one with no factor says so, before "missing".
                if list.iter().any(|p| a.perms.contains(p)) {
                    return Err(Refusal::SecondFactor);
                }
                Err(Refusal::Missing(list.first().copied().unwrap_or(P::ALL[0])))
            }
        }
    }

    /// The permissions that open it, each alone.
    pub fn opened_by(self) -> Vec<P> {
        match self {
            Gate::Holds(p) | Gate::Fresh(p) => vec![p],
            Gate::AnyOf(list) => list.to_vec(),
        }
    }
}
