//! The host's setup: its built-in roles, break-glass identities, the second
//! factor it asks for and who may give what. Every change goes through here,
//! so the rules apply before the store writes.

use std::sync::Arc;

use crate::access::{Access, Factor};
use crate::assignment::{Assignment, Give};
use crate::audit::Actor;
use crate::permission::Permission;
use crate::policy::{AtOrBelow, GivePolicy};
use crate::role::{BuiltinRole, Outcome, Refused, Role, RoleFields};
use crate::scope::Scope;
use crate::store::{NewRole, Store};
use crate::Result;

/// Roles and permissions for one host.
#[derive(Clone)]
pub struct Rolebook<P: Permission> {
    builtins: &'static [BuiltinRole<P>],
    break_glass: Vec<(String, &'static str)>,
    factor_required: bool,
    fresh_minutes: u32,
    policy: Arc<dyn GivePolicy<P>>,
}

impl<P: Permission> Rolebook<P> {
    /// A rolebook with these built-in roles, no break-glass list, no second
    /// factor asked, and the [`AtOrBelow`] policy.
    pub fn new(builtins: &'static [BuiltinRole<P>]) -> Self {
        Rolebook {
            builtins,
            break_glass: Vec::new(),
            factor_required: false,
            fresh_minutes: 0,
            policy: Arc::new(AtOrBelow),
        }
    }

    /// `subject` always holds the built-in role `role_id`, whatever the
    /// store says: the way back in when the data is lost or wrong.
    pub fn break_glass(mut self, subject: &str, role_id: &'static str) -> Self {
        if !subject.is_empty() {
            self.break_glass.push((subject.to_string(), role_id));
        }
        self
    }

    /// Ask for a second factor before any permission (`required`), and one
    /// from the last `fresh_minutes` for a fresh change (0: none).
    pub fn second_factor(mut self, required: bool, fresh_minutes: u32) -> Self {
        self.factor_required = required;
        self.fresh_minutes = fresh_minutes;
        self
    }

    /// Who may give, take and define which role.
    pub fn policy(mut self, policy: impl GivePolicy<P> + 'static) -> Self {
        self.policy = Arc::new(policy);
        self
    }

    /// The host's built-in roles.
    pub fn builtins(&self) -> &'static [BuiltinRole<P>] {
        self.builtins
    }

    /// The built-in role `id`.
    pub fn builtin(&self, id: &str) -> Option<Role<P>> {
        self.builtins
            .iter()
            .find(|b| b.id == id)
            .map(Role::from_builtin)
    }

    /// Whether `subject` is on the break-glass list.
    pub fn is_break_glass(&self, subject: &str) -> bool {
        self.break_glass.iter().any(|(s, _)| s == subject)
    }

    /// The factor rule for a session whose factor is `age_minutes` old.
    pub fn factor(&self, age_minutes: Option<u32>) -> Factor {
        Factor {
            age_minutes,
            required: self.factor_required,
            fresh_minutes: self.fresh_minutes,
        }
    }

    /// Every role: built-in first, in the host's order, then custom by name.
    pub async fn roles<S: Store<P>>(&self, store: &S) -> Result<Vec<Role<P>>> {
        let mut out: Vec<Role<P>> = self.builtins.iter().map(Role::from_builtin).collect();
        let mut custom = store.custom_roles().await?;
        custom.sort_by_key(|r| r.name.to_lowercase());
        out.extend(custom);
        Ok(out)
    }

    /// One role, built-in or custom.
    pub async fn role<S: Store<P>>(&self, store: &S, id: &str) -> Result<Option<Role<P>>> {
        match self.builtin(id) {
            Some(r) => Ok(Some(r)),
            None => store.custom_role(id).await,
        }
    }

    /// The access these held roles give `subject` in `scope`, with the
    /// break-glass list, before any session.
    pub fn access_of(&self, subject: &str, scope: Scope, held: &[(Role<P>, Scope)]) -> Access<P> {
        let glass: Vec<Role<P>> = self
            .break_glass
            .iter()
            .filter(|(s, _)| s == subject)
            .filter_map(|(_, id)| self.builtin(id))
            .collect();
        Access::from_roles(subject, scope, held, &glass)
    }

    /// The roles `subject` holds now, read from the store.
    pub async fn held<S: Store<P>>(
        &self,
        store: &S,
        subject: &str,
        now: i64,
    ) -> Result<Vec<(Role<P>, Scope)>> {
        let ids = store.held(subject, now).await?;
        let mut out = Vec::new();
        let customs = if ids.iter().any(|(id, _)| self.builtin(id).is_none()) {
            store.custom_roles().await?
        } else {
            Vec::new()
        };
        for (id, scope) in ids {
            let role = self
                .builtin(&id)
                .or_else(|| customs.iter().find(|r| r.id == id).cloned());
            out.extend(role.map(|r| (r, scope)));
        }
        Ok(out)
    }

    /// **What `subject` may do in `scope` with this session**: one read,
    /// then [`Access::may`] for each check.
    pub async fn access<S: Store<P>>(
        &self,
        store: &S,
        subject: &str,
        scope: Scope,
        factor_age: Option<u32>,
        now: i64,
    ) -> Result<Access<P>> {
        let held = self.held(store, subject, now).await?;
        Ok(self
            .access_of(subject, scope, &held)
            .with_factor(self.factor(factor_age)))
    }

    async fn known<S: Store<P>>(&self, store: &S, id: &str) -> Result<Outcome<Role<P>>> {
        Ok(self.role(store, id).await?.ok_or(Refused::UnknownRole))
    }

    /// Give a role, by the policy: `giver` must be allowed to give it.
    pub async fn give<S: Store<P>>(
        &self,
        store: &S,
        giver: &Access<P>,
        give: &Give<'_>,
        now: i64,
    ) -> Result<Outcome<Assignment>> {
        let role = match self.known(store, give.role_id).await? {
            Ok(r) => r,
            Err(r) => return Ok(Err(r)),
        };
        if !self.policy.may_give(giver, &role) {
            return Ok(Err(Refused::NotAllowed));
        }
        if let Err(r) = give.checked(&role, now) {
            return Ok(Err(r));
        }
        store.give(Actor::Subject(&giver.subject), give, now).await
    }

    /// Take a role away, by the policy. The last holder of a protected role
    /// stays. `Ok(false)`: it was not held.
    pub async fn take<S: Store<P>>(
        &self,
        store: &S,
        giver: &Access<P>,
        give: &Give<'_>,
        now: i64,
    ) -> Result<Outcome<bool>> {
        let role = match self.known(store, give.role_id).await? {
            Ok(r) => r,
            Err(r) => return Ok(Err(r)),
        };
        if !self.policy.may_give(giver, &role) {
            return Ok(Err(Refused::NotAllowed));
        }
        let actor = Actor::Subject(&giver.subject);
        store.take(actor, give, role.protected, now).await
    }

    /// Make a custom role, by the policy.
    pub async fn create_role<S: Store<P>>(
        &self,
        store: &S,
        giver: &Access<P>,
        fields: &RoleFields<P>,
        now: i64,
    ) -> Result<Outcome<Role<P>>> {
        let (name, description) = match self.fields_ok(giver, fields) {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        let id = format!("r_{}", &crate::audit::fresh_key(now)[3..]);
        let new = NewRole {
            id: &id,
            name: &name,
            description: &description,
            perms: &fields.perms,
        };
        store
            .create_role(Actor::Subject(&giver.subject), new, now)
            .await
    }

    /// Change a custom role, by the policy, before and after.
    pub async fn update_role<S: Store<P>>(
        &self,
        store: &S,
        giver: &Access<P>,
        id: &str,
        fields: &RoleFields<P>,
        now: i64,
    ) -> Result<Outcome<Role<P>>> {
        let before = match self.known(store, id).await? {
            Ok(r) if r.builtin.is_some() => return Ok(Err(Refused::Builtin)),
            Ok(r) => r,
            Err(r) => return Ok(Err(r)),
        };
        if !self.policy.may_give(giver, &before) {
            return Ok(Err(Refused::NotAllowed));
        }
        let (name, description) = match self.fields_ok(giver, fields) {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        let new = NewRole {
            id,
            name: &name,
            description: &description,
            perms: &fields.perms,
        };
        store
            .update_role(Actor::Subject(&giver.subject), new, now)
            .await
    }

    /// Delete a custom role nobody holds, by the policy.
    pub async fn delete_role<S: Store<P>>(
        &self,
        store: &S,
        giver: &Access<P>,
        id: &str,
        now: i64,
    ) -> Result<Outcome<()>> {
        match self.known(store, id).await? {
            Ok(r) if r.builtin.is_some() => Ok(Err(Refused::Builtin)),
            Ok(r) if !self.policy.may_give(giver, &r) => Ok(Err(Refused::NotAllowed)),
            Ok(_) => {
                store
                    .delete_role(Actor::Subject(&giver.subject), id, now)
                    .await
            }
            Err(r) => Ok(Err(r)),
        }
    }

    /// A role's fields by the rules: within limits, a name no built-in role
    /// has, and permissions the policy lets this giver define.
    fn fields_ok(&self, giver: &Access<P>, f: &RoleFields<P>) -> Outcome<(String, String)> {
        let (name, description) = f.checked()?;
        let lower = name.to_lowercase();
        if self.builtins.iter().any(|b| b.name.to_lowercase() == lower) {
            return Err(Refused::NameTaken);
        }
        if !self.policy.may_define(giver, &f.perms) {
            return Err(Refused::NotAllowed);
        }
        Ok((name, description))
    }
}
