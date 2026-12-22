//! Who may give which role: a policy the host sets. The default is
//! [`AtOrBelow`]: a giver gives only roles whose permissions they hold.

use crate::access::Access;
use crate::permission::{PermSet, Permission};
use crate::role::Role;

/// Decides who may give, take and define roles. Route-level permissions
/// (who may give roles at all) are the host's gates; this is per role.
pub trait GivePolicy<P: Permission>: Send + Sync {
    /// Whether `giver` may give or take `role`.
    fn may_give(&self, giver: &Access<P>, role: &Role<P>) -> bool;

    /// Whether `giver` may make or change a custom role to hold `perms`.
    fn may_define(&self, giver: &Access<P>, perms: &PermSet<P>) -> bool;
}

/// The default: a giver gives, takes and defines only roles at or below
/// what they hold themselves.
#[derive(Clone, Copy, Debug, Default)]
pub struct AtOrBelow;

impl<P: Permission> GivePolicy<P> for AtOrBelow {
    fn may_give(&self, giver: &Access<P>, role: &Role<P>) -> bool {
        role.perms.is_subset(&giver.perms)
    }

    fn may_define(&self, giver: &Access<P>, perms: &PermSet<P>) -> bool {
        perms.is_subset(&giver.perms)
    }
}
