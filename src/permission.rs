//! The host's permissions: a closed list with stable string ids.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::Hash;

use crate::{Error, Result};

/// One thing a role may allow. The host declares the list, usually as an
/// enum; the id is what storage keeps, so never rename one once shipped.
///
/// `examples/host.rs` declares one in full.
pub trait Permission: Copy + Ord + Eq + Hash + Debug + Send + Sync + 'static {
    /// Every permission, in the order a screen lists them.
    const ALL: &'static [Self];

    /// The stable id: what storage keeps and the wire carries.
    fn id(self) -> &'static str;

    /// A stored or submitted id. **Unknown text is an error**, never dropped:
    /// a role read with less than it holds is a decision made by a typo.
    fn parse(id: &str) -> Result<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.id() == id)
            .ok_or_else(|| Error::UnknownPermission(id.to_string()))
    }
}

/// A set of permissions, ordered so it always encodes the same way.
pub type PermSet<P> = BTreeSet<P>;

/// The storage spelling of a set: ids in order, comma-joined.
pub fn encode<P: Permission>(perms: &PermSet<P>) -> String {
    perms.iter().map(|p| p.id()).collect::<Vec<_>>().join(",")
}

/// A stored set read back; an unknown id is an error.
pub fn decode<P: Permission>(text: &str) -> Result<PermSet<P>> {
    text.split(',')
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .map(P::parse)
        .collect()
}

/// The ids of a set, for an audit event's detail.
pub fn ids<P: Permission>(perms: &PermSet<P>) -> Vec<&'static str> {
    perms.iter().map(|p| p.id()).collect()
}
