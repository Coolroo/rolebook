//! A one-time data move: give a list of assignments, proving first that
//! nobody loses access. A host moving from its own admin flags to roles
//! plans with [`plan`], checks with [`check`], and applies with [`apply`].
//!
//! Access is compared as the host names it: a set of words per subject
//! (routes, abilities), worked out by a `reach` function the host passes.

use std::collections::{BTreeMap, BTreeSet};

use crate::access::Access;
use crate::book::Rolebook;
use crate::permission::Permission;
use crate::role::Role;
use crate::scope::Scope;
use crate::store::Store;
use crate::{Error, Result};

/// One assignment the move gives.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Planned {
    pub subject: String,
    pub role_id: String,
    pub scope: Scope,
    pub given_at: i64,
    /// Where it came from, for the audit event.
    pub source: String,
}

impl Planned {
    /// Its event key: a second run adds nothing.
    pub fn key(&self) -> String {
        format!(
            "move:{}:{}:{}",
            self.subject,
            self.role_id,
            self.scope.as_str()
        )
    }
}

/// What one subject reaches, in the host's words.
pub type Reach = BTreeSet<String>;

/// One subject's line of the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub subject: String,
    /// Role ids held before and after.
    pub roles_before: Vec<String>,
    pub roles_after: Vec<String>,
    pub lost: Vec<String>,
    pub gained: Vec<String>,
    pub reach_after: Reach,
}

/// A move worked out and not yet written.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// What still has to be given: planned roles not held yet.
    pub planned: Vec<Planned>,
    pub lines: Vec<Line>,
    /// Names the planned roles and the gains, never the time: a dry run and
    /// the apply after it agree.
    pub hash: String,
}

impl Plan {
    /// How many words would be lost, over every subject.
    pub fn lost(&self) -> usize {
        self.lines.iter().map(|l| l.lost.len()).sum()
    }

    /// How many words would be gained.
    pub fn gained(&self) -> usize {
        self.lines.iter().map(|l| l.gained.len()).sum()
    }
}

/// Work a move out. `before` is what each subject reaches today, in the
/// host's words; `reach` says what an access reaches after.
pub async fn plan<P: Permission, S: Store<P>>(
    book: &Rolebook<P>,
    store: &S,
    wanted: &[Planned],
    before: &BTreeMap<String, Reach>,
    reach: impl Fn(&Access<P>) -> Reach,
    now: i64,
) -> Result<Plan> {
    let mut subjects: BTreeSet<&str> = before.keys().map(String::as_str).collect();
    subjects.extend(wanted.iter().map(|p| p.subject.as_str()));
    let mut planned = Vec::new();
    let mut lines = Vec::new();
    for subject in subjects {
        let had = book.held(store, subject, now).await?;
        let mut after = had.clone();
        for p in wanted.iter().filter(|p| p.subject == subject) {
            if had
                .iter()
                .any(|(r, at)| r.id == p.role_id && *at == p.scope)
            {
                continue;
            }
            let role = book.role(store, &p.role_id).await?;
            let role = role.ok_or_else(|| Error::Corrupt(format!("no role {}", p.role_id)))?;
            after.push((role, p.scope.clone()));
            planned.push(p.clone());
        }
        let reach_after = reach(&book.access_of(subject, Scope::global(), &after));
        let old = before.get(subject).cloned().unwrap_or_default();
        let ids = |rs: &[(Role<P>, Scope)]| rs.iter().map(|(r, _)| r.id.clone()).collect();
        lines.push(Line {
            subject: subject.to_string(),
            roles_before: ids(&had),
            roles_after: ids(&after),
            lost: old.difference(&reach_after).cloned().collect(),
            gained: reach_after.difference(&old).cloned().collect(),
            reach_after,
        });
    }
    planned.sort();
    let hash = hash_of(&planned, &lines);
    Ok(Plan {
        planned,
        lines,
        hash,
    })
}

fn hash_of(planned: &[Planned], lines: &[Line]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in planned {
        h.update(format!(
            "{} {} {} {}\n",
            p.subject,
            p.role_id,
            p.scope.as_str(),
            p.source
        ));
    }
    for l in lines {
        for g in &l.gained {
            h.update(format!("{} +{g}\n", l.subject));
        }
    }
    h.finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Why a move may not be applied.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MoveRefused {
    /// Some subject would lose this many words.
    #[error("{0} accesses would be lost")]
    Loses(usize),
    /// Gains need their hash accepted: the dry run printed it.
    #[error("{count} accesses would be gained; accept hash {hash} to apply them")]
    Gains { count: usize, hash: String },
}

/// Whether `plan` may be applied. A loss always refuses; gains apply only
/// when `accepted` is the plan's hash. Nothing left to give always passes.
pub fn check(plan: &Plan, accepted: Option<&str>) -> std::result::Result<(), MoveRefused> {
    if plan.lost() > 0 {
        return Err(MoveRefused::Loses(plan.lost()));
    }
    let ok = plan.planned.is_empty() || plan.gained() == 0 || accepted == Some(plan.hash.as_str());
    if !ok {
        let (count, hash) = (plan.gained(), plan.hash.clone());
        return Err(MoveRefused::Gains { count, hash });
    }
    Ok(())
}

/// Write the plan in one transaction, then read back: nothing left to
/// give, and each subject reaching what the plan said. Answers how many.
pub async fn apply<P: Permission, S: Store<P>>(
    book: &Rolebook<P>,
    store: &S,
    plan: &Plan,
    reach: impl Fn(&Access<P>) -> Reach,
    now: i64,
) -> Result<usize> {
    let added = store.apply_move(&plan.planned, &plan.hash, now).await?;
    for l in &plan.lines {
        let held = book.held(store, &l.subject, now).await?;
        let reached = reach(&book.access_of(&l.subject, Scope::global(), &held));
        if reached != l.reach_after {
            let s = &l.subject;
            return Err(Error::Corrupt(format!(
                "after the move, {s} reaches other than planned"
            )));
        }
    }
    Ok(added)
}
