// SPDX-License-Identifier: AGPL-3.0-only

//! A-135 cell 2 on the send path: the role check behind cell 1's [`RoleCheck`] trait.
//!
//! This file only carries values across. The rules are in `plasma_core_proto::ask_roles` and the
//! record keys in `plasma_core_proto::ask_records`; both are pure and tested there.

use crate::hooks::{BeforeCtx, MAX_ROLE_KEYS, RoleCheck, RoleRecord as Stored, Unavailable, Verdict};
use crate::view::Records;
use plasma_core_proto::ask_records::{self, Place};
use plasma_core_proto::ask_roles::{self, Ctx, Reason};

const _: () = assert!(ask_records::MAX_KEYS == MAX_ROLE_KEYS);

/// The role check for one message: the signed role record of its ask, read from the live
/// groups before the chain runs. `None` is no record, and default deny.
pub struct AskRoles {
    roles: Option<ask_roles::RoleRecord>,
}

impl AskRoles {
    /// Read the role record of the message's item (its ask and cell) from the registry view
    /// the bus already holds: the cell's own role groups first, the ask's for the rest.
    pub fn new(ask: Option<&str>, cell: Option<&str>, records: &Records) -> AskRoles {
        let place = Place { ask, cell, round: None };
        AskRoles::with(ask_records::role_record_at(&place, |g| records.group(g)))
    }

    /// Whether the record read names `who` for `role`.
    #[cfg(test)]
    pub(crate) fn holds(&self, who: &str, role: ask_roles::Role) -> bool {
        self.roles.as_ref().is_some_and(|r| r.holds(who, role))
    }

    pub fn with(roles: Option<ask_roles::RoleRecord>) -> AskRoles {
        AskRoles { roles }
    }
}

fn parts<'a>(c: &BeforeCtx<'a>) -> (Ctx<'a>, Place<'a>) {
    (
        Ctx {
            sender: c.snd,
            is_work: c.is_work(),
            work_type: c.work_type,
            commit: c.commit,
        },
        Place {
            ask: c.ask,
            cell: c.cell,
            round: c.round,
        },
    )
}

impl RoleCheck for AskRoles {
    fn wants(&self, c: &BeforeCtx<'_>) -> Vec<String> {
        let (ctx, place) = parts(c);
        ask_records::wants(&ctx, &place)
    }

    fn role_allowed(&self, c: &BeforeCtx<'_>, have: &[Stored]) -> Result<Verdict, Unavailable> {
        let (ctx, place) = parts(c);
        match ask_records::judge(&ctx, &place, self.roles.as_ref(), Some(have)) {
            Ok(()) => Ok(Verdict::Allow),
            Err(Reason::CheckUnavailable) => Err(Unavailable),
            Err(r) => Ok(Verdict::Deny(r.code())),
        }
    }

    fn accepted(&self, c: &BeforeCtx<'_>, _: &[Stored]) -> Vec<(String, Vec<u8>)> {
        let (ctx, place) = parts(c);
        ask_records::writes(&ctx, &place)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::BeforeCtx;
    use plasma_core_proto::Kind;
    use plasma_core_proto::ask_roles::{Role, RoleRecord};
    use std::collections::{BTreeMap, BTreeSet};

    const C1: &str = "1111111111111111111111111111111111111111";

    fn roles() -> AskRoles {
        let one = |w: &str| BTreeSet::from([w.to_string()]);
        AskRoles::with(Some(RoleRecord {
            roles: BTreeMap::from([(Role::Build, one("alice")), (Role::Verdict, one("bob"))]),
        }))
    }

    fn work<'a>(snd: &'a str, typ: &'a str) -> BeforeCtx<'a> {
        BeforeCtx {
            snd,
            channel: "inbox:bob".into(),
            kind: Kind::Request,
            ts: 0,
            ask: Some("A-135"),
            deadline: Some(3600),
            reply_to: Some("alice"),
            due: None,
            work_type: Some(typ),
            commit: Some(C1),
            round: Some("1"),
            how: None,
            n: None,
            cell: Some("2"),
            result: None,
            msg_id: [7; 32],
            now: 0,
            frozen: false,
            pinned: false,
            usage: [None; 5],
        }
    }

    fn have(r: &AskRoles, c: &BeforeCtx<'_>, stored: &[(&str, &str)]) -> Vec<Stored> {
        r.wants(c)
            .into_iter()
            .map(|k| {
                let v = stored.iter().find(|s| s.0 == k).map(|s| s.1.as_bytes().to_vec());
                (k, v)
            })
            .collect()
    }

    #[test]
    fn allows_the_role_holder_and_names_the_records_to_write() {
        let (r, c) = (roles(), work("alice", "build"));
        let h = have(&r, &c, &[]);
        assert!(h.len() <= MAX_ROLE_KEYS);
        assert_eq!(r.role_allowed(&c, &h), Ok(Verdict::Allow));
        assert_eq!(
            r.accepted(&c, &h),
            vec![("a-135/2/b/1".to_string(), C1.as_bytes().to_vec())]
        );
    }

    #[test]
    fn denies_with_the_contract_reason_code() {
        let r = roles();
        let c = work("bob", "build");
        assert_eq!(
            r.role_allowed(&c, &have(&r, &c, &[])),
            Ok(Verdict::Deny("not_role_for_ask"))
        );
        // a verdict on a commit that is not the round's build
        let c = work("bob", "approve");
        let other = "2222222222222222222222222222222222222222";
        assert_eq!(
            r.role_allowed(&c, &have(&r, &c, &[("a-135/2/b/1", other)])),
            Ok(Verdict::Deny("stale_commit_verdict"))
        );
        // no role record at all: default deny
        let none = AskRoles::with(None);
        let c = work("alice", "build");
        assert_eq!(
            none.role_allowed(&c, &have(&none, &c, &[])),
            Ok(Verdict::Deny("no_role_record"))
        );
    }

    #[test]
    fn a_record_that_was_not_read_is_unavailable_not_allowed() {
        let (r, c) = (roles(), work("alice", "build"));
        assert!(!r.wants(&c).is_empty());
        assert_eq!(r.role_allowed(&c, &[]), Err(Unavailable));
    }
}
