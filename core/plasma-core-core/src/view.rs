// SPDX-License-Identifier: AGPL-3.0-only

//! The registry view the bus validates against (design D1), rebuilt from the signed entry log
//! (§9.1: the log is authoritative; the materialised state is a cache that must re-verify).
//! The §8.6 freeze is a bus-held overlay on top of the log.

use plasma_core_proto::path::Rule;
use plasma_core_proto::registry::{self, AdminSet, Body, SubjectState};
use plasma_core_proto::svc::{self, SvcTable};
use plasma_core_proto::validate::{IdentityStatus, KeyInfo, KeyKind, RegistryView};
use plasma_core_store::RegistryStore;

#[derive(Debug, Clone)]
pub struct LogView {
    pub admins: Vec<AdminSet>,
    /// The deployment auditor key set from the `admins` chain's `audit_key` entries (§6.4).
    pub audit: Option<registry::AuditKeys>,
    pub subjects: Vec<SubjectState>,
    keys: Vec<([u8; 16], KeyInfo)>,
    frozen: Vec<String>,
    /// The service records (docs/a119-contract.md §4, §6.1).
    pub records: Records,
    /// The newest `ts` of any entry in the registry, any subject (F-005 C1: an admin change
    /// must be strictly after it, so it never re-judges an entry already written).
    pub newest_ts: i64,
    /// F-215: the head entry of every chain that verified (admins, identities, and record
    /// chains whose verifier checked every signer), for the reconcile in `refresh_view`.
    pub heads: Vec<Head>,
}

/// A subject's newest registry entry, from a chain that verified (F-215 invariant R).
#[derive(Debug, Clone)]
pub struct Head {
    pub subject: String,
    pub hash: [u8; 32],
    pub entry: Vec<u8>,
    /// The entry before it, when there is one ([`crate::bus`]'s `paired_kind` reads it).
    pub prior: Option<Vec<u8>>,
}

impl Head {
    fn of(subject: &str, entries: &[Vec<u8>]) -> Option<Head> {
        let entry = entries.last()?.clone();
        Some(Head {
            subject: subject.to_string(),
            hash: registry::entry_hash(&entry),
            prior: entries.len().checked_sub(2).map(|i| entries[i].clone()),
            entry,
        })
    }
}

/// What the call path reads from the registry: the newest entry of every record chain.
#[derive(Debug, Clone, Default)]
pub struct Records {
    /// The switch record says on. Off when there is no switch record or its chain fails.
    pub on: bool,
    /// Every service with a table, switched-off ones (no tools) included.
    pub tables: Vec<(String, SvcTable)>,
    /// The live rules; retired ones are left out.
    pub rules: Vec<Rule>,
    /// The live groups and their members; retired ones are left out.
    pub groups: Vec<(String, Vec<String>)>,
    /// The spaces the admin threshold made (docs/spaces-spec.md §2 rule 8), each its newest
    /// record. A space record is never retired in v0.
    pub spaces: Vec<RecordSpace>,
    /// The valid senders of each inbox that has a list (A-107 §10.2): the inbox id, the
    /// list's version (how many entries its chain holds, so 1 is the first) and the senders
    /// as written, group names not expanded.
    pub inbox_acls: Vec<(String, u64, Vec<String>)>,
    /// The bus freeze record (A-135 section 3): `Some(true)` frozen, `Some(false)` thawed,
    /// `None` when no admin has ever written it.
    pub freeze: Option<bool>,
    /// A record chain failed verification. The bus then decides nothing on a partial set:
    /// `call` and `options` answer `store_unavailable` until the chain is repaired (§6.1).
    pub err: Option<String>,
}

/// A space made through the registry op `space`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSpace {
    /// The hash of the first entry of the subject's chain (§2 rule 8).
    pub id: [u8; 32],
    pub record: plasma_core_proto::space_record::SpaceRecord,
}

impl Records {
    pub fn space_by_name(&self, name: &str) -> Option<&RecordSpace> {
        self.spaces.iter().find(|s| s.record.name == name)
    }
    pub fn space(&self, id: &[u8; 32]) -> Option<&RecordSpace> {
        self.spaces.iter().find(|s| s.id == *id)
    }
    /// The live spaces that name role `name` in their parties.
    pub fn spaces_naming(&self, name: &str) -> Vec<&str> {
        self.spaces
            .iter()
            .filter(|s| s.record.roles().any(|r| r == name))
            .map(|s| s.record.name.as_str())
            .collect()
    }
    pub fn table(&self, service: &str) -> Option<&SvcTable> {
        self.tables.iter().find(|(s, _)| s == service).map(|(_, t)| t)
    }
    pub fn group(&self, name: &str) -> Option<&[String]> {
        self.groups.iter().find(|(g, _)| g == name).map(|(_, m)| m.as_slice())
    }
    /// The live groups `id` is a member of.
    pub fn groups_of(&self, id: &str) -> Vec<&str> {
        self.groups
            .iter()
            .filter(|(_, m)| m.iter().any(|x| x == id))
            .map(|(g, _)| g.as_str())
            .collect()
    }
    /// The live rules that name group `name`.
    pub fn rules_naming(&self, name: &str) -> Vec<&str> {
        self.rules
            .iter()
            .filter(|r| {
                r.who
                    .iter()
                    .any(|w| w.strip_prefix(svc::GROUP_SUBJECT_PREFIX) == Some(name))
            })
            .map(|r| r.id.as_str())
            .collect()
    }

    /// The inbox's list with its groups expanded to their live members, or `None` when the
    /// inbox has no list. A group no live record defines adds nobody.
    pub fn inbox_senders(&self, inbox: &str) -> Option<(u64, Vec<String>)> {
        let (_, version, senders) = self.inbox_acls.iter().find(|(i, _, _)| i == inbox)?;
        let mut out: Vec<String> = Vec::new();
        for s in senders {
            match s.strip_prefix(svc::GROUP_SUBJECT_PREFIX) {
                Some(g) => out.extend(self.group(g).unwrap_or_default().iter().cloned()),
                None => out.push(s.clone()),
            }
        }
        Some((*version, out))
    }

    fn take(&mut self, subject: &str, body: Body, first_hash: [u8; 32], entries: u64) {
        match (svc::Kind::of(subject), body) {
            (Some(svc::Kind::Inbox(i)), Body::InboxAcl(a)) => self.inbox_acls.push((i.into(), entries, a.senders)),
            (Some(svc::Kind::Space(_)), Body::Space(record)) => {
                self.spaces.push(RecordSpace { id: first_hash, record })
            }
            (Some(svc::Kind::Switch), Body::Switch { on }) => self.on = on,
            (Some(svc::Kind::Freeze), Body::Switch { on }) => self.freeze = Some(on),
            (Some(svc::Kind::Table(s)), Body::Svc(t)) => self.tables.push((s.into(), t)),
            (Some(svc::Kind::Rule(id)), Body::Rule(rb)) if !rb.retired() => self.rules.push(rb.rule(id)),
            (Some(svc::Kind::Group(g)), Body::Group(gb)) if !gb.retired() => self.groups.push((g.into(), gb.members)),
            _ => {}
        }
    }
}

/// Why a view could not be built. `Tamper` means the stored materialised state disagrees with
/// what the log says for the same chain head (§9.1 `registry_tamper`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewError {
    Store(String),
    /// An entry in the log fails verification: the chain is corrupt (also `registry_tamper`).
    Chain {
        subject: String,
        detail: String,
    },
    Tamper {
        subject: String,
    },
    NoBootstrap,
}

impl LogView {
    /// Verify the `admins` chain from the pinned bootstrap, then every identity chain; compare
    /// each subject's derived facts with the cached state for the same head and refresh it.
    pub async fn build<R: RegistryStore>(
        reg: &mut R,
        pinned_bootstrap: &[u8; 32],
        bus_id: &str,
    ) -> Result<LogView, ViewError> {
        let st = |e: plasma_core_store::StoreError| ViewError::Store(e.to_string());
        let admin_entries: Vec<Vec<u8>> = reg
            .entries(registry::SUBJECT_ADMINS)
            .await
            .map_err(st)?
            .into_iter()
            .map(|(_, b)| b)
            .collect();
        if admin_entries.is_empty() {
            return Err(ViewError::NoBootstrap);
        }
        let registry::AdminsChain { sets: admins, audit } =
            registry::verify_admins_chain_full(&admin_entries, pinned_bootstrap, bus_id).map_err(|e| {
                ViewError::Chain {
                    subject: registry::SUBJECT_ADMINS.into(),
                    detail: e.to_string(),
                }
            })?;
        let mut subjects = Vec::new();
        let mut keys = Vec::new();
        let mut frozen = Vec::new();
        let mut records = Records::default();
        let ts_of = |b: &[u8]| registry::parse_entry(b).map(|(_, e)| e.ts).ok();
        let mut newest_ts = admin_entries.iter().filter_map(|b| ts_of(b)).max().unwrap_or(i64::MIN);
        let mut heads: Vec<Head> = Head::of(registry::SUBJECT_ADMINS, &admin_entries).into_iter().collect();
        for subject in reg.subjects().await.map_err(st)? {
            if subject == registry::SUBJECT_ADMINS {
                continue;
            }
            let entries: Vec<Vec<u8>> = reg
                .entries(&subject)
                .await
                .map_err(st)?
                .into_iter()
                .map(|(_, b)| b)
                .collect();
            newest_ts = entries.iter().filter_map(|b| ts_of(b)).fold(newest_ts, i64::max);
            // A record has its own chain. One that fails does not stop the bus: mail must not
            // depend on the service records. It stops the call path, which fails closed.
            if svc::Kind::of(&subject).is_some() {
                match svc::verify_record_chain(&subject, &entries, &admins, bus_id) {
                    // the record verifier checks every signature and that by[i] names its
                    // signer, so a record head is reconciled like any other (security pin b)
                    Ok(state) => {
                        heads.extend(Head::of(&subject, &entries));
                        records.take(&subject, state.current.body, state.first_hash, entries.len() as u64)
                    }
                    Err(e) if records.err.is_none() => records.err = Some(format!("{subject}: {e}")),
                    Err(_) => {}
                }
                continue;
            }
            let state =
                registry::verify_subject_chain(&subject, &entries, &admins, bus_id).map_err(|e| ViewError::Chain {
                    subject: subject.clone(),
                    detail: e.to_string(),
                })?;
            // the materialised cache must agree with the log for the same head
            let facts = facts_bytes(&state);
            let head = state.last_hash.unwrap_or([0; 32]);
            match reg.get_state(&subject).await.map_err(st)? {
                Some((cached, derived)) if derived == head && cached != facts => {
                    return Err(ViewError::Tamper { subject });
                }
                Some((_, derived)) if derived == head => {}
                // Q3-03: the cache was derived from a head the log no longer holds, so entries
                // were removed or the chain replaced. Deleting a trailing `revoke` leaves a
                // shorter chain that still verifies; refreshing the cache from it would undo
                // the revoke. Only a log that extends the cached head refreshes it.
                Some((_, derived)) if !entries.iter().any(|b| registry::entry_hash(b) == derived) => {
                    return Err(ViewError::Tamper { subject });
                }
                _ => reg.put_state(&subject, facts, head).await.map_err(st)?,
            }
            if reg.is_frozen(&subject).await.map_err(st)? {
                frozen.push(subject.clone());
            }
            keys.extend(state.key_infos());
            heads.extend(Head::of(&subject, &entries));
            subjects.push(state);
        }
        // admin kids resolve too (for `by` checks and the console), owned by the admin id
        let current = admins.len().saturating_sub(1);
        for (n, set) in admins.iter().enumerate() {
            for (id, kid, pk) in &set.members {
                // Q3-05: a member that has left the admin set is retired from the `since` of the
                // set after the last one that holds it, so an old admin key stops authenticating
                // as that id (which a subject may also hold). A member of the current set is not.
                let last_in = admins
                    .iter()
                    .rposition(|s| s.members.iter().any(|(i, k, _)| i == id && k == kid))
                    .unwrap_or(n);
                let retired_at = (last_in < current).then(|| admins[last_in + 1].since);
                // keyed by owner too, so a kid an admin shares with another identity stays visible
                // to `key`, which then refuses it as ambiguous (§1)
                if !keys.iter().any(|(k, i)| k == kid && i.owner == *id) {
                    keys.push((
                        *kid,
                        KeyInfo {
                            owner: id.clone(),
                            kind: KeyKind::Sig,
                            alg: plasma_core_crypto::sign::ALG_EDDSA,
                            pk: *pk,
                            valid_from: set.since,
                            retired_at,
                            revoked_at: None,
                        },
                    ));
                }
            }
        }
        Ok(LogView {
            admins,
            audit,
            subjects,
            keys,
            frozen,
            records,
            newest_ts,
            heads,
        })
    }

    pub fn subject(&self, id: &str) -> Option<&SubjectState> {
        self.subjects.iter().find(|s| s.id == id)
    }

    /// Every identity that holds `kid` in the log: a subject whose chain binds it (signing or
    /// KEM, current, retired or revoked) and an admin member whose key it is, in any admin set.
    pub fn kid_holders(&self, kid: &[u8; 16]) -> Vec<&str> {
        let mut h: Vec<&str> = self
            .subjects
            .iter()
            .filter(|s| s.keys.iter().any(|k| &k.kid == kid))
            .map(|s| s.id.as_str())
            .collect();
        for set in &self.admins {
            h.extend(
                set.members
                    .iter()
                    .filter(|(_, k, _)| k == kid)
                    .map(|(id, _, _)| id.as_str()),
            );
        }
        h.sort_unstable();
        h.dedup();
        h
    }

    pub fn current_admins(&self) -> &AdminSet {
        self.admins.last().expect("build requires a bootstrap")
    }
}

/// A deterministic encoding of the facts a chain establishes, for the cache comparison.
fn facts_bytes(s: &SubjectState) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(s.id.as_bytes());
    v.push(match s.status {
        IdentityStatus::Active => 1,
        IdentityStatus::Suspended => 2,
        IdentityStatus::Frozen => 3,
        IdentityStatus::Revoked => 4,
        IdentityStatus::Unknown => 0,
    });
    for k in &s.keys {
        v.extend_from_slice(&k.kid);
        v.push(if k.kind == KeyKind::Sig { 1 } else { 2 });
        v.extend_from_slice(&k.public);
        v.extend_from_slice(&k.valid_from.to_be_bytes());
        v.extend_from_slice(&k.retired_at.unwrap_or(i64::MIN).to_be_bytes());
        v.extend_from_slice(&k.revoked_at.unwrap_or(i64::MIN).to_be_bytes());
    }
    v
}

impl RegistryView for LogView {
    /// A kid held by two identities resolves to no key (§1): the bus refuses to bind it twice,
    /// and this is the second line, so a log written around that check still cannot attribute
    /// a signature to whichever identity happens to come first.
    fn key(&self, kid: &[u8; 16]) -> Option<KeyInfo> {
        let mut found = self.keys.iter().filter(|(k, _)| k == kid).map(|(_, i)| i);
        let first = found.next()?;
        if found.any(|i| i.owner != first.owner) {
            return None;
        }
        Some(first.clone())
    }
    fn status(&self, identity: &str) -> IdentityStatus {
        if self.frozen.iter().any(|f| f == identity) {
            return IdentityStatus::Frozen;
        }
        self.subject(identity)
            .map(|s| s.status)
            .unwrap_or(IdentityStatus::Unknown)
    }
}

/// The write order [`bootstrap_order`] returns: each entry's hash paired with its bytes.
pub type BootstrapWrites = Vec<([u8; 32], Vec<u8>)>;

/// Q3-08: the deployment's `bootstrap_entries`, checked before any of them is written. Every entry
/// parses, the `admins` chain verifies from the pinned bootstrap, and every other subject's chain
/// verifies against those admin sets, as [`LogView::build`] will check them. The result is the
/// write order, each entry with its hash: every other subject first, in the given order, and
/// `admins` last. The registry has no transaction, so a start that stops part way leaves `admins`
/// empty, and the next start writes the rest, skipping what is already there.
pub fn bootstrap_order(
    entries: &[Vec<u8>],
    pinned_bootstrap: &[u8; 32],
    bus_id: &str,
) -> Result<BootstrapWrites, String> {
    if entries.is_empty() {
        return Ok(vec![]);
    }
    let mut by_subject: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
    for bytes in entries {
        let (_, e) = registry::parse_entry(bytes).map_err(|e| format!("bootstrap entry: {e}"))?;
        match by_subject.iter().position(|(s, _)| *s == e.subject) {
            Some(i) => by_subject[i].1.push(bytes.clone()),
            None => by_subject.push((e.subject, vec![bytes.clone()])),
        }
    }
    let is_admins = |s: &String| s == registry::SUBJECT_ADMINS;
    let admin_entries = by_subject
        .iter()
        .find(|(s, _)| is_admins(s))
        .map(|(_, l)| l.clone())
        .unwrap_or_default();
    let admins = registry::verify_admins_chain(&admin_entries, pinned_bootstrap, bus_id)
        .map_err(|e| format!("bootstrap {}: {e}", registry::SUBJECT_ADMINS))?;
    for (subject, list) in by_subject.iter().filter(|(s, _)| !is_admins(s)) {
        let checked = if svc::Kind::of(subject).is_some() {
            svc::verify_record_chain(subject, list, &admins, bus_id).map(|_| ())
        } else {
            registry::verify_subject_chain(subject, list, &admins, bus_id).map(|_| ())
        };
        checked.map_err(|e| format!("bootstrap {subject}: {e}"))?;
    }
    // stable: the given order within each group, `admins` last
    by_subject.sort_by_key(|(s, _)| is_admins(s));
    Ok(by_subject
        .into_iter()
        .flat_map(|(_, l)| l)
        .map(|b| (registry::entry_hash(&b), b))
        .collect())
}

/// The `entry_hash` of each bootstrap entry, in order: the reconcile's exempt set (F-215 D2).
pub fn entry_hashes(entries: &[Vec<u8>]) -> Vec<[u8; 32]> {
    entries.iter().map(|b| registry::entry_hash(b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{self, Id};

    const BUS: &str = "testbus";
    const T0: i64 = 1_800_000_000;

    /// The in-memory stores answer at once, so one poll loop is enough.
    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
            std::thread::yield_now();
        }
    }

    fn pin(adm: &testkit::Admins) -> [u8; 32] {
        registry::entry_hash(&adm.bootstrap)
    }

    /// Append an admin `revoke` to `id`'s chain, after its enrol entry.
    async fn revoke<R: RegistryStore>(reg: &mut R, adm: &testkit::Admins, id: &Id) {
        let enrol = reg.entries(id.name).await.unwrap()[0].0;
        let e = testkit::admin_entry(
            BUS,
            adm,
            id.name,
            Body::Revoke { reason: "gone".into() },
            enrol,
            T0 + 10,
        );
        reg.append_entry(id.name, registry::entry_hash(&e), e, Some(enrol))
            .await
            .unwrap();
    }

    /// Q3-03: a log whose trailing `revoke` was deleted is a shorter chain that verifies, and
    /// the cache derived from the revoke is then the only witness. The view refuses it as
    /// tamper instead of refreshing the cache back to active.
    #[test]
    fn a_truncated_chain_is_tamper_not_a_cache_refresh() {
        block_on(async {
            let adm = testkit::admins(BUS, T0);
            let alice = testkit::ident("alice", 1);
            let mut full = testkit::bus_with(BUS, &adm, &[&alice], T0, T0).await;
            revoke(&mut full.registry, &adm, &alice).await;
            let v = LogView::build(&mut full.registry, &pin(&adm), BUS).await.unwrap();
            assert_eq!(v.status("alice"), IdentityStatus::Revoked);
            let cached = full.registry.get_state("alice").await.unwrap().unwrap();

            // the same log without its last entry, carrying the cache the full log left
            let mut cut = testkit::bus_with(BUS, &adm, &[&alice], T0, T0).await;
            cut.registry.put_state("alice", cached.0, cached.1).await.unwrap();
            let r = LogView::build(&mut cut.registry, &pin(&adm), BUS).await;
            assert_eq!(
                r.err(),
                Some(ViewError::Tamper {
                    subject: "alice".into()
                })
            );
        });
    }

    /// Q3-03 control: a log that extends the cached head refreshes the cache.
    #[test]
    fn an_extended_chain_refreshes_the_cache() {
        block_on(async {
            let adm = testkit::admins(BUS, T0);
            let alice = testkit::ident("alice", 1);
            let mut b = testkit::bus_with(BUS, &adm, &[&alice], T0, T0).await;
            let v = LogView::build(&mut b.registry, &pin(&adm), BUS).await.unwrap();
            assert_eq!(v.status("alice"), IdentityStatus::Active);
            revoke(&mut b.registry, &adm, &alice).await;
            let v = LogView::build(&mut b.registry, &pin(&adm), BUS).await.unwrap();
            assert_eq!(v.status("alice"), IdentityStatus::Revoked);
            let head = b.registry.entries("alice").await.unwrap().last().unwrap().0;
            assert_eq!(b.registry.get_state("alice").await.unwrap().unwrap().1, head);
        });
    }

    /// Q3-11 (view half): a KEM key carries no proof that its binder holds the secret, only
    /// the subject's signature over its kid, so two identities can bind one X-Wing key (here
    /// by enrolling straight into the log, as a race past the bus's check would). The defence
    /// until a KEM proof of possession lands (proto and spec) is that `kid_holders` sees KEM
    /// kids too: it is what the bus's write-time `bad_key` refusal reads, so a further bind of
    /// either kid is refused. The view never resolves a KEM kid through `key` at all.
    #[test]
    fn kid_holders_sees_a_kem_key_bound_by_two_identities() {
        block_on(async {
            let adm = testkit::admins(BUS, T0);
            let alice = testkit::ident_from("alice", [1; 32], [7; 32]);
            let mallory = testkit::ident_from("mallory", [2; 32], [7; 32]);
            assert_eq!(alice.kem_cose, mallory.kem_cose);
            let mut b = testkit::bus_with(BUS, &adm, &[&alice, &mallory], T0, T0).await;
            let v = LogView::build(&mut b.registry, &pin(&adm), BUS).await.unwrap();
            let kem = registry::kid_of(&alice.kem_cose);
            assert_eq!(v.kid_holders(&kem), ["alice", "mallory"]);
            assert!(v.key(&kem).is_none(), "a KEM kid is never a signing key");
            assert!(v.key(&alice.kid).is_some(), "the signing keys are unaffected");
        });
    }

    /// Q3-08: bootstrap entries are verified before any is written, and `admins` is written
    /// last, so a start that stops part way is finished by the next one.
    #[test]
    fn bootstrap_entries_are_verified_first_and_admins_is_written_last() {
        let adm = testkit::admins(BUS, T0);
        let alice = testkit::ident("alice", 1);
        let enrol = testkit::enrol_entry(BUS, &adm, &alice, T0);
        let given = vec![adm.bootstrap.clone(), enrol.clone()];
        let order = bootstrap_order(&given, &pin(&adm), BUS).unwrap();
        let hashes: Vec<[u8; 32]> = order.iter().map(|(h, _)| *h).collect();
        assert_eq!(
            hashes,
            [registry::entry_hash(&enrol), pin(&adm)],
            "alice first, admins last"
        );
        assert_eq!(order[1].1, adm.bootstrap);
        assert_eq!(bootstrap_order(&[], &pin(&adm), BUS), Ok(vec![]));
        // a bad signature on any entry refuses the whole set
        let mut forged = enrol.clone();
        *forged.last_mut().unwrap() ^= 1;
        let err = bootstrap_order(&[adm.bootstrap.clone(), forged], &pin(&adm), BUS).unwrap_err();
        assert!(err.contains("alice"), "{err}");
        // an admins entry that is not the pinned one refuses the whole set
        assert!(bootstrap_order(&given, &[0; 32], BUS).is_err());
        // an identity with no admins entry to check it against is refused
        assert!(bootstrap_order(&[enrol], &pin(&adm), BUS).is_err());
    }

    /// Q3-05: an admin rotated out of the admin set keeps its kid in the view, retired from the
    /// next set's `since`, so it no longer authenticates as that id; a member that stays is not.
    #[test]
    fn an_admin_rotated_out_is_retired_from_the_next_set() {
        block_on(async {
            let adm = testkit::admins(BUS, T0);
            let alice = testkit::ident("alice", 1);
            let a2 = testkit::ident("admin2", 0xa3);
            let mut b = testkit::bus_with(BUS, &adm, &[&alice], T0, T0).await;
            let members = [&adm.a1, &a2]
                .iter()
                .map(|m| registry::Admin {
                    id: m.name.into(),
                    sig_key: m.sig_cose.clone(),
                })
                .collect();
            let rotated = T0 + 20;
            let e = testkit::admin_entry(
                BUS,
                &adm,
                registry::SUBJECT_ADMINS,
                Body::Admins {
                    t: 2,
                    members,
                    roster: None,
                },
                pin(&adm),
                rotated,
            );
            b.registry
                .append_entry(registry::SUBJECT_ADMINS, registry::entry_hash(&e), e, Some(pin(&adm)))
                .await
                .unwrap();
            let v = LogView::build(&mut b.registry, &pin(&adm), BUS).await.unwrap();
            let gone = v.key(&adm.a0.kid).expect("the old admin kid still resolves");
            assert_eq!(gone.owner, "admin0");
            assert_eq!(gone.retired_at, Some(rotated), "retired when the set changed");
            assert_eq!(v.key(&adm.a1.kid).unwrap().retired_at, None, "still an admin");
            assert_eq!(v.key(&a2.kid).unwrap().retired_at, None, "the new admin");
        });
    }
}
