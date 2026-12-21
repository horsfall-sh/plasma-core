// SPDX-License-Identifier: AGPL-3.0-only

//! The conformance harness. A backend passes when every function here returns Ok.
//! Backends call these from their own tests with a fresh store each. The harness has no
//! clock and no randomness: `now` is a parameter, so expiry is tested exactly.

use crate::space::*;
use crate::*;

fn id(n: u8) -> MsgId {
    [n; 32]
}

fn rec(sender: &str, step: u64, seq: u64, prev: Option<Hash>, msg_id: MsgId, rcp: Option<&str>) -> StepRecord {
    StepRecord {
        sender: sender.into(),
        step,
        seq,
        prev,
        msg_id,
        rcp_party: rcp.map(String::from),
    }
}

pub async fn queue<S: QueueStore>(mut s: S) -> Result<(), String> {
    topics(&mut s).await?;
    let e = |m: &str| -> String { m.to_string() };
    // enqueue is idempotent; claim is FIFO and bounded
    s.enqueue("inbox:a", id(1), 100).await.map_err(|x| x.to_string())?;
    s.enqueue("inbox:a", id(1), 101).await.map_err(|x| x.to_string())?;
    s.enqueue("inbox:a", id(2), 102).await.map_err(|x| x.to_string())?;
    let c = s.claim("inbox:a", "a", 10, 110, 60).await.map_err(|x| x.to_string())?;
    if c.len() != 2 || c[0].msg_id != id(1) || c[0].delivery != 1 || c[1].msg_id != id(2) {
        return Err(e("claim: expected [1,2] at delivery 1"));
    }
    // a claimed entry is not claimable again before the lease expires
    if !s
        .claim("inbox:a", "a", 10, 120, 60)
        .await
        .map_err(|x| x.to_string())?
        .is_empty()
    {
        return Err(e("claim: leased entries must not be re-claimed"));
    }
    // ack requires holder and the current delivery
    if s.ack("inbox:a", "b", id(1), 1).await != Err(StoreError::NotHolder) {
        return Err(e("ack: non-holder must get not_holder"));
    }
    if s.ack("inbox:a", "a", id(1), 2).await != Err(StoreError::StaleDelivery) {
        return Err(e("ack: wrong delivery must get stale_delivery"));
    }
    s.ack("inbox:a", "a", id(1), 1).await.map_err(|x| x.to_string())?;
    if s.ack("inbox:a", "a", id(1), 1).await != Err(StoreError::UnknownMsg) {
        return Err(e("ack: second ack must get unknown_msg"));
    }
    // lease expiry: redelivered, delivery increments, same channel, flagged after_expiry
    let st = s.stats("inbox:a", 150).await.map_err(|x| x.to_string())?;
    if st.in_flight != 1 || st.deliverable != 0 {
        return Err(format!("stats while leased: {st:?}"));
    }
    let c = s.claim("inbox:a", "a", 10, 200, 60).await.map_err(|x| x.to_string())?;
    if c.len() != 1 || c[0].msg_id != id(2) || c[0].delivery != 2 || !c[0].after_expiry {
        return Err(e("claim after expiry: expected id 2 at delivery 2, after_expiry"));
    }
    // a stale ack from the earlier delivery must fail after redelivery
    if s.ack("inbox:a", "a", id(2), 1).await != Err(StoreError::StaleDelivery) {
        return Err(e("ack: a stale delivery number must fail after redelivery"));
    }
    // nack: not deliverable before not_before
    s.nack("inbox:a", "a", id(2), 2, 300).await.map_err(|x| x.to_string())?;
    if !s
        .claim("inbox:a", "a", 10, 250, 60)
        .await
        .map_err(|x| x.to_string())?
        .is_empty()
    {
        return Err(e("nack: entry claimed before not_before"));
    }
    let c = s.claim("inbox:a", "a", 10, 300, 60).await.map_err(|x| x.to_string())?;
    if c.len() != 1 || c[0].delivery != 3 || c[0].after_expiry {
        return Err(e(
            "nack: entry must come back at not_before with delivery 3, not flagged after_expiry",
        ));
    }
    // dead letter at max deliveries
    s.nack("inbox:a", "a", id(2), 3, 300).await.map_err(|x| x.to_string())?;
    for n in 4..=5 {
        let c = s
            .claim("inbox:a", "a", 1, 400 + n, 1)
            .await
            .map_err(|x| x.to_string())?;
        if c.len() != 1 || c[0].delivery != n as u32 {
            return Err(format!("delivery {n} expected"));
        }
    }
    // F3: the fifth delivery is still leased (until 406): its holder may ack it, so it stays
    let dead = s.dead_letter("inbox:a", 5, 405).await.map_err(|x| x.to_string())?;
    if !dead.is_empty() {
        return Err(e("dead_letter: an entry under a live lease must not be dead-lettered"));
    }
    let dead = s.dead_letter("inbox:a", 5, 406).await.map_err(|x| x.to_string())?;
    if dead != vec![id(2)] {
        return Err(e("dead_letter: id 2 at 5 deliveries once its lease lapsed"));
    }
    if !s
        .claim("inbox:a", "a", 10, 1000, 60)
        .await
        .map_err(|x| x.to_string())?
        .is_empty()
    {
        return Err(e("dead entries must not be delivered"));
    }
    let st = s.stats("inbox:a", 1000).await.map_err(|x| x.to_string())?;
    if st.dead != 1 || st.deliverable != 0 || st.in_flight != 0 {
        return Err(format!("stats after dead-letter: {st:?}"));
    }
    // Q3-23: a dead id is not queued again on that channel, by either append
    s.enqueue("inbox:a", id(2), 1001).await.map_err(|x| x.to_string())?;
    s.enqueue_until("inbox:a", id(2), 1001, 1_000_000)
        .await
        .map_err(|x| x.to_string())?;
    if !s
        .claim("inbox:a", "a", 10, 1002, 60)
        .await
        .map_err(|x| x.to_string())?
        .is_empty()
    {
        return Err(e("enqueue: a dead-lettered id must not be queued again"));
    }
    // another channel never sees inbox:a's entries
    s.enqueue("inbox:a", id(3), 1100).await.map_err(|x| x.to_string())?;
    if !s
        .claim("inbox:b", "b", 10, 1200, 60)
        .await
        .map_err(|x| x.to_string())?
        .is_empty()
    {
        return Err(e("isolation: inbox:b must not receive inbox:a entries"));
    }
    // transfer: one atomic move out of every source, into the target, exactly once, and a
    // lease on the source does not hide the entry from it
    let m = |x: StoreError| x.to_string();
    for ch in ["held:t", "held:*all"] {
        s.enqueue(ch, id(40), 1300).await.map_err(m)?;
        s.enqueue(ch, id(41), 1301).await.map_err(m)?;
    }
    if s.claim("held:*all", "x", 1, 1310, 600).await.map_err(m)?.len() != 1 {
        return Err(e("transfer: setup claim"));
    }
    if !s
        .transfer(&["held:*all", "held:t"], Some("inbox:t"), id(40), 1320)
        .await
        .map_err(m)?
    {
        return Err(e("transfer: a leased entry must still move"));
    }
    if s.transfer(&["held:*all", "held:t"], Some("inbox:t"), id(40), 1321)
        .await
        .map_err(m)?
    {
        return Err(e("transfer: a second move must find nothing"));
    }
    let got = s.claim("inbox:t", "t", 10, 1330, 60).await.map_err(m)?;
    if got.len() != 1 || got[0].msg_id != id(40) || got[0].delivery != 1 {
        return Err(e("transfer: the target holds the entry once, unclaimed"));
    }
    s.ack("inbox:t", "t", id(40), 1).await.map_err(m)?;
    // after the recipient acked, a repeated move must not deliver again
    if s.transfer(&["held:*all", "held:t"], Some("inbox:t"), id(40), 1340)
        .await
        .map_err(m)?
        || !s.peek("inbox:t", 10, 1400).await.map_err(m)?.is_empty()
    {
        return Err(e("transfer: no second delivery after an ack"));
    }
    if s.peek("held:t", 10, 1400).await.map_err(m)? != vec![id(41)]
        || s.peek("held:*all", 10, 1400).await.map_err(m)? != vec![id(41)]
    {
        return Err(e("transfer: other entries stay, in order"));
    }
    // no target: a plain removal; and an id only in a later source is removed but not moved
    s.enqueue("held:t", id(42), 1410).await.map_err(m)?;
    if s.transfer(&["held:*all", "held:t"], Some("inbox:t"), id(42), 1420)
        .await
        .map_err(m)?
        || !s.peek("inbox:t", 10, 1500).await.map_err(m)?.is_empty()
    {
        return Err(e("transfer: only the first source decides the move"));
    }
    if !s
        .transfer(&["held:*all", "held:t"], None, id(41), 1430)
        .await
        .map_err(m)?
        || !s.peek("held:t", 10, 1500).await.map_err(m)?.is_empty()
        || !s.peek("held:*all", 10, 1500).await.map_err(m)?.is_empty()
    {
        return Err(e("transfer: no target removes from every source"));
    }
    // step chain: atomic checks
    let txn = [9u8; 16];
    if s.record_step(&txn, &rec("a", 2, 1, None, id(10), None)).await != Err(StoreError::BadStep) {
        return Err(e("record_step: first step must be 1"));
    }
    s.record_step(&txn, &rec("a", 1, 1, None, id(10), Some("b")))
        .await
        .map_err(|x| x.to_string())?;
    if s.record_step(&txn, &rec("a", 1, 2, None, id(11), None)).await != Err(StoreError::StepTaken) {
        return Err(e("record_step: (txn,1) taken"));
    }
    if s.record_step(&txn, &rec("b", 2, 1, None, id(11), None)).await != Err(StoreError::BadPrev) {
        return Err(e("record_step: prev must be step 1's id"));
    }
    if s.record_step(&txn, &rec("b", 2, 2, Some(id(10)), id(11), None)).await != Err(StoreError::SeqGap) {
        return Err(e("record_step: b's first seq is 1"));
    }
    s.record_step(&txn, &rec("b", 2, 1, Some(id(10)), id(11), None))
        .await
        .map_err(|x| x.to_string())?;
    if s.record_step(&txn, &rec("a", 3, 3, Some(id(11)), id(12), None)).await != Err(StoreError::SeqGap) {
        return Err(e("record_step: a's next seq is 2"));
    }
    s.record_step(&txn, &rec("a", 3, 2, Some(id(11)), id(12), None))
        .await
        .map_err(|x| x.to_string())?;
    let h = s.txn_head(&txn).await.map_err(|x| x.to_string())?;
    if h.last_step != 3 || h.last_step_hash != Some(id(12)) {
        return Err(e("txn_head after 3 steps"));
    }
    if h.parties != vec!["a".to_string(), "b".to_string()] {
        return Err(format!(
            "txn_head parties: opener, recipient, senders once each; got {:?}",
            h.parties
        ));
    }
    // step_at: who recorded what (the bus classifies retries, re-signs and forks from it)
    if s.step_at(&txn, 2).await.map_err(|x| x.to_string())? != Some(("b".into(), id(11))) {
        return Err(e("step_at: (txn, 2) is b's id 11"));
    }
    if s.step_at(&txn, 4).await.map_err(|x| x.to_string())?.is_some() {
        return Err(e("step_at: unrecorded step is None"));
    }
    // nonce epoch: a value, stable across reads
    let ep = s.nonce_epoch().await.map_err(|x| x.to_string())?;
    if s.nonce_epoch().await.map_err(|x| x.to_string())? != ep {
        return Err(e("nonce_epoch: must be stable"));
    }
    // nonces: single use, expire
    if !s.nonce_once("a", &[1; 16], 10, 120).await.map_err(|x| x.to_string())? {
        return Err(e("nonce: first use ok"));
    }
    if s.nonce_once("a", &[1; 16], 20, 120).await.map_err(|x| x.to_string())? {
        return Err(e("nonce: reuse within ttl must fail"));
    }
    if !s.nonce_once("b", &[1; 16], 20, 120).await.map_err(|x| x.to_string())? {
        return Err(e("nonce: scoped per sender"));
    }
    if !s.nonce_once("a", &[1; 16], 200, 120).await.map_err(|x| x.to_string())? {
        return Err(e("nonce: reusable after expiry"));
    }
    // peek takes nothing: no lease, no delivery counted, and the order is claim's order
    for n in 40..44u8 {
        s.enqueue("inbox:p", id(n), 2000).await.map_err(|x| x.to_string())?;
    }
    let before = s.stats("inbox:p", 2010).await.map_err(|x| x.to_string())?;
    let p = s.peek("inbox:p", 3, 2010).await.map_err(|x| x.to_string())?;
    if p != [id(40), id(41), id(42)] {
        return Err(e("peek: expected the first three deliverable, in order"));
    }
    if s.stats("inbox:p", 2010).await.map_err(|x| x.to_string())? != before {
        return Err(e("peek: must not change the queue"));
    }
    if s.peek("inbox:none", 3, 2010).await.map_err(|x| x.to_string())? != [] as [MsgId; 0] {
        return Err(e("peek: an unknown channel is empty"));
    }
    // claim_ids claims only the named ones among the first `ids.len()` deliverable, at delivery 1
    let c = s
        .claim_ids("inbox:p", "p", &[id(40), id(41)], 2010, 60)
        .await
        .map_err(|x| x.to_string())?;
    if c.len() != 2 || c[0].msg_id != id(40) || c[1].msg_id != id(41) || c.iter().any(|x| x.delivery != 1) {
        return Err(e("claim_ids: expected [40,41] at delivery 1"));
    }
    // an id another pickup already took is simply absent, and nothing else is taken in its place
    let c = s
        .claim_ids("inbox:p", "p", &[id(41), id(42)], 2011, 60)
        .await
        .map_err(|x| x.to_string())?;
    if c.len() != 1 || c[0].msg_id != id(42) || c[0].delivery != 1 {
        return Err(e("claim_ids: a taken id is skipped and only the named ids are claimed"));
    }
    if !s
        .claim_ids("inbox:p", "p", &[], 2011, 60)
        .await
        .map_err(|x| x.to_string())?
        .is_empty()
    {
        return Err(e("claim_ids: no ids, no claims"));
    }
    let c = s.claim("inbox:p", "p", 10, 2012, 60).await.map_err(|x| x.to_string())?;
    if c.len() != 1 || c[0].msg_id != id(43) || c[0].delivery != 1 {
        return Err(e(
            "claim_ids: the entry it did not name is untouched, still at delivery 0",
        ));
    }
    // Tombstones (Q3-23; the case is kingsguard's F23b, widened to every way in): an id once
    // acked or dead on a channel never queues there again, by enqueue, enqueue_until or as a
    // transfer target. Per channel: the same id is free on another channel.
    s.enqueue("inbox:z", id(200), 5000).await.map_err(m)?;
    let c = s.claim("inbox:z", "z", 10, 5000, 60).await.map_err(m)?;
    s.ack("inbox:z", "z", id(200), c[0].delivery).await.map_err(m)?;
    s.enqueue("inbox:z", id(201), 5001).await.map_err(m)?;
    let c = s.claim("inbox:z", "z", 10, 5001, 60).await.map_err(m)?;
    s.nack("inbox:z", "z", id(201), c[0].delivery, 5001).await.map_err(m)?;
    if s.dead_letter("inbox:z", 1, 5001).await.map_err(m)? != vec![id(201)] {
        return Err(e("tombstones: the nacked entry is buried"));
    }
    s.enqueue("inbox:z", id(200), 5010).await.map_err(m)?;
    s.enqueue("inbox:z", id(201), 5010).await.map_err(m)?;
    s.enqueue_until("inbox:z", id(200), 5010, 9_999).await.map_err(m)?;
    s.enqueue_until("inbox:z", id(201), 5010, 9_999).await.map_err(m)?;
    if !s.peek("inbox:z", 10, 5020).await.map_err(m)?.is_empty() {
        return Err(e("tombstones: an acked or dead id is never re-enqueued"));
    }
    s.enqueue("held:z", id(200), 5030).await.map_err(m)?;
    s.enqueue("held:z", id(201), 5030).await.map_err(m)?;
    if !s
        .transfer(&["held:z"], Some("inbox:z"), id(200), 5031)
        .await
        .map_err(m)?
        || !s
            .transfer_until(&["held:z"], Some("inbox:z"), id(201), 5031, 9_999)
            .await
            .map_err(m)?
    {
        return Err(e("tombstones: the transfer still takes the entry off its source"));
    }
    if !s.peek("inbox:z", 10, 5040).await.map_err(m)?.is_empty()
        || !s.peek("held:z", 10, 5040).await.map_err(m)?.is_empty()
    {
        return Err(e("tombstones: a transfer does not land an acked or dead id"));
    }
    s.enqueue("inbox:y", id(200), 5050).await.map_err(m)?;
    if s.peek("inbox:y", 10, 5050).await.map_err(m)? != vec![id(200)] {
        return Err(e("tombstones: they are per channel"));
    }
    Ok(())
}

pub async fn registry<S: RegistryStore>(mut s: S) -> Result<(), String> {
    let h1 = [1u8; 32];
    let h2 = [2u8; 32];
    s.append_entry("heidi", h1, b"e1".to_vec(), None)
        .await
        .map_err(|x| x.to_string())?;
    if s.append_entry("heidi", h2, b"e2".to_vec(), None).await != Err(StoreError::CasConflict) {
        return Err("append_entry: prev must be the last hash".into());
    }
    s.append_entry("heidi", h2, b"e2".to_vec(), Some(h1))
        .await
        .map_err(|x| x.to_string())?;
    let l = s.entries("heidi").await.map_err(|x| x.to_string())?;
    if l.len() != 2 || l[1].0 != h2 {
        return Err("entries: order".into());
    }
    s.put_state("heidi", b"state".to_vec(), h2)
        .await
        .map_err(|x| x.to_string())?;
    if s.get_state("heidi").await.map_err(|x| x.to_string())? != Some((b"state".to_vec(), h2)) {
        return Err("get_state".into());
    }
    s.append_entry("admins", [9u8; 32], b"boot".to_vec(), None)
        .await
        .map_err(|x| x.to_string())?;
    if s.subjects().await.map_err(|x| x.to_string())? != vec!["admins".to_string(), "heidi".to_string()] {
        return Err("subjects: sorted, one per subject with entries".into());
    }
    if s.is_frozen("heidi").await.map_err(|x| x.to_string())? {
        return Err("frozen: default false".into());
    }
    s.set_frozen("heidi", true).await.map_err(|x| x.to_string())?;
    if !s.is_frozen("heidi").await.map_err(|x| x.to_string())?
        || s.is_frozen("admins").await.map_err(|x| x.to_string())?
    {
        return Err("frozen: per identity".into());
    }
    s.set_frozen("heidi", false).await.map_err(|x| x.to_string())?;
    if s.is_frozen("heidi").await.map_err(|x| x.to_string())? {
        return Err("frozen: cleared".into());
    }
    let k = [7u8; 16];
    let other = [8u8; 16];
    let m = |x: StoreError| x.to_string();
    if s.key_get(&k).await.map_err(m)?.is_some() {
        return Err("key_get: absent before any put".into());
    }
    s.key_put_once(&k, b"blob".to_vec()).await.map_err(m)?;
    s.key_put_once(&k, b"second".to_vec()).await.map_err(m)?;
    if s.key_get(&k).await.map_err(m)? != Some(StoredKey::Present(b"blob".to_vec())) {
        return Err("key_put_once: the first blob stays".into());
    }
    s.key_shred(&k).await.map_err(m)?;
    s.key_put_once(&k, b"blob".to_vec()).await.map_err(m)?;
    if s.key_get(&k).await.map_err(m)? != Some(StoredKey::Shredded) {
        return Err("key_shred: the tombstone survives a later put".into());
    }
    s.key_shred(&other).await.map_err(m)?;
    if s.key_get(&other).await.map_err(m)? != Some(StoredKey::Shredded) {
        return Err("key_shred: an empty row gets a tombstone".into());
    }
    Ok(())
}

pub async fn ledger<S: LedgerStore>(mut s: S) -> Result<(), String> {
    if s.head().await.map_err(|x| x.to_string())?.is_some() {
        return Err("fresh ledger has no head".into());
    }
    let h0 = [0xa0; 32];
    let h1 = [0xa1; 32];
    if s.append(None, h0, b"0".to_vec()).await.map_err(|x| x.to_string())? != 0 {
        return Err("first index is 0".into());
    }
    if s.append(None, h1, b"1".to_vec()).await != Err(StoreError::CasConflict) {
        return Err("append: stale expected head must conflict".into());
    }
    if s.append(Some(h0), h1, b"1".to_vec()).await.map_err(|x| x.to_string())? != 1 {
        return Err("second index is 1".into());
    }
    if s.head().await.map_err(|x| x.to_string())? != Some((1, h1)) {
        return Err("head".into());
    }
    let r = s.range(0, 2).await.map_err(|x| x.to_string())?;
    if r.len() != 2 || r[0].1 != h0 || r[1].2 != b"1" {
        return Err("range".into());
    }
    if s.checkpoint().await.map_err(|x| x.to_string())?.is_some() {
        return Err("fresh ledger has no checkpoint".into());
    }
    // Q3-26: set_checkpoint is compare-and-set on the note the caller read
    s.set_checkpoint(None, b"note-1".to_vec())
        .await
        .map_err(|x| x.to_string())?;
    if s.set_checkpoint(None, b"note-x".to_vec()).await != Err(StoreError::CasConflict) {
        return Err("set_checkpoint: expecting no note when one is stored must conflict".into());
    }
    if s.set_checkpoint(Some(b"note-0".to_vec()), b"note-x".to_vec()).await != Err(StoreError::CasConflict) {
        return Err("set_checkpoint: a stale expected note must conflict".into());
    }
    if s.checkpoint().await.map_err(|x| x.to_string())?.as_deref() != Some(b"note-1".as_slice()) {
        return Err("set_checkpoint: a conflict writes nothing".into());
    }
    s.set_checkpoint(Some(b"note-1".to_vec()), b"note-2".to_vec())
        .await
        .map_err(|x| x.to_string())?;
    if s.checkpoint().await.map_err(|x| x.to_string())?.as_deref() != Some(b"note-2".as_slice()) {
        return Err("set_checkpoint replaces the stored note".into());
    }
    // the pair (erratum 9 item 7): a stale head writes neither entry
    let (h2, h3) = ([0xa2; 32], [0xa3; 32]);
    if s.append_pair(Some(h0), (h2, b"2".to_vec()), (h3, b"3".to_vec())).await != Err(StoreError::CasConflict) {
        return Err("append_pair: stale expected head must conflict".into());
    }
    if s.head().await.map_err(|x| x.to_string())? != Some((1, h1)) {
        return Err("append_pair: a conflict writes neither entry".into());
    }
    if s.append_pair(Some(h1), (h2, b"2".to_vec()), (h3, b"3".to_vec()))
        .await
        .map_err(|x| x.to_string())?
        != 2
    {
        return Err("append_pair returns the first entry's index".into());
    }
    let r = s.range(2, 4).await.map_err(|x| x.to_string())?;
    if r != vec![(2, h2, b"2".to_vec()), (3, h3, b"3".to_vec())] {
        return Err("append_pair: the pair at i and i + 1".into());
    }
    if s.head().await.map_err(|x| x.to_string())? != Some((3, h3)) {
        return Err("append_pair: head is the second entry".into());
    }
    // a single append follows the pair as it follows any entry
    if s.append(Some(h3), [0xa4; 32], b"4".to_vec())
        .await
        .map_err(|x| x.to_string())?
        != 4
    {
        return Err("append after append_pair".into());
    }
    Ok(())
}

/// The pair's fault test (erratum 9 item 7, architect Q1): the caller arms a fault so the SECOND
/// write of a pair on a fresh ledger fails (a trigger on index 1, a wrong-typed key, an
/// injected failure). The pair must fail and leave nothing: no head, no row at 0 or 1.
pub async fn ledger_pair_fault<S: LedgerStore>(mut s: S) -> Result<(), String> {
    if s.head().await.map_err(|x| x.to_string())?.is_some() {
        return Err("fault test needs a fresh ledger".into());
    }
    match s
        .append_pair(None, ([0xb0; 32], b"0".to_vec()), ([0xb1; 32], b"1".to_vec()))
        .await
    {
        Ok(i) => return Err(format!("append_pair with a failing second write returned Ok({i})")),
        Err(StoreError::CasConflict) => return Err("the fault is not a head conflict".into()),
        Err(_) => {}
    }
    if s.head().await.map_err(|x| x.to_string())?.is_some() {
        return Err("a failed pair left a head".into());
    }
    if !s.range(0, 2).await.map_err(|x| x.to_string())?.is_empty()
        || s.get(0).await.map_err(|x| x.to_string())?.is_some()
    {
        return Err("a failed pair left its first entry".into());
    }
    Ok(())
}

fn space_write(
    space: Hash,
    n: u64,
    key: Option<&str>,
    kind: &str,
    prev: Option<Hash>,
    head: Option<Hash>,
) -> SpaceWrite {
    SpaceWrite {
        space,
        n,
        version: [0x40 + n as u8; 32],
        key: key.map(String::from),
        mid: key.map(|k| [k.as_bytes()[0]; 32]),
        kind: kind.into(),
        author: "alice".into(),
        header: vec![n as u8; 5],
        body: (kind == "put").then(|| Body {
            salt: [n as u8; 32],
            bytes: vec![0xb0, n as u8],
        }),
        len: if kind == "put" { 2 } else { 0 },
        prev,
        closes: false,
        leaves: false,
        ledger: LedgerAppend {
            expected_head: head,
            hash: [0xc0 + n as u8; 32],
            bytes: vec![0xc0, n as u8],
        },
    }
}

/// The space store, with the ledger it writes to. The rule under test throughout: an outcome
/// other than `Written`, and an error, leave the ledger and every row exactly as they were.
pub async fn space<S: SpaceStore, L: LedgerStore>(mut s: S, l: L) -> Result<(), String> {
    let e = |x: StoreError| x.to_string();
    let sp = [0x51; 32];
    let lh = [0xc0; 32];
    let create = |id: Hash, name: &str, head: Option<Hash>, hash: Hash| SpaceCreate {
        id,
        name: name.into(),
        class: "conversation".into(),
        record: b"record".to_vec(),
        parties: vec![("bob".into(), 1), ("alice".into(), 5)],
        notice: NOTICE_PARTIES,
        ledger: LedgerAppend {
            expected_head: head,
            hash,
            bytes: b"create".to_vec(),
        },
        seed: Some(b"seed".to_vec()),
    };
    // create
    if s.create(create(sp, "c-one", Some([9; 32]), lh)).await.map_err(e)? != SpaceOutcome::Stale {
        return Err("create on a stale ledger head is Stale".into());
    }
    if s.space(&sp).await.map_err(e)?.is_some() || l.head().await.map_err(e)?.is_some() {
        return Err("a Stale create writes nothing".into());
    }
    if s.audit_seed(&sp).await.map_err(e)?.is_some() {
        return Err("a Stale create keeps no seed".into());
    }
    if s.create(create(sp, "c-one", None, lh)).await.map_err(e)? != (SpaceOutcome::Written { ledger: 0 }) {
        return Err("create".into());
    }
    if l.get(0).await.map_err(e)? != Some((lh, b"create".to_vec())) {
        return Err("create commits its ledger entry".into());
    }
    if s.audit_seed(&sp).await.map_err(e)? != Some(b"seed".to_vec()) {
        return Err("create keeps the seed in the same write".into());
    }
    let row = s.space(&sp).await.map_err(e)?.ok_or("space")?;
    if row.name != "c-one" || row.class != "conversation" || row.record != b"record" || row.ledger != 0 {
        return Err("space row".into());
    }
    if s.space_by_name("c-one").await.map_err(e)? != Some(row) || s.space_by_name("c-two").await.map_err(e)?.is_some() {
        return Err("space_by_name".into());
    }
    let want = vec![
        Party {
            who: "alice".into(),
            rights: 5,
            gone: false,
        },
        Party {
            who: "bob".into(),
            rights: 1,
            gone: false,
        },
    ];
    if s.parties(&sp).await.map_err(e)? != want {
        return Err("parties, ordered by who".into());
    }
    let head0 = SpaceHead {
        seq: 0,
        closed: false,
        ledger: 0,
    };
    if s.head(&sp).await.map_err(e)? != Some(head0) || s.head(&[0; 32]).await.map_err(e)?.is_some() {
        return Err("head of a new space".into());
    }
    for (id, name) in [(sp, "c-other"), ([0x52; 32], "c-one")] {
        if s.create(create(id, name, Some(lh), [0xee; 32])).await.map_err(e)? != SpaceOutcome::Exists {
            return Err("a taken id or name is Exists".into());
        }
    }
    if l.head().await.map_err(e)? != Some((0, lh)) {
        return Err("an Exists create writes nothing".into());
    }
    let mut twice = create([0x53; 32], "c-twice", Some(lh), [0xee; 32]);
    twice.parties.push(("bob".into(), 1));
    if s.create(twice).await.is_ok() {
        return Err("a party named twice is an error".into());
    }
    if s.space(&[0x53; 32]).await.map_err(e)?.is_some() || l.head().await.map_err(e)? != Some((0, lh)) {
        return Err("a failed create writes nothing".into());
    }

    // write 1: a new memory
    let v = |n: u8| [0x40 + n; 32];
    let c = |n: u8| [0xc0 + n; 32];
    if s.write(space_write([0; 32], 1, Some("a"), "put", None, Some(lh)))
        .await
        .map_err(e)?
        != SpaceOutcome::NoSpace
    {
        return Err("write to no space".into());
    }
    if s.write(space_write(sp, 1, Some("a"), "put", None, None))
        .await
        .map_err(e)?
        != SpaceOutcome::Stale
    {
        return Err("write on a stale ledger head is Stale".into());
    }
    if s.write(space_write(sp, 2, Some("a"), "put", None, Some(lh))).await != Err(StoreError::SeqGap) {
        return Err("n must be head + 1".into());
    }
    if s.write(space_write(sp, 1, None, "leave", Some(v(9)), Some(lh))).await != Err(StoreError::BadPrev) {
        return Err("a keyless write carries no prev".into());
    }
    if s.write(space_write(sp, 1, Some("a"), "put", Some(v(9)), Some(lh)))
        .await
        .map_err(e)?
        != (SpaceOutcome::Conflict { head: None })
    {
        return Err("prev on a new key conflicts, with no head".into());
    }
    if l.head().await.map_err(e)? != Some((0, lh)) || !s.log(&sp, 0, 10).await.map_err(e)?.is_empty() {
        return Err("a refused write writes nothing".into());
    }
    let w1 = space_write(sp, 1, Some("a"), "put", None, Some(lh));
    if s.write(w1.clone()).await.map_err(e)? != (SpaceOutcome::Written { ledger: 1 }) {
        return Err("write 1".into());
    }
    if l.get(1).await.map_err(e)? != Some((c(1), vec![0xc0, 1])) {
        return Err("a write commits its ledger entry".into());
    }
    let e1 = Entry {
        n: 1,
        version: v(1),
        key: Some("a".into()),
        mid: Some([b'a'; 32]),
        kind: "put".into(),
        author: "alice".into(),
        header: vec![1; 5],
        len: 2,
        ledger: 1,
        body: w1.body.clone(),
    };
    if s.log(&sp, 0, 10).await.map_err(e)? != vec![e1.clone()] || s.version(&sp, &v(1)).await.map_err(e)? != Some(e1) {
        return Err("log and version return the entry with its body".into());
    }
    let m1 = MemoryHead {
        n: 1,
        version: v(1),
        kind: "put".into(),
    };
    if s.memory(&sp, "a").await.map_err(e)? != Some(m1) || s.memory(&sp, "b").await.map_err(e)?.is_some() {
        return Err("memory head".into());
    }

    // write 2: the head check on an existing key
    for prev in [None, Some(v(9))] {
        if s.write(space_write(sp, 2, Some("a"), "tombstone", prev, Some(c(1))))
            .await
            .map_err(e)?
            != (SpaceOutcome::Conflict { head: Some(v(1)) })
        {
            return Err("a wrong prev conflicts and carries the head".into());
        }
    }
    let mut dup = space_write(sp, 2, Some("b"), "put", None, Some(c(1)));
    dup.version = v(1);
    if s.write(dup).await.is_ok() {
        return Err("a version twice in one space is an error".into());
    }
    let head1 = SpaceHead {
        seq: 1,
        closed: false,
        ledger: 1,
    };
    if l.head().await.map_err(e)? != Some((1, c(1)))
        || s.head(&sp).await.map_err(e)? != Some(head1)
        || s.memory(&sp, "b").await.map_err(e)?.is_some()
    {
        return Err("a failed write writes nothing: not the ledger entry, not the head, not the memory".into());
    }
    if s.write(space_write(sp, 2, Some("a"), "tombstone", Some(v(1)), Some(c(1))))
        .await
        .map_err(e)?
        != (SpaceOutcome::Written { ledger: 2 })
    {
        return Err("write 2".into());
    }
    if s.write(space_write(sp, 3, Some("b"), "put", None, Some(c(2))))
        .await
        .map_err(e)?
        != (SpaceOutcome::Written { ledger: 3 })
    {
        return Err("write 3".into());
    }
    let heads = s.list(&sp, None, 10).await.map_err(e)?;
    if heads.len() != 2
        || (heads[0].n, heads[0].kind.as_str(), &heads[0].body) != (2, "tombstone", &None)
        || (heads[1].n, heads[1].key.as_deref(), &heads[1].body) != (3, Some("b"), &None)
    {
        return Err("list: one head per memory, by key, no bodies".into());
    }
    if s.list(&sp, None, 1).await.map_err(e)?.len() != 1
        || s.list(&sp, Some("a"), 10)
            .await
            .map_err(e)?
            .iter()
            .map(|x| x.n)
            .collect::<Vec<_>>()
            != [3]
        || !s.list(&sp, Some("b"), 10).await.map_err(e)?.is_empty()
    {
        return Err("list: after and max".into());
    }
    let page = s.log(&sp, 1, 1).await.map_err(e)?;
    if page.len() != 1 || page[0].n != 2 || page[0].body.is_some() {
        return Err("log: after and max; a tombstone has no body".into());
    }
    if s.version(&sp, &v(9)).await.map_err(e)?.is_some() || s.version(&[0; 32], &v(1)).await.map_err(e)?.is_some() {
        return Err("version: unknown, and another space's".into());
    }

    // cursor
    if s.cursor(&sp, "bob").await.map_err(e)? != 0 {
        return Err("no cursor reads 0".into());
    }
    for (upto, at) in [(2, 2), (1, 2), (99, 3)] {
        if s.mark(&sp, "bob", upto).await.map_err(e)? != at {
            return Err("mark: never back, never past the head".into());
        }
    }
    if s.cursor(&sp, "bob").await.map_err(e)? != 3 || s.cursor(&sp, "alice").await.map_err(e)? != 0 {
        return Err("cursor is per reader".into());
    }
    if l.head().await.map_err(e)? != Some((3, c(3))) {
        return Err("mark writes no ledger entry".into());
    }

    // leave, then mine
    let sp2 = [0x50; 32];
    if s.create(create(sp2, "c-two", Some(c(3)), c(4))).await.map_err(e)? != (SpaceOutcome::Written { ledger: 4 }) {
        return Err("second space".into());
    }
    if s.mine("bob").await.map_err(e)? != vec![(sp2, 1), (sp, 1)] || !s.mine("carol").await.map_err(e)?.is_empty() {
        return Err("mine: the spaces naming the identity, by id".into());
    }
    let mut leave = space_write(sp, 4, None, "leave", None, Some(c(4)));
    leave.author = "bob".into();
    leave.leaves = true;
    leave.ledger.hash = c(5);
    if s.write(leave).await.map_err(e)? != (SpaceOutcome::Written { ledger: 5 }) {
        return Err("leave".into());
    }
    let p = s.parties(&sp).await.map_err(e)?;
    if p.iter().map(|x| x.gone).collect::<Vec<_>>() != [false, true] {
        return Err("a leave marks the leaver's party row, and only that".into());
    }
    if s.mine("bob").await.map_err(e)? != vec![(sp2, 1)] || s.mine("alice").await.map_err(e)?.len() != 2 {
        return Err("mine leaves out a space the identity left".into());
    }
    if s.memory(&sp, "a").await.map_err(e)?.map(|m| m.n) != Some(2) {
        return Err("a keyless write moves no memory".into());
    }

    // close
    let mut close = space_write(sp, 5, None, "close", None, Some(c(5)));
    close.closes = true;
    close.ledger.hash = c(6);
    if s.write(close).await.map_err(e)? != (SpaceOutcome::Written { ledger: 6 }) {
        return Err("close".into());
    }
    if s.write(space_write(sp, 6, Some("z"), "put", None, Some(c(6))))
        .await
        .map_err(e)?
        != SpaceOutcome::Closed
    {
        return Err("a closed space refuses every write".into());
    }
    let closed = SpaceHead {
        seq: 5,
        closed: true,
        ledger: 6,
    };
    if l.head().await.map_err(e)? != Some((6, c(6))) || s.head(&sp).await.map_err(e)? != Some(closed) {
        return Err("a Closed write writes nothing".into());
    }
    if s.log(&sp, 0, 99).await.map_err(e)?.len() != 5 || s.mark(&sp, "alice", 5).await.map_err(e)? != 5 {
        return Err("a closed space still reads and marks".into());
    }
    if s.head(&sp2).await.map_err(e)?.map(|h| (h.seq, h.closed)) != Some((0, false)) {
        return Err("closing one space leaves another open".into());
    }

    // F-123: a leave is the one write a closed space takes, and the space stays closed
    let mut again = space_write(sp, 6, None, "close", None, Some(c(6)));
    again.closes = true;
    again.ledger.hash = c(7);
    if s.write(again).await.map_err(e)? != SpaceOutcome::Closed {
        return Err("a closed space refuses a second close".into());
    }
    let mut late = space_write(sp, 6, None, "leave", None, Some(c(6)));
    late.leaves = true;
    late.ledger.hash = c(7);
    if s.write(late).await.map_err(e)? != (SpaceOutcome::Written { ledger: 7 }) {
        return Err("a leave after the close".into());
    }
    let after = SpaceHead {
        seq: 6,
        closed: true,
        ledger: 7,
    };
    if s.head(&sp).await.map_err(e)? != Some(after.clone()) {
        return Err("a leave after the close keeps the space closed".into());
    }
    if s.parties(&sp).await.map_err(e)?.iter().any(|p| !p.gone) || !s.mine("alice").await.map_err(e)?.eq(&[(sp2, 5)]) {
        return Err("the late leave marks its party row gone".into());
    }

    // F-124: a leave by an identity with no live party row is an error; F-125: the shape of a
    // leave and a close. None of them writes anything.
    let mut bad: Vec<(&str, SpaceWrite)> = vec![];
    for (what, who) in [("twice", "bob"), ("by no party", "carol")] {
        let mut w = space_write(sp, 7, None, "leave", None, Some(c(7)));
        w.leaves = true;
        w.author = who.into();
        bad.push((what, w));
    }
    let mut both = space_write(sp2, 1, None, "leave", None, Some(c(7)));
    both.leaves = true;
    both.closes = true;
    bad.push(("a leave and a close at once", both));
    let mut keyed = space_write(sp2, 1, Some("k"), "leave", None, Some(c(7)));
    keyed.leaves = true;
    bad.push(("a leave with a key", keyed));
    let mut keyed = space_write(sp2, 1, Some("k"), "close", None, Some(c(7)));
    keyed.closes = true;
    bad.push(("a close with a key", keyed));
    let mut nomid = space_write(sp2, 1, Some("k"), "put", None, Some(c(7)));
    nomid.mid = None;
    bad.push(("a key with no mid", nomid));
    let mut badlen = space_write(sp2, 1, Some("k"), "put", None, Some(c(7)));
    badlen.len = 3;
    bad.push(("a len that is not the body's", badlen));
    for (what, w) in bad {
        if s.write(w).await.is_ok() {
            return Err(format!("{what} is an error"));
        }
    }
    if l.head().await.map_err(e)? != Some((7, c(7)))
        || s.head(&sp).await.map_err(e)? != Some(after)
        || s.head(&sp2).await.map_err(e)?.map(|h| h.seq) != Some(0)
    {
        return Err("a malformed leave or close writes nothing".into());
    }
    let logged = s.log(&sp, 0, 99).await.map_err(e)?;
    if logged.iter().map(|x| (x.mid.is_some(), x.len)).collect::<Vec<_>>()
        != [(true, 2), (true, 0), (true, 2), (false, 0), (false, 0), (false, 0)]
    {
        return Err(format!(
            "mid and len as written: {:?}",
            logged
                .iter()
                .map(|x| (&x.kind, x.mid.is_some(), x.len))
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

pub async fn payload<S: PayloadStore>(mut s: S) -> Result<(), String> {
    let a = [1u8; 32];
    let b = [2u8; 32];
    s.put(a, b"ct-a".to_vec(), "short", Some(100))
        .await
        .map_err(|x| x.to_string())?;
    s.put(b, b"ct-b".to_vec(), "short", Some(100))
        .await
        .map_err(|x| x.to_string())?;
    s.legal_hold(&b, true).await.map_err(|x| x.to_string())?;
    if s.expire(50).await.map_err(|x| x.to_string())? != 0 {
        return Err("expire: nothing before expiry".into());
    }
    if s.expire(100).await.map_err(|x| x.to_string())? != 1 {
        return Err("expire: a expires, b is on hold".into());
    }
    if s.get(&a).await.map_err(|x| x.to_string())?.is_some() || s.get(&b).await.map_err(|x| x.to_string())?.is_none() {
        return Err("expire result".into());
    }
    if s.delete(&b).await.map_err(|x| x.to_string())? {
        return Err("delete: legal hold wins".into());
    }
    s.legal_hold(&b, false).await.map_err(|x| x.to_string())?;
    if !s.delete(&b).await.map_err(|x| x.to_string())? {
        return Err("delete after hold released".into());
    }
    // Q3-10: a re-put takes the later expiry, and None (never) beats any time
    let c = [3u8; 32];
    s.put(c, b"ct-c".to_vec(), "short", Some(200))
        .await
        .map_err(|x| x.to_string())?;
    s.put(c, b"ct-c".to_vec(), "long", Some(150))
        .await
        .map_err(|x| x.to_string())?;
    if s.expire(180).await.map_err(|x| x.to_string())? != 0 {
        return Err("re-put: an earlier expiry must not shorten the blob's life".into());
    }
    s.put(c, b"ct-c".to_vec(), "long", Some(300))
        .await
        .map_err(|x| x.to_string())?;
    if s.expire(250).await.map_err(|x| x.to_string())? != 0 {
        return Err("re-put: the later expiry wins".into());
    }
    s.put(c, b"ct-c".to_vec(), "long", None)
        .await
        .map_err(|x| x.to_string())?;
    s.put(c, b"ct-c".to_vec(), "long", Some(400))
        .await
        .map_err(|x| x.to_string())?;
    if s.expire(i64::MAX).await.map_err(|x| x.to_string())? != 0
        || s.get(&c).await.map_err(|x| x.to_string())?.is_none()
    {
        return Err("re-put: None (never) wins over any time, before and after".into());
    }
    if !s.delete(&c).await.map_err(|x| x.to_string())? {
        return Err("delete the re-put blob".into());
    }
    Ok(())
}

pub async fn blob<S: BlobStore>(mut s: S) -> Result<(), String> {
    let a = [1u8; 32];
    let b = [2u8; 32];
    s.put(a, b"env-a".to_vec(), Some(100))
        .await
        .map_err(|x| x.to_string())?;
    // idempotent: a second put of the same hash changes nothing (even with other bytes, which
    // cannot happen for a content hash; the store keeps the first)
    s.put(a, b"other".to_vec(), None).await.map_err(|x| x.to_string())?;
    if s.get(&a).await.map_err(|x| x.to_string())? != Some(b"env-a".to_vec()) {
        return Err("blob: put is idempotent, first write wins".into());
    }
    s.put(b, b"req-b".to_vec(), None).await.map_err(|x| x.to_string())?;
    if s.expire(99).await.map_err(|x| x.to_string())? != 0 {
        return Err("blob: nothing expires before its time".into());
    }
    if s.expire(100).await.map_err(|x| x.to_string())? != 1 {
        return Err("blob: a expires at 100".into());
    }
    if s.get(&a).await.map_err(|x| x.to_string())?.is_some() || s.get(&b).await.map_err(|x| x.to_string())?.is_none() {
        return Err("blob: expire result".into());
    }
    Ok(())
}

pub async fn counter<S: CounterStore>(mut s: S) -> Result<(), String> {
    // minute buckets: ts 125 and 170 are minute 2; 181 is minute 3
    if s.bump(125 / 60, "bad_cbor", "192.0.2.7")
        .await
        .map_err(|x| x.to_string())?
        != 1
    {
        return Err("counter: first bump is 1".into());
    }
    if s.bump(170 / 60, "bad_cbor", "192.0.2.7")
        .await
        .map_err(|x| x.to_string())?
        != 2
    {
        return Err("counter: second bump is 2".into());
    }
    s.bump(170 / 60, "bad_signature", "192.0.2.7")
        .await
        .map_err(|x| x.to_string())?;
    s.bump(181 / 60, "bad_cbor", "192.0.2.9")
        .await
        .map_err(|x| x.to_string())?;
    // rows are counted per minute: minute 2 holds two counters, minute 3 one, minute 4 none
    for (minute, want) in [(2, 2), (3, 1), (4, 0)] {
        let got = s.rows(minute).await.map_err(|x| x.to_string())?;
        if got != want {
            return Err(format!("counter: minute {minute} holds {want} rows, got {got}"));
        }
    }
    // at 185 (minute 3) only minute 2 is closed
    let closed = s.closed(185).await.map_err(|x| x.to_string())?;
    if closed.len() != 2 || closed.iter().any(|(m, _, _, _)| *m != 2) {
        return Err(format!(
            "counter: closed minutes at 185 should be minute 2's two rows, got {closed:?}"
        ));
    }
    if !closed.contains(&(2, "bad_cbor".into(), "192.0.2.7".into(), 2)) {
        return Err("counter: bad_cbor count 2".into());
    }
    s.clear(2).await.map_err(|x| x.to_string())?;
    if !s.closed(185).await.map_err(|x| x.to_string())?.is_empty() {
        return Err("counter: clear removes the minute".into());
    }
    if s.closed(245).await.map_err(|x| x.to_string())?.len() != 1 {
        return Err("counter: minute 3 closes at 240".into());
    }
    Ok(())
}

/// F4 (§8.5): `strikes` versus `delivery`, `hold`, and the two dead-letter rules. Only a backend
/// with F4 support runs this (mem, Turso, spin); the others keep the trait defaults.
/// A-304: the topic rows. A read answers in the order asked, more slots than one statement takes;
/// `topic_apply` hands the decision the same rows and writes, replaces and deletes what it says.
async fn topics<S: QueueStore>(s: &mut S) -> Result<(), String> {
    let m = |x: StoreError| x.to_string();
    let slots: Vec<String> = (0..250).map(|i| format!("log/t/{i}")).collect();
    if s.topic_rows(&slots).await.map_err(m)? != vec![None; 250] {
        return Err("topics: an unwritten slot must read as none".into());
    }
    if !s.topic_rows(&[]).await.map_err(m)?.is_empty() {
        return Err("topics: no slots, no rows".into());
    }
    let all: Vec<_> = slots
        .iter()
        .map(|k| (k.clone(), Some(k.clone().into_bytes())))
        .collect();
    s.topic_apply(&[], &mut |_| all.clone()).await.map_err(m)?;
    // asked for out of order, with one unknown slot among them
    let ask = ["log/t/249", "log/t/x", "log/t/0"].map(String::from);
    let want = vec![Some(b"log/t/249".to_vec()), None, Some(b"log/t/0".to_vec())];
    if s.topic_rows(&ask).await.map_err(m)? != want {
        return Err("topics: rows must come back in the order asked".into());
    }
    let mut seen = Vec::new();
    s.topic_apply(&ask, &mut |rows| {
        seen = rows.to_vec();
        vec![(ask[0].clone(), None), (ask[2].clone(), Some(b"new".to_vec()))]
    })
    .await
    .map_err(m)?;
    if seen != want {
        return Err("topics: the decision must see the rows a read sees".into());
    }
    if s.topic_rows(&ask).await.map_err(m)? != vec![None, None, Some(b"new".to_vec())] {
        return Err("topics: a decision replaces and deletes".into());
    }
    let gone: Vec<_> = slots.iter().map(|k| (k.clone(), None)).collect();
    s.topic_apply(&[], &mut |_| gone.clone()).await.map_err(m)?;
    if s.topic_rows(&slots).await.map_err(m)? != vec![None; 250] {
        return Err("topics: every row deleted".into());
    }
    Ok(())
}

pub async fn queue_f4<S: QueueStore>(mut s: S) -> Result<(), String> {
    let ch = "inbox:h";
    let m = |x: StoreError| x.to_string();
    s.enqueue_until(ch, id(20), 10_000, 50_000).await.map_err(m)?;
    // a second enqueue keeps the first dead_at
    s.enqueue_until(ch, id(20), 10_001, 10_002).await.map_err(m)?;
    // five claims, each after the last lease lapsed: delivery and strikes both reach 5
    for n in 1..=5u32 {
        let c = s.claim(ch, "h", 1, 10_000 + 100 * n as i64, 10).await.map_err(m)?;
        if c.len() != 1 || c[0].delivery != n {
            return Err(format!("f4: claim {n} expected delivery {n}, got {c:?}"));
        }
    }
    // the fifth lease (10_500..10_510) is live: no dead-letter by count under it
    if !s.dead_letter(ch, 5, 10_505).await.map_err(m)?.is_empty() {
        return Err("f4: an entry under a live lease must not be dead-lettered by count".into());
    }
    // hold checks are ack's, and a rejected hold changes nothing
    if s.hold(ch, "x", id(20), 5, 10_505, 100).await != Err(StoreError::NotHolder) {
        return Err("f4: hold by a non-holder must get not_holder".into());
    }
    if s.hold(ch, "h", id(20), 4, 10_505, 100).await != Err(StoreError::StaleDelivery) {
        return Err("f4: hold at a stale delivery must get stale_delivery".into());
    }
    if s.hold(ch, "h", id(21), 5, 10_505, 100).await != Err(StoreError::UnknownMsg) {
        return Err("f4: hold of an unknown msg must get unknown_msg".into());
    }
    let h = s.hold(ch, "h", id(20), 5, 10_505, 100).await.map_err(m)?;
    if h != (Held {
        lease_until: 10_605,
        first: true,
    }) {
        return Err(format!("f4: first hold: expected lease 10605, first; got {h:?}"));
    }
    // hold never sets ever_held: until mark_held, every hold reports first (pair review 4fd6727f (a))
    let h = s.hold(ch, "h", id(20), 5, 10_505, 100).await.map_err(m)?;
    if h != (Held {
        lease_until: 10_605,
        first: true,
    }) {
        return Err(format!("f4: a hold before mark_held must still be first; got {h:?}"));
    }
    s.mark_held(ch, id(20)).await.map_err(m)?;
    // a gone entry is a no-op Ok
    s.mark_held(ch, id(21)).await.map_err(m)?;
    s.mark_held("inbox:nobody", id(20)).await.map_err(m)?;
    let h = s.hold(ch, "h", id(20), 5, 10_506, 100).await.map_err(m)?;
    if h != (Held {
        lease_until: 10_606,
        first: false,
    }) {
        return Err(format!(
            "f4: hold after mark_held: expected lease 10606, not first; got {h:?}"
        ));
    }
    // the renewed lease is live: not claimable at 10_600
    if !s.claim(ch, "h", 1, 10_600, 10).await.map_err(m)?.is_empty() {
        return Err("f4: a held entry must not be re-claimed under its renewed lease".into());
    }
    // the hold reset strikes: after the lease lapses, five deliveries is not five strikes
    if !s.dead_letter(ch, 5, 10_700).await.map_err(m)?.is_empty() {
        return Err("f4: hold must reset strikes (dead-lettered at delivery 5 after a hold)".into());
    }
    let c = s.claim(ch, "h", 1, 10_700, 10).await.map_err(m)?;
    if c.len() != 1 || c[0].delivery != 6 || !c[0].after_expiry {
        return Err(format!(
            "f4: after a hold, delivery keeps counting: expected 6, got {c:?}"
        ));
    }
    // hold leaves delivery alone: an ack at the new delivery still works later; here the
    // entry stays leased and is dead-lettered by age at dead_at, whatever its lease
    s.hold(ch, "h", id(20), 6, 10_701, 1_000_000).await.map_err(m)?;
    if !s.dead_letter(ch, 5, 49_999).await.map_err(m)?.is_empty() {
        return Err("f4: dead-lettered before dead_at".into());
    }
    if s.dead_letter(ch, 5, 50_000).await.map_err(m)? != vec![id(20)] {
        return Err("f4: a held, leased entry must be dead-lettered at dead_at (first enqueue's)".into());
    }
    if s.ack(ch, "h", id(20), 6).await != Err(StoreError::UnknownMsg) {
        return Err("f4: an ack after dead-lettering must get unknown_msg".into());
    }
    // pair review 49025a1d (2): a hold on an entry dead-lettered under its live lease fails cleanly
    if s.hold(ch, "h", id(20), 6, 50_001, 100).await != Err(StoreError::UnknownMsg) {
        return Err("f4: a hold after dead-lettering must get unknown_msg".into());
    }
    if s.stats(ch, 50_000).await.map_err(m)?.dead != 1 {
        return Err("f4: the dead list must count the aged-out entry".into());
    }
    f4_strike_rule(&mut s).await
}

/// pair review 49025a1d (3): a hold adds no strike, and the count resumes after it. Claim, hold,
/// then four more claims is four strikes (not five): alive at max 5. The next claim is the fifth.
async fn f4_strike_rule<S: QueueStore>(s: &mut S) -> Result<(), String> {
    let ch = "inbox:s";
    let m = |x: StoreError| x.to_string();
    s.enqueue_until(ch, id(22), 20_000, 1_000_000).await.map_err(m)?;
    let c = s.claim(ch, "h", 1, 20_000, 10).await.map_err(m)?;
    if c.len() != 1 {
        return Err(format!("f4 strikes: first claim, got {c:?}"));
    }
    s.hold(ch, "h", id(22), 1, 20_001, 10).await.map_err(m)?;
    for n in 2..=5u32 {
        let c = s
            .claim(ch, "h", 1, 20_000 + 100 * (n as i64 - 1), 10)
            .await
            .map_err(m)?;
        if c.len() != 1 || c[0].delivery != n {
            return Err(format!("f4 strikes: claim {n}, got {c:?}"));
        }
    }
    if !s.dead_letter(ch, 5, 20_500).await.map_err(m)?.is_empty() {
        return Err("f4 strikes: a hold must add no strike (dead at 4 claims after a hold)".into());
    }
    s.claim(ch, "h", 1, 20_500, 10).await.map_err(m)?;
    if s.dead_letter(ch, 5, 20_600).await.map_err(m)? != vec![id(22)] {
        return Err("f4 strikes: five claims after the last hold must dead-letter".into());
    }
    Ok(())
}

/// F4 additions to [`no_write_on_reject`]: a rejected `hold` writes nothing, and `mark_held` of
/// a gone entry is accepted and writes nothing.
pub async fn no_write_on_reject_f4<S: QueueStore + Digest>(mut s: S) -> Result<(), String> {
    let m = |x: StoreError| x.to_string();
    s.enqueue_until("inbox:a", id(1), 100, 86_500).await.map_err(m)?;
    let c = s.claim("inbox:a", "a", 1, 110, 60).await.map_err(m)?;
    if c.len() != 1 {
        return Err("setup".into());
    }
    let before = s.digest();
    for (name, r) in [
        (
            "hold by non-holder",
            s.hold("inbox:a", "b", id(1), 1, 120, 60).await.map(|_| ()),
        ),
        (
            "hold stale delivery",
            s.hold("inbox:a", "a", id(1), 2, 120, 60).await.map(|_| ()),
        ),
        (
            "hold unknown msg",
            s.hold("inbox:a", "a", id(2), 1, 120, 60).await.map(|_| ()),
        ),
    ] {
        if r.is_ok() {
            return Err(format!("{name}: expected a rejection"));
        }
        if s.digest() != before {
            return Err(format!("{name}: a rejected operation changed the store"));
        }
    }
    s.mark_held("inbox:a", id(2)).await.map_err(m)?;
    if s.digest() != before {
        return Err("mark_held of an unknown msg changed the store".into());
    }
    // and an accepted hold does change it
    s.hold("inbox:a", "a", id(1), 1, 120, 60).await.map_err(m)?;
    if s.digest() == before {
        return Err("an accepted hold must change the store".into());
    }
    Ok(())
}

/// §8.2 "a failed check writes nothing" (acceptance A0.9): every rejected queue operation leaves
/// the store's digest unchanged.
pub async fn no_write_on_reject<S: QueueStore + Digest>(mut s: S) -> Result<(), String> {
    s.enqueue("inbox:a", id(1), 100).await.map_err(|x| x.to_string())?;
    let c = s.claim("inbox:a", "a", 1, 110, 60).await.map_err(|x| x.to_string())?;
    if c.len() != 1 {
        return Err("setup".into());
    }
    let txn = [7u8; 16];
    s.record_step(&txn, &rec("a", 1, 1, None, id(10), None))
        .await
        .map_err(|x| x.to_string())?;
    let before = s.digest();
    let rejected: Vec<(&str, Result<(), StoreError>)> = vec![
        ("ack by non-holder", s.ack("inbox:a", "b", id(1), 1).await),
        ("ack stale delivery", s.ack("inbox:a", "a", id(1), 2).await),
        ("ack unknown msg", s.ack("inbox:a", "a", id(2), 1).await),
        ("nack by non-holder", s.nack("inbox:a", "b", id(1), 1, 200).await),
        (
            "record_step taken",
            s.record_step(&txn, &rec("a", 1, 2, None, id(11), None)).await,
        ),
        (
            "record_step bad step",
            s.record_step(&txn, &rec("a", 3, 2, Some(id(10)), id(11), None)).await,
        ),
        (
            "record_step bad prev",
            s.record_step(&txn, &rec("a", 2, 2, Some(id(99)), id(11), None)).await,
        ),
        (
            "record_step seq gap",
            s.record_step(&txn, &rec("a", 2, 3, Some(id(10)), id(11), None)).await,
        ),
    ];
    for (name, r) in rejected {
        if r.is_ok() {
            return Err(format!("{name}: expected a rejection"));
        }
        if s.digest() != before {
            return Err(format!("{name}: a rejected operation changed the store"));
        }
    }
    // and an accepted one does change it
    s.record_step(&txn, &rec("a", 2, 2, Some(id(10)), id(11), None))
        .await
        .map_err(|x| x.to_string())?;
    if s.digest() == before {
        return Err("digest must change on an accepted write".into());
    }
    Ok(())
}

/// The ledger chain [`space_changed`] writes along: the head to expect, the next hash to use.
struct Chain {
    head: Option<Hash>,
    next: u8,
}

impl Chain {
    fn take(&mut self) -> Hash {
        let h = [self.next; 32];
        self.next += 1;
        h
    }
}

/// `changed(who, read bit)` for each `(who, want)`.
async fn changed_is<S: SpaceStore>(s: &S, want: [(&str, u64); 4], when: &str) -> Result<(), String> {
    for (who, n) in want {
        let got = s.changed(who, 1).await.map_err(|x| x.to_string())?;
        if got != n {
            return Err(format!("{when}: changed({who}) is {got}, want {n}"));
        }
    }
    Ok(())
}

/// Main-lane write `n` to `space` by `author`: a put of a fresh key, or a leave.
async fn changed_write<S: SpaceStore>(
    s: &mut S,
    ch: &mut Chain,
    space: Hash,
    n: u64,
    author: &str,
    leaves: bool,
) -> Result<(), String> {
    let key = format!("k{n}");
    let mut w = space_write(space, n, None, if leaves { "leave" } else { "put" }, None, ch.head);
    if !leaves {
        w.key = Some(key);
        w.mid = Some([n as u8; 32]);
    }
    w.version = [0x70u8.wrapping_add(n as u8).wrapping_add(space[0]); 32];
    w.author = author.into();
    w.leaves = leaves;
    let hash = ch.take();
    w.ledger.hash = hash;
    let got = s.write(w).await.map_err(|x| x.to_string())?;
    if !matches!(got, SpaceOutcome::Written { .. }) {
        return Err(format!("write {n}: {got:?}"));
    }
    ch.head = Some(hash);
    Ok(())
}

/// §5.8 `spaces_changed` ([`SpaceStore::changed`]), on a fresh store: who counts, and every
/// reason a space does not.
pub async fn space_changed<S: SpaceStore>(mut s: S) -> Result<(), String> {
    let e = |x: StoreError| x.to_string();
    let (a, b, c) = ([0x61; 32], [0x62; 32], [0x63; 32]);
    let mut ch = Chain { head: None, next: 0xd0 };
    for (id, name, notice) in [
        (a, "c-a", NOTICE_PARTIES),
        (b, "c-b", NOTICE_NONE),
        (c, "c-c", NOTICE_SUBSCRIBERS),
    ] {
        let hash = ch.take();
        let made = s
            .create(SpaceCreate {
                id,
                name: name.into(),
                class: "conversation".into(),
                record: b"record".to_vec(),
                // carol holds a right with no read bit
                parties: vec![("alice".into(), 5), ("bob".into(), 1), ("carol".into(), 2)],
                notice,
                ledger: LedgerAppend {
                    expected_head: ch.head,
                    hash,
                    bytes: name.as_bytes().to_vec(),
                },
                seed: None,
            })
            .await
            .map_err(e)?;
        if !matches!(made, SpaceOutcome::Written { .. }) {
            return Err(format!("create {name}: {made:?}"));
        }
        ch.head = Some(hash);
    }
    changed_is(
        &s,
        [("alice", 0), ("bob", 0), ("carol", 0), ("dave", 0)],
        "no writes yet",
    )
    .await?;
    changed_write(&mut s, &mut ch, a, 1, "alice", false).await?;
    changed_is(
        &s,
        [("alice", 0), ("bob", 1), ("carol", 0), ("dave", 0)],
        "alice wrote a",
    )
    .await?;
    changed_write(&mut s, &mut ch, b, 1, "alice", false).await?;
    changed_write(&mut s, &mut ch, c, 1, "alice", false).await?;
    let when = "notice none and subscribers never count";
    changed_is(&s, [("alice", 0), ("bob", 1), ("carol", 0), ("dave", 0)], when).await?;
    if s.mark(&a, "bob", 1).await.map_err(e)? != 1 {
        return Err("mark".into());
    }
    changed_is(
        &s,
        [("alice", 0), ("bob", 0), ("carol", 0), ("dave", 0)],
        "bob's cursor at the head",
    )
    .await?;
    changed_write(&mut s, &mut ch, a, 2, "bob", false).await?;
    changed_is(
        &s,
        [("alice", 1), ("bob", 0), ("carol", 0), ("dave", 0)],
        "bob is the head's author",
    )
    .await?;
    changed_write(&mut s, &mut ch, a, 3, "carol", false).await?;
    changed_is(&s, [("alice", 1), ("bob", 1), ("carol", 0), ("dave", 0)], "carol wrote").await?;
    changed_write(&mut s, &mut ch, a, 4, "bob", true).await?;
    changed_is(&s, [("alice", 1), ("bob", 0), ("carol", 0), ("dave", 0)], "bob left").await?;
    Ok(())
}

async fn changed_in<S: SpaceStore>(s: &S, id: Hash, who: &str) -> Result<bool, String> {
    s.changed_in(&id, who).await.map_err(|x| x.to_string())
}

/// A registry-made space ([`SpaceStore::open_topic`], [`SpaceStore::changed_in`]) on a fresh
/// store: opening is idempotent, never takes another space's id or name, writes no ledger
/// entry and no party row; `changed_in` counts the cursor and the head's author only.
pub async fn space_topic<S: SpaceStore>(mut s: S) -> Result<(), String> {
    let e = |x: StoreError| x.to_string();
    let (t, other) = ([0x71; 32], [0x72; 32]);
    let row = |id: Hash, name: &str| SpaceRow {
        id,
        name: name.into(),
        class: "topic".into(),
        record: b"record".to_vec(),
        ledger: 7,
    };
    for (r, want, when) in [
        (row(t, "qa"), true, "open"),
        (row(t, "qa"), true, "open again"),
        (row(other, "qa"), false, "another id, the same name"),
        (row(t, "qb"), false, "the same id, another name"),
    ] {
        let got = s.open_topic(r, NOTICE_PARTIES).await.map_err(e)?;
        if matches!(got, SpaceOutcome::Written { ledger: 7 }) != want
            || !matches!(got, SpaceOutcome::Written { .. } | SpaceOutcome::Exists)
        {
            return Err(format!("{when}: {got:?}"));
        }
    }
    if s.space(&other).await.map_err(e)?.is_some() || s.space_by_name("qb").await.map_err(e)?.is_some() {
        return Err("a refused open made a row".into());
    }
    match s.head(&t).await.map_err(e)? {
        Some(h) if h.seq == 0 && !h.closed && h.ledger == 7 => {}
        h => return Err(format!("head: {h:?}")),
    }
    if !s.parties(&t).await.map_err(e)?.is_empty() || !s.mine("bob").await.map_err(e)?.is_empty() {
        return Err("open_topic wrote a party row".into());
    }
    if changed_in(&s, t, "bob").await? || s.changed_in(&other, "bob").await.map_err(e)? {
        return Err("changed_in before any write".into());
    }
    // the first write is the ledger's first entry: opening wrote none
    let mut ch = Chain { head: None, next: 0xe0 };
    changed_write(&mut s, &mut ch, t, 1, "alice", false).await?;
    if !changed_in(&s, t, "bob").await? || changed_in(&s, t, "alice").await? {
        return Err("changed_in after alice's write".into());
    }
    // party rows are the conversation's count: a topic is counted by its caller
    if s.changed("bob", 1).await.map_err(e)? != 0 {
        return Err("changed counted a topic".into());
    }
    if s.mark(&t, "bob", 1).await.map_err(e)? != 1 || changed_in(&s, t, "bob").await? {
        return Err("changed_in after bob's mark".into());
    }
    changed_write(&mut s, &mut ch, t, 2, "bob", false).await?;
    if changed_in(&s, t, "bob").await? || !changed_in(&s, t, "alice").await? {
        return Err("changed_in after bob's write".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::*;

    #[test]
    fn reference_stores_pass_the_harness() {
        block_on(queue(MemQueue::default())).unwrap();
        block_on(registry(MemRegistry::default())).unwrap();
        block_on(ledger(MemLedger::default())).unwrap();
        let l = MemLedger::default();
        block_on(space(MemSpace::with_ledger(&l), l)).unwrap();
        block_on(space_changed(MemSpace::with_ledger(&MemLedger::default()))).unwrap();
        block_on(space_topic(MemSpace::with_ledger(&MemLedger::default()))).unwrap();
        block_on(payload(MemPayload::default())).unwrap();
        block_on(blob(MemBlob::default())).unwrap();
        block_on(counter(MemCounter::default())).unwrap();
        block_on(no_write_on_reject(MemQueue::default())).unwrap();
    }

    #[test]
    fn nonce_epoch_moves_on_loss() {
        block_on(async {
            let mut q = MemQueue::with_epoch(1000);
            assert_eq!(q.nonce_epoch().await.unwrap(), 1000);
            assert!(q.nonce_once("a", &[1; 16], 1001, 120).await.unwrap());
            q.lose_nonces(1050);
            assert_eq!(q.nonce_epoch().await.unwrap(), 1050);
            // the set is gone: the bus must refuse ts < 1110 (epoch + 60) itself; the store only reports
            assert!(q.nonce_once("a", &[1; 16], 1051, 120).await.unwrap());
        });
    }
}
