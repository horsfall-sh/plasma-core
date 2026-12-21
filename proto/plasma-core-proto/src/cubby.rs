// SPDX-License-Identifier: AGPL-3.0-only

//! The per-agent cubby (A-305, A-304 design D14, protocol §9.6). Pure rules: the caller passes the
//! owner's stored items (id, ciphertext size, time) and the result of the signature check it already
//! made. The bus holds ciphertext it cannot open; the auditor sees size and time only.

/// Hard cap per agent: 5 MB of stored ciphertext, envelope headers included.
pub const CUBBY_CAP_BYTES: u64 = 5 * 1024 * 1024;
/// What an item is charged on top of its body: its id, time, index entry and row (D14: headers
/// count).
pub const ITEM_OVERHEAD_BYTES: u64 = 256;
/// The most items in one cubby.
pub const CUBBY_ITEMS_MAX: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refuse {
    Full,
    NotOwner,
}

impl Refuse {
    pub fn code(self) -> &'static str {
        match self {
            Refuse::Full => "cubby_full",
            Refuse::NotOwner => "cubby_not_owner",
        }
    }
}

/// One stored item. `id` is random bytes chosen by the sidecar, never a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Item {
    pub id: [u8; 16],
    pub size: u64,
    pub ts: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Put,
    Get,
    List,
    Delete,
}

impl Op {
    pub fn name(self) -> &'static str {
        match self {
            Op::Put => "cubby_put",
            Op::Get => "cubby_get",
            Op::List => "cubby_list",
            Op::Delete => "cubby_delete",
        }
    }
}

/// What the ledger records for a cubby operation: owner, operation, size, time. No id, no label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerEntry {
    pub owner: [u8; 16],
    pub op: Op,
    pub size: u64,
    pub ts: i64,
}

/// Owner only: the request must be signed by the owner's current signing key. No admin, no service.
pub fn check_owner(owner: &[u8; 16], signer: &[u8; 16], signature_valid: bool) -> Result<(), Refuse> {
    if signature_valid && owner == signer {
        Ok(())
    } else {
        Err(Refuse::NotOwner)
    }
}

/// Bytes stored for one owner.
pub fn used(items: &[Item]) -> u64 {
    items.iter().map(|i| i.size).sum()
}

/// The size an item of `body_len` bytes is charged and listed at.
pub fn stored_size(body_len: u64) -> u64 {
    body_len.saturating_add(ITEM_OVERHEAD_BYTES)
}

/// A new item needs a free place; replacing one does not.
pub fn check_count(items: &[Item], id: &[u8; 16]) -> Result<(), Refuse> {
    if items.len() >= CUBBY_ITEMS_MAX && !items.iter().any(|i| &i.id == id) {
        Err(Refuse::Full)
    } else {
        Ok(())
    }
}

/// A put is refused if it would take the owner over the cap; a replace counts as the new size minus
/// the old. A refused put changes nothing.
pub fn check_put(items: &[Item], id: &[u8; 16], new_size: u64) -> Result<(), Refuse> {
    let old = items.iter().find(|i| &i.id == id).map_or(0, |i| i.size);
    let total = used(items).saturating_sub(old).saturating_add(new_size);
    if total > CUBBY_CAP_BYTES {
        Err(Refuse::Full)
    } else {
        Ok(())
    }
}

/// The owner's ids oldest first (ties by id), so a queue is read from the front.
pub fn list_order(items: &[Item]) -> Vec<Item> {
    let mut v = items.to_vec();
    v.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.id.cmp(&b.id)));
    v
}

pub fn ledger_entry(owner: [u8; 16], op: Op, size: u64, ts: i64) -> LedgerEntry {
    LedgerEntry { owner, op, size, ts }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(n: u8, size: u64, ts: i64) -> Item {
        Item { id: [n; 16], size, ts }
    }

    #[test]
    fn put_at_the_cap_is_allowed_and_one_byte_over_is_refused() {
        let items = [item(1, CUBBY_CAP_BYTES - 10, 1)];
        assert_eq!(check_put(&items, &[2; 16], 10), Ok(()));
        assert_eq!(check_put(&items, &[2; 16], 11), Err(Refuse::Full));
    }

    #[test]
    fn replace_counts_new_minus_old() {
        let items = [item(1, CUBBY_CAP_BYTES, 1)];
        assert_eq!(check_put(&items, &[1; 16], CUBBY_CAP_BYTES), Ok(()));
        assert_eq!(check_put(&items, &[1; 16], CUBBY_CAP_BYTES + 1), Err(Refuse::Full));
        assert_eq!(check_put(&items, &[2; 16], 1), Err(Refuse::Full));
    }

    #[test]
    fn an_item_is_charged_for_its_row_and_the_count_is_capped() {
        assert_eq!(stored_size(0), ITEM_OVERHEAD_BYTES);
        assert_eq!(stored_size(u64::MAX), u64::MAX);
        let mut items: Vec<Item> = (0..CUBBY_ITEMS_MAX as u32 - 1)
            .map(|n| {
                let mut id = [0; 16];
                id[..4].copy_from_slice(&n.to_be_bytes());
                Item { id, size: 1, ts: 1 }
            })
            .collect();
        assert_eq!(check_count(&items, &[9; 16]), Ok(()));
        items.push(item(9, 1, 1));
        assert_eq!(check_count(&items, &[8; 16]), Err(Refuse::Full));
        // a replacement takes no new place
        assert_eq!(check_count(&items, &[9; 16]), Ok(()));
    }

    #[test]
    fn owner_only() {
        let a = [1u8; 16];
        let b = [2u8; 16];
        assert_eq!(check_owner(&a, &a, true), Ok(()));
        assert_eq!(check_owner(&a, &b, true), Err(Refuse::NotOwner));
        assert_eq!(check_owner(&a, &a, false), Err(Refuse::NotOwner));
    }

    #[test]
    fn list_is_oldest_first() {
        let l = list_order(&[item(3, 1, 30), item(1, 1, 10), item(2, 1, 10)]);
        let ids: Vec<u8> = l.iter().map(|i| i.id[0]).collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn codes_and_ledger_entry_carry_no_id() {
        assert_eq!(Refuse::Full.code(), "cubby_full");
        assert_eq!(Refuse::NotOwner.code(), "cubby_not_owner");
        let e = ledger_entry([9; 16], Op::Put, 42, 7);
        assert_eq!((e.size, e.ts, e.op.name()), (42, 7, "cubby_put"));
    }
}
