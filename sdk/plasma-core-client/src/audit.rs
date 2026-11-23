// SPDX-License-Identifier: AGPL-3.0-only

//! Audit policy for sealed inbox sends (protocol §6.4).
//!
//! Two inputs, kept apart on purpose:
//! - [`AuditPolicy`] (mode and canary set) comes from deployment config.
//! - [`AuditPins`] come **only** from the `audit_key` entry in this signer's own verified
//!   registry view. They never come from config, and never from the bus's `audit_key_info`
//!   answer, which is a consistency check, not a source.

use std::collections::BTreeSet;

/// `audit_mode` in deployment config (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditMode {
    /// Today: only the single seal (§6.2). An audited frame is `bad_header`.
    #[default]
    Off,
    /// Canary: frame a send only when the sender and the recipient are both in the canary set.
    Accept,
    /// Every sealed send is framed.
    Required,
}

/// Deployment config: the mode and, for `accept`, the agents that already run an audit-aware
/// signer.
///
/// Not built in v0.1.0: the sidecar's `resolve_audit` yields only `Off`, and the bus refuses
/// `accept` and `required` (`config_invalid`). The fields are public for tests; a library user
/// who builds a policy with another mode gets unbuilt, unsupported behaviour, which the bus
/// refuses anyway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditPolicy {
    pub mode: AuditMode,
    pub canary: BTreeSet<String>,
}

impl AuditPolicy {
    /// Whether a send from `snd` to `rcp` is sealed as an audited frame. A recipient outside the
    /// canary would reject the frame (`bad_header`) and the message would dead-letter.
    pub fn frames(&self, snd: &str, rcp: &str) -> bool {
        match self.mode {
            AuditMode::Off => false,
            AuditMode::Accept => self.canary.contains(snd) && self.canary.contains(rcp),
            AuditMode::Required => true,
        }
    }
}

/// One deployment auditor key as pinned from the verified `audit_key` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPin {
    pub akid: [u8; 16],
    /// The X-Wing public key; its SHA-256 is the entry's `pk_hash`.
    pub pk: Vec<u8>,
}

/// The pinned set: the current key, which every new send uses, and during a rotation the
/// retiring one, which received frames may still name (set membership, §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPins {
    pub current: AuditPin,
    pub retiring: Option<AuditPin>,
}

impl AuditPins {
    /// The pinned key named `akid`, if it is in the set.
    pub fn get(&self, akid: &[u8; 16]) -> Option<&AuditPin> {
        std::iter::once(&self.current)
            .chain(self.retiring.as_ref())
            .find(|p| &p.akid == akid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_follows_the_mode_and_the_canary() {
        let mut p = AuditPolicy::default();
        assert!(!p.frames("a", "b"));
        p.mode = AuditMode::Accept;
        p.canary = ["a".to_string()].into();
        assert!(!p.frames("a", "b"), "recipient outside the canary");
        p.canary.insert("b".into());
        assert!(p.frames("a", "b"));
        p.mode = AuditMode::Required;
        assert!(p.frames("x", "y"));
    }
}
