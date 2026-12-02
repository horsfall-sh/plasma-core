// SPDX-License-Identifier: AGPL-3.0-only

//! Fault hooks for the a139 T3 acceptance (goldcloaks). Built only with the `t3-faults` cargo
//! feature; without it every hook is a constant no-op and [`ENV_T3_FAULT`] is never read, so a
//! release binary has no fault path at all.
//!
//! [`ENV_T3_FAULT`] is `<name>[:<ms>]`, or several joined by `,`. It is deliberately **not** a
//! handover variable: it passes the step 6 exec unchanged, so a fault set on the old process
//! fires in the successor too. Each hook that fires prints, on stderr,
//!
//! ```text
//! t3-fault <name> start <unix_ms>
//! t3-fault <name> end <unix_ms>
//! ```
//!
//! A pause prints `end` when it resumes; a failure prints `end` before the error is returned,
//! so the harness can time each window from the markers alone.

/// The fault variable, read only in a `t3-faults` build.
pub const ENV_T3_FAULT: &str = "PLASMA_CORE_T3_FAULT";

/// Every hook name the acceptance uses, and whether it takes a `:<ms>` duration.
pub const HOOKS: &[(&str, bool)] = &[
    ("pause-after-hold", true),
    ("fail-step7", false),
    ("fail-whoami", false),
    ("drain-hold", true),
    ("fail-local-after-accept", false),
    ("whoami-delay", true),
];

/// One parsed entry of [`ENV_T3_FAULT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub name: String,
    pub ms: Option<u64>,
}

/// Parses an [`ENV_T3_FAULT`] value. An unknown name, a duration on a hook that takes none, a
/// missing duration, or a bad number is an error: a typo must not silently test nothing.
pub fn parse(value: &str) -> Result<Vec<Fault>, String> {
    let mut out = Vec::new();
    for part in value.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, ms) = match part.split_once(':') {
            Some((n, m)) => (n, Some(m.parse::<u64>().map_err(|e| format!("{part:?}: {e}"))?)),
            None => (part, None),
        };
        let Some(&(_, timed)) = HOOKS.iter().find(|(n, _)| *n == name) else {
            return Err(format!("{part:?}: no such fault hook"));
        };
        if timed != ms.is_some() {
            return Err(format!(
                "{part:?}: {name} {}",
                if timed { "needs :<ms>" } else { "takes no :<ms>" }
            ));
        }
        out.push(Fault { name: name.into(), ms });
    }
    Ok(out)
}

/// The marker line for one edge of a hook, as the harness reads it.
pub fn marker(name: &str, edge: &str, unix_ms: u128) -> String {
    format!("t3-fault {name} {edge} {unix_ms}")
}

#[cfg(feature = "t3-faults")]
mod active {
    use super::{ENV_T3_FAULT, Fault, marker, parse};
    use std::sync::OnceLock;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn faults() -> &'static [Fault] {
        static F: OnceLock<Vec<Fault>> = OnceLock::new();
        F.get_or_init(|| match std::env::var(ENV_T3_FAULT) {
            Err(_) => Vec::new(),
            Ok(v) => parse(&v).unwrap_or_else(|why| {
                // Loud and fatal: a fault run with a bad spec would pass for the wrong reason.
                eprintln!("plasma-core-sidecar: {ENV_T3_FAULT}: {why}");
                std::process::exit(2);
            }),
        })
    }

    fn find(name: &str) -> Option<&'static Fault> {
        faults().iter().find(|f| f.name == name)
    }

    fn edge(name: &str, edge: &str) {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        eprintln!("{}", marker(name, edge, ms));
    }

    pub fn pause(name: &str) {
        if let Some(f) = find(name) {
            edge(name, "start");
            std::thread::sleep(Duration::from_millis(f.ms.unwrap_or(0)));
            edge(name, "end");
        }
    }

    pub fn fail(name: &str) -> Result<(), String> {
        match find(name) {
            None => Ok(()),
            Some(_) => {
                edge(name, "start");
                edge(name, "end");
                Err(format!("t3-fault {name}"))
            }
        }
    }

    pub fn check_env() {
        let _ = faults();
    }
}

/// Holds the caller for the hook's `<ms>` if `name` is set; a no-op otherwise.
pub fn pause(name: &str) {
    #[cfg(feature = "t3-faults")]
    active::pause(name);
    #[cfg(not(feature = "t3-faults"))]
    let _ = name;
}

/// `Err("t3-fault <name>")` if `name` is set, for the caller to fail with as it would on a real
/// error; `Ok` otherwise.
pub fn fail(name: &str) -> Result<(), String> {
    #[cfg(feature = "t3-faults")]
    return active::fail(name);
    #[cfg(not(feature = "t3-faults"))]
    {
        let _ = name;
        Ok(())
    }
}

/// Parses [`ENV_T3_FAULT`] now, exiting `2` on a bad value, so a typo fails at start and not at
/// the hook. A no-op without the feature.
pub fn check_env() {
    #[cfg(feature = "t3-faults")]
    active::check_env();
}
