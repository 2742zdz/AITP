//! Step 2: `<root>/migrate-intent.json`, the environments whose old service
//! was running (rev 6.1 §3 step 2, B1, S6).
//!
//! Only ever grows: each run writes the union of what it reads and what it
//! saw running, so an environment that ran before an interrupted run stays
//! in the set. Reading or parsing failures are errors, never an empty set.

use super::DEFAULT_ID;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::Path;

pub(crate) const INTENT_FILENAME: &str = "migrate-intent.json";
const SCHEMA: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentFile {
    schema: u32,
    running: Vec<String>,
}

/// The recorded set; `Ok(None)` only when the file does not exist.
pub(crate) fn read_intent(root: &Path) -> Result<Option<BTreeSet<String>>> {
    let path = root.join(INTENT_FILENAME);
    // Not followed: a link (dangling or not) or a non-regular file is
    // refused, never read as "no intent".
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() => {
            bail!("{} is not a regular file", path.display());
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
        }
    }
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    parse(&raw)
        .with_context(|| format!("{} is damaged", path.display()))
        .map(Some)
}

fn parse(raw: &[u8]) -> Result<BTreeSet<String>> {
    let file: IntentFile = serde_json::from_slice(raw)?;
    if file.schema != SCHEMA {
        bail!("unknown schema {}", file.schema);
    }
    let mut set = BTreeSet::new();
    for id in file.running {
        if !valid_id(&id) {
            bail!("{id:?} is not an environment id");
        }
        if !set.insert(id.clone()) {
            bail!("{id} is listed twice");
        }
    }
    Ok(set)
}

fn valid_id(id: &str) -> bool {
    id == DEFAULT_ID || crate::environment_scope::environment_product(id).is_some()
}

/// Writes the union of the recorded set and `running` atomically and
/// returns it. Nothing is written when the recorded set cannot be read.
pub(crate) fn record_intent(root: &Path, running: &BTreeSet<String>) -> Result<BTreeSet<String>> {
    if let Some(id) = running.iter().find(|id| !valid_id(id)) {
        bail!("{id:?} is not an environment id");
    }
    let mut set = read_intent(root)?.unwrap_or_default();
    set.extend(running.iter().cloned());
    let mut data = serde_json::to_vec(&IntentFile {
        schema: SCHEMA,
        running: set.iter().cloned().collect(),
    })?;
    data.push(b'\n');
    let path = root.join(INTENT_FILENAME);
    crate::write_bytes_atomic(&path, &data, 0o600)
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(set)
}
