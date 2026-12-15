//! `rotate-secret`: a new local secret in the store and in the Claude Code
//! settings this listener manages, nothing else.
//!
//! - One ordinary store commit (`Op::RotateSecret`, no settings step): the
//!   new secret plus `rotated_from`, the digest of the secret it replaced.
//! - Then the settings write (`store::complete_rotation`): only
//!   `env.CLAUDE_CODE_OAUTH_TOKEN`, and only over exactly the replaced
//!   secret, in settings no other program manages.
//! - Nothing is journaled beyond the store commit itself. A rotation whose
//!   settings write did not happen is derived from the store and the
//!   settings (`store::rotation_pending`: the settings still hold the
//!   secret the store replaced): running `rotate-secret` again then only
//!   finishes the settings write (after recovery, under the same guards);
//!   `init` rewrites the settings with the store's secret as it always
//!   does. Without a proxy confirmation on record (no floor) that state
//!   looks like a replaced store: `profile use <name> --adopt-restored`
//!   repairs it.
//! - The running proxy applies the new store by itself and accepts the
//!   replaced secret for [`PREVIOUS_SECRET_GRACE`] from the moment it
//!   applies the store that set `rotated_from`. Until then the old secret
//!   is the current one.
//!
//! Exit codes: 0 rotated (applied by the running proxy, or the proxy is not
//! running); 2 refused before anything was rotated (the local secret is
//! unchanged; opening the store may still have finished an earlier
//! interrupted operation, as every writer does); 3 not finished: the new
//! secret is saved but the settings were not updated, the running proxy did
//! not confirm it, or another pending operation refused the command; 1 any
//! other error (an unreadable config.json included).

use super::*;
use crate::provider_profiles::PREVIOUS_SECRET_GRACE;
use crate::provider_store::{Rotation, TokenRule};

pub(super) fn run() -> Result<()> {
    let bin = bin();
    let initialization_lock = lock_initialization()?;
    let paths = StoreCtx::current()?;
    if !paths.journal.exists() {
        refuse_replaced_pending_rotation(&paths);
        refuse_another_local_secret(&paths);
    }
    // Recovery (an interrupted commit journal included) and the restore
    // check run here, before the pending state is judged.
    let writer = Writer::open()?;
    if store::rotation_pending(&writer.paths, &writer.store) {
        // A rotation saved earlier whose settings write did not happen:
        // finish it under the same guards, never rotate again.
        println!(
            "finishing the rotation saved as revision {}",
            writer.store.revision
        );
        let rotation = store::complete_rotation(&writer.paths, &writer.store, &writer.config)?;
        let (saved, digest) = ((*writer.store).clone(), writer.digest.clone());
        drop(writer);
        drop(initialization_lock);
        report(&paths, &saved, &digest, rotation);
        return Ok(());
    }
    let Some(current) = writer.store.local_secret.as_ref() else {
        exit_with(
            2,
            &format!("there is no local secret to replace yet; run `{bin} init …` first"),
        );
    };
    if writer.store.active_provider().is_none() {
        exit_with(
            2,
            &format!(
                "no Claude profile is selected; run `{bin} profile use <name>` first (the local secret was not changed)"
            ),
        );
    }
    let mut next = (*writer.store).clone();
    next.local_secret = Some(store::new_local_secret());
    if let Err(reason) = check_settings(&writer, current, &next) {
        exit_with(2, &format!("{reason}; the local secret was not changed"));
    }
    // Trusted from the recorded floor until the proxy confirms it, as an
    // adoption is (`store::commit` keeps it for this operation).
    next.adopted_from = store::read_floor(&writer.paths)
        .map(|floor| floor.adopted_from())
        .or_else(|| writer.store.adopted_from.clone());
    let outcome = store::commit(
        &writer.paths,
        Some((&writer.store, &writer.digest)),
        Op::RotateSecret,
        next,
        None,
        SettingsStep::None,
        writer.listen(),
    )?;
    for warning in &outcome.warnings {
        println!("warning: {warning}");
    }
    let Loaded::Ok(saved, digest) = store::load(&writer.paths.store, writer.listen()) else {
        exit_with(
            3,
            &format!(
                "a new local secret was saved (revision {}), but providers.json cannot be read back; run `{bin} rotate-secret` again",
                outcome.revision
            ),
        );
    };
    let rotation = store::complete_rotation(&writer.paths, &saved, &writer.config)?;
    drop(writer);
    drop(initialization_lock);
    report(&paths, &saved, &digest, rotation);
    Ok(())
}

/// The result of a rotation's settings write, then (done) what the proxy
/// applies.
fn report(paths: &StoreCtx, saved: &Store, digest: &str, rotation: Rotation) {
    let bin = bin();
    let revision = saved.revision;
    match rotation {
        Rotation::Done => {
            let target = Target {
                store_id: saved.store_id.clone(),
                revision,
                digest: digest.to_string(),
                profile: None,
            };
            finish(rotated_line(&target, &wait_applied(&target)));
        }
        Rotation::NotDone(reason) | Rotation::Unknown(reason) => {
            let message = match store::restored_kind(paths, saved, digest) {
                None => format!(
                    "a new local secret is saved (revision {revision}), but Claude Code settings were not updated: {reason}. While they still hold the replaced secret, `{bin} rotate-secret` again only finishes this rotation; `{bin} init …` rewrites the settings"
                ),
                Some(_) => format!(
                    "a new local secret is saved (revision {revision}), but Claude Code settings were not updated: {reason}. With no proxy confirmation on record the store now looks replaced; run `{bin} profile use <name> --adopt-restored` (it issues a secret and writes it to the settings)"
                ),
            };
            exit_with(3, &message);
        }
    }
}

/// A half-finished rotation that the restore check refuses (no floor on
/// record: the store looks replaced) is exit 3 here, as documented, with
/// the repair; `Writer::open` would refuse it the same way with exit 1.
fn refuse_replaced_pending_rotation(paths: &StoreCtx) {
    let bin = bin();
    let Loaded::Ok(saved, digest) = store::load(&paths.store, None) else {
        return;
    };
    if store::rotation_pending(paths, &saved)
        && store::restored_kind(paths, &saved, &digest).is_some()
    {
        exit_with(
            3,
            &format!(
                "a new local secret is saved (revision {}), but Claude Code settings still hold the replaced one. With no proxy confirmation on record the store looks replaced; run `{bin} profile use <name> --adopt-restored` (it issues a secret and writes it to the settings)",
                saved.revision
            ),
        );
    }
}

/// Settings holding a local secret of this program other than the current
/// one (and not a pending rotation's) are refused (exit 2) before the store
/// is opened: with no proxy confirmation on record they would otherwise
/// make the store look replaced (exit 1).
fn refuse_another_local_secret(paths: &StorePaths) {
    let bin = bin();
    let Loaded::Ok(saved, _) = store::load(&paths.store, None) else {
        return;
    };
    let Some(secret) = saved.local_secret.as_ref() else {
        return;
    };
    let Ok(claude) = store::claude_paths() else {
        return;
    };
    if let Some(digest) = store::settings_secret_sha256(&claude.settings_path)
        && digest != store::secret_digest(secret)
        && saved.rotated_from.as_deref() != Some(digest.as_str())
    {
        exit_with(
            2,
            &format!(
                "Claude Code settings {} hold a local secret of {bin} other than the current one; run `{bin} init …` to set them up again (or `{bin} profile use <name> --adopt-restored` if providers.json was restored from a backup); the local secret was not changed",
                claude.settings_path.display()
            ),
        );
    }
}

/// The settings must hold the current secret and accept the new one under
/// the guards of the startup migration (read only, nothing written).
fn check_settings(writer: &Writer, current: &Secret, next: &Store) -> Result<(), String> {
    let bin = bin();
    let paths = store::claude_paths().map_err(|error| format!("{error:#}"))?;
    let path = paths.settings_path.display();
    let raw = match private_file::read_owned(&paths.settings_path) {
        Ok(Some(raw)) => raw,
        Ok(None) => {
            return Err(format!(
                "the Claude Code settings file {path} is missing; run `{bin} init …`"
            ));
        }
        Err(error) => return Err(format!("{error:#}")),
    };
    let settings = parse_json_object_bytes(&paths.settings_path, &raw)
        .map_err(|error| format!("{error:#}"))?;
    if let Some(reason) = coexistence::claude_settings_evidence(&settings) {
        return Err(format!(
            "Claude Code settings {path} are managed by another program ({reason})"
        ));
    }
    let token = settings
        .get("env")
        .and_then(|env| env.get("CLAUDE_CODE_OAUTH_TOKEN"))
        .and_then(Value::as_str);
    if token != Some(current.expose()) {
        return Err(format!(
            "Claude Code settings {path} do not hold {bin}'s current local secret; run `{bin} init …` to set them up again"
        ));
    }
    match store::settings_token_migratable(next, &writer.config, &settings, TokenRule::LocalSecret)
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "Claude Code settings {path} cannot take a new local secret"
        )),
        Err(error) => Err(format!("{error:#}")),
    }
}

fn rotated_line(target: &Target, waited: &Waited) -> ResultLine {
    let bin = bin();
    let revision = target.revision;
    let grace = PREVIOUS_SECRET_GRACE.as_secs();
    match waited {
        Waited::Applied => ResultLine::ok(format!(
            "已更换本机密钥（revision {revision}，代理已生效）。代理从生效时起再接受旧密钥 {grace} 秒，运行中的 Claude Code 通常几秒内会重新读取设置；怀疑旧密钥泄露时，再运行 `{bin} stop` 和 `{bin} start`，旧密钥立即失效"
        )),
        // A later revision is another store state: not a confirmation of
        // this one (as for the profile commands).
        Waited::Superseded {
            revision: current, ..
        } => ResultLine {
            text: format!(
                "已保存新的本机密钥（revision {revision}），但代理当前生效的是之后的 revision {current}，未确认本次更换"
            ),
            code: 3,
        },
        Waited::NotRunning => ResultLine::ok(format!(
            "已更换本机密钥（revision {revision}）；代理未运行，启动后只接受新密钥"
        )),
        other => {
            let line = not_confirmed(revision, &waited_reason(other));
            ResultLine {
                text: format!("{}；代理生效之前，旧密钥仍是当前密钥", line.text),
                code: line.code,
            }
        }
    }
}
