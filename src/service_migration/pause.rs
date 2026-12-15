//! Named points between the migration's side effects, where the 0.2.1
//! harness interrupts `aitp migrate` (rev 6.1 §9 #4: kill it before and
//! after each side effect, then run it again).
//!
//! `<PREFIX>_TEST_MIGRATE_PAUSE=<point>` (the brand's home variable with
//! `_HOME` replaced, e.g. `AITP_TEST_MIGRATE_PAUSE`) makes the run print
//! `paused at <point>` on standard error when it reaches that point and
//! wait there until it is killed; `<point>#<n>` pauses at its n-th
//! occurrence (points inside the per-definition loop repeat). Unset, a
//! point does nothing. Only a build with the `migrate-test-hooks` feature
//! (the 0.2.1 harness's candidate) reads the variable; in a release build
//! a point does nothing at all. Unit tests use [`kill_at`] instead: the
//! run panics at the point, which drops what it holds the way a kill does.
//!
//! The points, in order: `discovered`; `intent`; per old definition
//! `before-stop`, `before-remove`, `after-remove`; `reloaded`; `ports`;
//! `registry` (services.json written, the intent not yet deleted);
//! `switched` (before the supervisor is started).

#[cfg(feature = "migrate-test-hooks")]
static SEEN: std::sync::Mutex<std::collections::BTreeMap<String, u32>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The variable that names the pause point.
#[cfg(any(test, feature = "migrate-test-hooks"))]
pub(crate) fn variable() -> String {
    let home = crate::BRAND.env.home;
    format!(
        "{}_TEST_MIGRATE_PAUSE",
        home.strip_suffix("_HOME").unwrap_or(home)
    )
}

/// Reached `name`: pauses (or, in a unit test, panics) when asked to.
pub(crate) fn point(name: &str) {
    #[cfg(test)]
    {
        let kill = KILL_AT.with(|kill| {
            let mut kill = kill.borrow_mut();
            match kill.as_mut() {
                Some((point, left)) if point == name => {
                    *left -= 1;
                    if *left == 0 {
                        kill.take();
                        return true;
                    }
                    false
                }
                _ => false,
            }
        });
        if kill {
            panic!("killed at {name}");
        }
    }
    #[cfg(feature = "migrate-test-hooks")]
    pause_if_asked(name);
    #[cfg(not(any(test, feature = "migrate-test-hooks")))]
    let _ = name;
}

/// The harness's pause: waits at `name` forever when the variable names it.
#[cfg(feature = "migrate-test-hooks")]
fn pause_if_asked(name: &str) {
    let count = {
        let mut seen = SEEN.lock().unwrap_or_else(|poison| poison.into_inner());
        let count = seen.entry(name.to_string()).or_insert(0);
        *count += 1;
        *count
    };
    let Some(wanted) = std::env::var_os(variable()) else {
        return;
    };
    let wanted = wanted.to_string_lossy();
    let matches = match wanted.split_once('#') {
        Some((point, nth)) => point == name && nth.parse::<u32>().ok() == Some(count),
        None => wanted == name,
    };
    if matches {
        use std::io::Write;
        eprintln!("paused at {wanted}");
        std::io::stderr().flush().ok();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}

#[cfg(test)]
thread_local! {
    static KILL_AT: std::cell::RefCell<Option<(String, u32)>> = const { std::cell::RefCell::new(None) };
}

/// Unit tests: the `nth` time (from 1) this thread reaches `name` from
/// now on, it panics.
#[cfg(test)]
pub(crate) fn kill_at(name: &str, nth: u32) {
    KILL_AT.with(|kill| *kill.borrow_mut() = Some((name.to_string(), nth.max(1))));
}

/// Unit tests: forgets a [`kill_at`] that was not reached.
#[cfg(test)]
pub(crate) fn clear_kill() {
    KILL_AT.with(|kill| kill.borrow_mut().take());
}

/// Unit tests: whether a [`kill_at`] is still waiting.
#[cfg(test)]
pub(crate) fn kill_pending() -> bool {
    KILL_AT.with(|kill| kill.borrow().is_some())
}
