#!/usr/bin/env bash
# Builds and tests a downstream distribution against this kernel.
#
# A distribution carries the kernel as a git submodule whose URL is this
# repository and builds it as a member of its own Cargo workspace (the
# submodule's parent directory). This script replaces the submodule's content
# with a kernel commit and runs the distribution's workspace tests, so a
# kernel change that breaks a distribution shows up before the distribution
# moves its submodule. The distribution's name is not written here: the
# kernel names no distribution (see the downstream workflow).
#
# usage: downstream-contract.sh locate <distribution checkout>
#          prints the distribution's workspace directory (relative path)
#        downstream-contract.sh place <kernel checkout> <distribution checkout>
#          only replaces the submodule's content (`run` does it too)
#        downstream-contract.sh run <kernel checkout> <distribution checkout>
#        downstream-contract.sh report
#          prints the source-contract pin report of a run; exits 1 if any
#
# Environment:
#   KERNEL_URL       this repository's URL as the distribution's .gitmodules
#                    lists it (default: https://github.com/$GITHUB_REPOSITORY)
#   AITP_TEST_FOREIGN_NAMES  the distribution's names (required by its tests)
#   DOWNSTREAM_OUT   where the source-contract pin report and a regenerated
#                    text golden are written (default: a new temporary
#                    directory; set it for `report`)
#   DOWNSTREAM_PIN_TARGETS  regular expression naming the distribution's
#                    source-contract test targets (default: source_contract)
#
# `run` copies the committed tree of the kernel checkout's HEAD (git archive:
# no build output, no untracked file) over the submodule directory, then
#   1. updates only the workspace's own entries in the distribution's
#      Cargo.lock (`cargo update --workspace`: the kernel package's version,
#      and packages a new kernel dependency needs; every package already
#      locked keeps its version) and prints what changed;
#   2. compares the kernel's dependency closure in both lock files with the
#      distribution's own checker, when it has one (a warning: a dependency
#      change is made in the kernel first, the distribution follows);
#   3. runs the distribution's kernel name scan over the copy, when it has
#      one (fails: the public kernel must not name the distribution);
#   4. `cargo test --locked --no-fail-fast --workspace`, without and with
#      the `contract` feature. The build and every test target must pass,
#      except the distribution's source-contract targets: their failures
#      (code or text moved between kernel files, new user-facing text) go
#      to the pin report, with a regenerated text golden, for `report`.
set -euo pipefail

die() {
  echo "::error::$*" >&2
  exit 1
}

normalize_url() {
  local url="${1%/}"
  url="${url%.git}"
  printf '%s' "${url,,}"
}

# The submodule path whose URL is this repository (exactly one).
kernel_path() {
  local downstream="$1" want key url name found=()
  want="$(normalize_url "${KERNEL_URL:-https://github.com/${GITHUB_REPOSITORY:-2742zdz/AITP}}")"
  [ -f "$downstream/.gitmodules" ] || die "$downstream has no .gitmodules"
  while read -r key url; do
    if [ "$(normalize_url "$url")" = "$want" ]; then
      name="${key#submodule.}"
      name="${name%.url}"
      found+=("$(git -C "$downstream" config -f .gitmodules --get "submodule.$name.path")")
    fi
  done < <(git -C "$downstream" config -f .gitmodules --get-regexp '^submodule\..*\.url$')
  [ "${#found[@]}" -eq 1 ] || die "expected one submodule from $want in $downstream/.gitmodules, found ${#found[@]}"
  printf '%s' "${found[0]}"
}

workspace_of() {
  local downstream="$1" kernel
  kernel="$(kernel_path "$downstream")"
  local workspace
  workspace="$(dirname "$kernel")"
  [ -f "$downstream/$workspace/Cargo.toml" ] && [ -f "$downstream/$workspace/Cargo.lock" ] \
    || die "$downstream/$workspace is not a Cargo workspace with a lock file"
  printf '%s' "$workspace"
}

summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n' "$@" >> "$GITHUB_STEP_SUMMARY"
  fi
}

# The lines a failed frozen-text test printed after "rendered now:" (one
# JSON [file, text] pair per line) become the regenerated golden file.
regenerate_golden() {
  local log="$1" downstream="$2" workspace="$3" golden
  grep -q 'rendered now:$' "$log" || return 0
  [ ! -f "$OUT/brand_text_golden.txt" ] || return 0
  golden="$(git -C "$downstream" ls-files -- "$workspace" | grep '/brand_text_golden\.txt$' | head -n 1)" || true
  python3 - "$log" "$OUT/brand_text_golden.txt" <<'PY'
import json, sys
lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
start = max(i for i, line in enumerate(lines) if line.endswith("rendered now:")) + 1
entries = []
for line in lines[start:]:
    try:
        entry = json.loads(line)
    except ValueError:
        break
    if not (isinstance(entry, list) and len(entry) == 2 and all(isinstance(x, str) for x in entry)):
        break
    entries.append(line)
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as handle:
    handle.write("\n".join(entries) + "\n")
print(f"regenerated text golden: {len(entries)} entries")
PY
  {
    echo "### Frozen brand text"
    echo
    echo "New or moved user-facing kernel text changes the distribution's text golden."
    echo "If intended: when the distribution moves its kernel submodule, replace"
    echo "\`${golden:-its brand_text_golden.txt}\` with \`brand_text_golden.txt\` from this run's"
    echo "\`downstream-golden\` artifact (the test's 'rendered now:' lines) and check the diff is only"
    echo "the new or moved text. Diff against the distribution's current golden:"
    echo
    echo '```diff'
    if [ -n "$golden" ]; then
      diff -u --label "current $golden" --label "regenerated" "$downstream/$golden" "$OUT/brand_text_golden.txt" || true
    fi
    echo '```'
    echo
  } >> "$OUT/source-pins.md"
}

# Runs the workspace tests. A failure confined to the distribution's
# source-contract targets (test targets named like DOWNSTREAM_PIN_TARGETS,
# default `source_contract`: they pin which kernel file holds which code or
# text, so a kernel refactor that moves code fails them by design) is
# reported in $OUT/source-pins.md and does not fail the run; a build failure
# or a failure of any other target does.
run_tests() {
  local downstream="$1" workspace="$2" label="$3"
  shift 3
  local log
  log="$(mktemp)"
  echo "::group::cargo test --locked --no-fail-fast --workspace $* ($label)"
  set +e
  cargo test --locked --no-fail-fast --manifest-path "$downstream/$workspace/Cargo.toml" --workspace "$@" 2>&1 | tee "$log"
  local status="${PIPESTATUS[0]}"
  set -e
  echo "::endgroup::"
  local ran
  ran="$(grep -Eo '^test result: (ok|FAILED)\. [0-9]+ passed' "$log" | awk '{sum += $4} END {print sum + 0}')"
  if [ "$status" -eq 0 ]; then
    [ "$ran" -gt 0 ] || die "no test ran ($label)"
    echo "$ran test(s) passed ($label)"
    summary "- $label: $ran test(s) passed"
    return 0
  fi
  regenerate_golden "$log" "$downstream" "$workspace"
  if python3 - "$log" "${DOWNSTREAM_PIN_TARGETS:-source_contract}" "$label" "$OUT/source-pins.md" <<'PY'
import re, sys
log, pattern, label, report = sys.argv[1:5]
lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
pin = re.compile(pattern)
# Failed targets, as cargo names them for a rerun (one target: "error: test
# failed, to rerun pass `-p x --test y`"; several: indented after "error: N
# targets failed:").
targets = []
for line in lines:
    match = re.fullmatch(r"\s*(?:error: test failed, to rerun pass )?`(-p [^`]+)`\s*", line)
    if match and match.group(1) not in targets:
        targets.append(match.group(1))
pins = [t for t in targets if re.search(r"--test \S+$", t) and pin.search(t.split()[-1])]
others = [t for t in targets if t not in pins]
# Each pin target's failed tests and their panic messages (shortened).
sections, current = {}, None
for line in lines:
    running = re.match(r"\s+(?:Running (?:unittests )?|Doc-tests )(\S+)", line)
    if running:
        current = running.group(1)
        continue
    if current and pin.search(current):
        sections.setdefault(current, []).append(line)
with open(report, "a", encoding="utf-8") as out:
    for path, body in sections.items():
        failed = [m.group(1) for l in body if (m := re.fullmatch(r"test (\S+) \.\.\. FAILED", l))]
        if not failed:
            continue
        out.write(f"### Source-contract pins: `{path}` ({label})\n\n")
        out.write("Failed: " + ", ".join(f"`{name}`" for name in failed) + "\n\n```\n")
        for name in failed:
            try:
                at = body.index(f"---- {name} stdout ----")
            except ValueError:
                continue
            block = []
            for l in body[at + 1:]:
                if l.startswith("---- ") or l == "failures:":
                    break
                block.append(l)
            block = [l for l in block if l.strip()]
            if len(block) > 12:
                block = block[:12] + [f"... ({len(block) - 12} more lines)"]
            out.write(f"{name}:\n" + "\n".join("  " + l for l in block) + "\n")
        out.write("```\n\n")
print(f"failed targets ({label}): source-contract pins {pins}, others {others}")
sys.exit(0 if targets and not others else 1)
PY
  then
    echo "::warning::only the distribution's source-contract pins failed ($label); the other $ran passing test(s) and the build are fine"
    summary "- $label: build and behavior tests passed ($ran test(s)); source-contract pins failed (see the informational step)"
    PINS_FAILED=1
    return 0
  fi
  die "the distribution's build or behavior tests failed ($label); see the log above"
}

# Prints the source-contract pin report of a run and exits 1 when there is
# one (an informational step: it does not fail the job).
cmd_report() {
  local report="$OUT/source-pins.md"
  if [ ! -s "$report" ]; then
    echo "the distribution's source-contract pins hold for this kernel"
    return 0
  fi
  local intro="The distribution's source-contract tests pin which kernel file holds which code \
and user-facing text. A kernel refactor that moves code, or new user-facing text, changes them by \
design; nothing here is a build or behavior failure (those fail the previous step). If the change \
is intended, the distribution updates these pins (the found/left values below are what this kernel \
has now) and its text golden when it moves its kernel submodule."
  echo "::warning::source-contract pins of the distribution need updating for this kernel (expected on refactors and new text)"
  echo "$intro"
  echo
  cat "$report"
  summary "## Source-contract pins need updating (informational)" "" "$intro" ""
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat "$report" >> "$GITHUB_STEP_SUMMARY"; fi
  return 1
}

# The committed tree of the kernel checkout's HEAD replaces the submodule.
place_kernel() {
  local kernel_checkout="$1" downstream="$2" kernel
  kernel="$(kernel_path "$downstream")"
  rm -rf "${downstream:?}/$kernel"
  mkdir -p "$downstream/$kernel"
  git -C "$kernel_checkout" archive --format=tar HEAD | tar -x -C "$downstream/$kernel"
}

cmd_run() {
  local kernel_checkout downstream kernel workspace pinned candidate
  kernel_checkout="$(cd "$1" && pwd)"
  downstream="$(cd "$2" && pwd)"
  [ -n "${AITP_TEST_FOREIGN_NAMES:-}" ] || die "AITP_TEST_FOREIGN_NAMES is not set"
  kernel="$(kernel_path "$downstream")"
  workspace="$(workspace_of "$downstream")"
  pinned="$(git -C "$downstream" ls-tree HEAD -- "$kernel" | awk '{print $3}')"
  candidate="$(git -C "$kernel_checkout" rev-parse HEAD)"
  echo "distribution commit: $(git -C "$downstream" rev-parse HEAD)"
  echo "kernel pinned by the distribution: ${pinned:-none}"
  echo "kernel candidate: $candidate"
  summary "## Downstream contract" "" \
    "- distribution commit: \`$(git -C "$downstream" rev-parse HEAD)\`" \
    "- kernel pinned there: \`${pinned:-none}\`" \
    "- kernel candidate: \`$candidate\`"

  place_kernel "$kernel_checkout" "$downstream"

  # 1. Only the workspace's own lock entries move.
  local manifest="$downstream/$workspace/Cargo.toml"
  cargo update --workspace --manifest-path "$manifest"
  echo "::group::Cargo.lock changes"
  git -C "$downstream" diff --stat -- "$workspace/Cargo.lock"
  git -C "$downstream" diff -- "$workspace/Cargo.lock"
  echo "::endgroup::"
  python3 - "$downstream" "$workspace/Cargo.lock" <<'PY'
import re, subprocess, sys
root, path = sys.argv[1], sys.argv[2]
def packages(text):
    found = set()
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M).group(1)
        version = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
        source = re.search(r'^source = "([^"]+)"', block, re.M)
        found.add((name, version, source.group(1) if source else None))
    return found
before = packages(subprocess.run(["git", "-C", root, "show", f"HEAD:{path}"], check=True,
                                 capture_output=True, text=True).stdout)
after = packages(open(f"{root}/{path}", encoding="utf-8").read())
local = sorted(f"{n} {v}" for n, v, s in after - before if s is None)
added = sorted(f"{n} {v}" for n, v, s in after - before if s is not None)
removed = sorted(f"{n} {v}" for n, v, s in before - after if s is not None)
print(f"lock: workspace entries now {local or 'unchanged'}")
if added or removed:
    print(f"::warning::the kernel needs packages the distribution does not lock yet: added {added}, removed {removed}")
PY

  # 2. The distribution's own lock closure check, when it has one.
  local checker
  checker="$(git -C "$downstream" ls-files | grep '/check-kernel-submodule\.py$' | head -n 1)" || true
  if [ -n "$checker" ]; then
    python3 - "$downstream" "$downstream/$checker" <<'PY' || true
import importlib.util, pathlib, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("checker", sys.argv[2])
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
if not hasattr(checker, "check_locks"):
    print("::warning::the distribution's submodule checker has no check_locks; lock closure not compared")
    sys.exit(0)
findings = checker.check_locks(pathlib.Path(sys.argv[1]))
for finding in findings:
    print(f"::warning::{finding}")
if not findings:
    print("lock: the kernel resolves to the same packages in both lock files")
PY
  else
    echo "the distribution has no submodule checker; lock closure not compared"
  fi

  # 3. The distribution's name scan over the kernel copy, when it has one.
  local scanner
  scanner="$(git -C "$downstream" ls-files | grep '/scan-kernel-names\.py$' | head -n 1)" || true
  if [ -n "$scanner" ]; then
    python3 "$downstream/$scanner" "$downstream/$kernel" \
      || die "the distribution's name scan found its names in this kernel (findings above)"
    echo "name scan: clean"
    summary "- name scan: clean"
  else
    echo "the distribution has no kernel name scan"
  fi

  # 4. The workspace tests.
  PINS_FAILED=0
  run_tests "$downstream" "$workspace" "workspace"
  run_tests "$downstream" "$workspace" "workspace, contract feature" --features contract
  if [ "$PINS_FAILED" -eq 1 ]; then
    echo "build and behavior tests passed; source-contract pins need updating (report: $OUT/source-pins.md)"
  fi
}

OUT="${DOWNSTREAM_OUT:-$(mktemp -d)}"
mkdir -p "$OUT"

case "${1:-}" in
  report)
    cmd_report
    ;;
  locate)
    [ "$#" -eq 2 ] || die "usage: $0 locate <distribution checkout>"
    workspace_of "$2"
    ;;
  place)
    [ "$#" -eq 3 ] || die "usage: $0 place <kernel checkout> <distribution checkout>"
    place_kernel "$2" "$3"
    ;;
  run)
    [ "$#" -eq 3 ] || die "usage: $0 run <kernel checkout> <distribution checkout>"
    cmd_run "$2" "$3"
    ;;
  *)
    die "usage: $0 locate <distribution checkout> | run <kernel checkout> <distribution checkout> | report"
    ;;
esac
