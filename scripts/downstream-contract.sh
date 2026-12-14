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
#        downstream-contract.sh run <kernel checkout> <distribution checkout>
#
# Environment:
#   KERNEL_URL       this repository's URL as the distribution's .gitmodules
#                    lists it (default: https://github.com/$GITHUB_REPOSITORY)
#   AITP_TEST_FOREIGN_NAMES  the distribution's names (required by its tests)
#   DOWNSTREAM_OUT   where a regenerated text golden is written on failure
#                    (default: a new temporary directory)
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
#   4. `cargo test --locked --no-fail-fast --workspace`, without and with the `contract`
#      feature. A failure of the distribution's frozen brand text test
#      writes the regenerated golden file and its diff.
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
  local log="$1" downstream="$2" workspace="$3" golden out
  grep -q 'rendered now:$' "$log" || return 0
  golden="$(git -C "$downstream" ls-files -- "$workspace" | grep '/brand_text_golden\.txt$' | head -n 1)" || true
  out="${DOWNSTREAM_OUT:-$(mktemp -d)}"
  mkdir -p "$out"
  python3 - "$log" "$out/brand_text_golden.txt" <<'PY'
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
print(f"{len(entries)} entries")
PY
  echo "::group::Regenerated text golden (diff against the distribution's ${golden:-golden file})"
  if [ -n "$golden" ]; then
    diff -u "$downstream/$golden" "$out/brand_text_golden.txt" || true
  fi
  echo "::endgroup::"
  local message="the distribution's frozen brand text changed: this kernel commit adds or changes user-facing text. \
If the change is intended, regenerate the distribution's golden when it moves its kernel submodule: \
replace ${golden:-the golden file} with the test's 'rendered now:' lines (written to $out/brand_text_golden.txt; \
the downstream-golden artifact of this run) and check the diff is only the new text."
  echo "::error::$message"
  summary "### Frozen brand text changed" "" "$message" "" '```diff' \
    "$(if [ -n "$golden" ]; then diff -u "$downstream/$golden" "$out/brand_text_golden.txt" || true; fi)" '```'
}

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
  if [ "$status" -ne 0 ]; then
    regenerate_golden "$log" "$downstream" "$workspace"
    die "the distribution's tests failed ($label); see the log above"
  fi
  local ran
  ran="$(grep -Eo '^test result: ok\. [0-9]+ passed' "$log" | awk '{sum += $4} END {print sum + 0}')"
  [ "$ran" -gt 0 ] || die "no test ran ($label)"
  echo "$ran test(s) passed ($label)"
  summary "- $label: $ran test(s) passed"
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

  rm -rf "${downstream:?}/$kernel"
  mkdir -p "$downstream/$kernel"
  git -C "$kernel_checkout" archive --format=tar HEAD | tar -x -C "$downstream/$kernel"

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
  run_tests "$downstream" "$workspace" "workspace"
  run_tests "$downstream" "$workspace" "workspace, contract feature" --features contract
}

case "${1:-}" in
  locate)
    [ "$#" -eq 2 ] || die "usage: $0 locate <distribution checkout>"
    workspace_of "$2"
    ;;
  run)
    [ "$#" -eq 3 ] || die "usage: $0 run <kernel checkout> <distribution checkout>"
    cmd_run "$2" "$3"
    ;;
  *)
    die "usage: $0 locate <distribution checkout> | run <kernel checkout> <distribution checkout>"
    ;;
esac
