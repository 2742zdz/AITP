#!/usr/bin/env bash
# AITP installer for Linux and macOS (bash 3.2 or later).
#
#   curl -fsSL https://github.com/2742zdz/AITP/releases/latest/download/setup.sh | bash -s -- \
#       --base-url https://gateway.example.com --api-key '<api_key>'
#
# Downloads aitp-manifest.json of the latest GitHub release, checks it,
# downloads the program for this platform from that same release (by its
# version, so a release published meanwhile cannot mix in), checks its size
# and SHA-256 against the manifest, installs it atomically (default
# ~/.local/bin/aitp), then runs `aitp init`, which configures Claude Code and
# starts (or refreshes) the local proxy service, and then `aitp migrate`,
# which moves the local proxies of every environment onto the one local
# service. Setup succeeds only when `aitp migrate` exits with 0; with
# --install-only, --no-start or AITP_SKIP_START=1 it does not run (setup then
# says to run `aitp migrate`).
#
# Trust: the manifest and the program are trusted because they come over
# HTTPS from GitHub. This script does not check the manifest's minisign
# signature; `aitp update` does (see README).
#
# --proxy http://[user:password@]host:port is used only for these downloads
# (handed to curl in a config on standard input, so the URL is in no
# command line); it is never printed or stored, and `aitp init` does not get
# it. AITP's own traffic follows `aitp upstream-proxy` (default: the system
# proxy).
#
# For tests only: --download-base URL (or AITP_SETUP_DOWNLOAD_BASE) reads the
# manifest and the program from one flat directory instead, and
# AITP_SETUP_RELEASES_URL replaces https://github.com/2742zdz/AITP/releases.
#
# Everything runs from main() at the end, so `curl ... | bash` executes only
# a completely received script, and no command reads the rest of the script
# from standard input.

# Arguments (an API key, a proxy with a password) must never be traced or
# exported to child processes: tracing and allexport, from `bash -x`/`-a` or
# an inherited SHELLOPTS, are turned off before any of them is expanded.
set +o xtrace +o allexport
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: setup.sh --base-url URL --api-key KEY [options]

  --base-url URL       The Gateway base URL (passed to `aitp init`).
  --api-key KEY        The Gateway API key. Omitted: asked for on the terminal.
  --install-dir DIR    Install directory (default: ~/.local/bin).
  --no-start           Configure, but do not start the local proxy service
                       and do not run `aitp migrate` (run it later).
  --codex              Also configure Codex (`aitp init-codex`).
  --codex-only         Only configure Codex (`aitp init-codex`); do not
                       configure Claude Code, Antigravity or Grok.
  --grok-only          Only configure Grok (`aitp init-grok`); do not
                       configure Claude Code, Codex or Antigravity.
  --grok-replace       Pass --replace to `aitp init-grok` (requires
                       --grok-only).
  --antigravity-only   Only configure Antigravity Gateway mode
                       (`aitp init-antigravity`); do not configure Claude Code,
                       Codex or Grok.
  --antigravity        Also configure Antigravity Gateway mode
                       (`aitp init-antigravity`). Requires
                       --antigravity-api-key.
  --antigravity-api-key KEY
                       API key for Antigravity Gateway mode (visible in
                       process argv while `aitp init-antigravity` runs).
  --antigravity-replace
                       Pass --replace to `aitp init-antigravity`.
  --install-only       Only install or update the program; configure nothing
                       and do not run `aitp migrate`
                       (--base-url and --api-key are then optional).
  --proxy URL          Download through this HTTP proxy
                       (http://host:port or http://user:password@host:port).
                       Only for the download: AITP itself then follows
                       `aitp upstream-proxy` (default: the system proxy).
  --verbose            Show every step (default: a short summary; warnings
                       and errors are always shown).
  -h, --help           Show this help.

AITP is downloaded from the latest release of https://github.com/2742zdz/AITP.
Environment (lower precedence than the flags): AITP_INSTALL_DIR.
EOF
}

say() {
  printf 'aitp-setup: %s\n' "$*" >&2
}

# A step shown only with --verbose (main's local `verbose`).
detail() {
  [ "${verbose:-0}" = 0 ] || say "$@"
}

# A line of the short summary, without the prefix.
note() {
  printf '%s\n' "$*" >&2
}

die() {
  say "error: $*"
  exit 1
}

GITHUB_RELEASES="https://github.com/2742zdz/AITP/releases"
MANIFEST_NAME="aitp-manifest.json"
MANIFEST_LIMIT=1048576
PROGRAM_MIN=1048576
PROGRAM_MAX=67108864
VERSION_PATTERN='(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})'
ASSET_NAME_PATTERN='[A-Za-z0-9][A-Za-z0-9._-]*'
ENTRY_PATTERN='\{"sha256":"[0-9a-f]{64}","size":(0|[1-9][0-9]{0,9})\}'

# --- small helpers ----------------------------------------------------------

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
  else
    die "no SHA-256 tool found (sha256sum, shasum or openssl)"
  fi
}

file_size() {
  wc -c <"$1" | tr -d '[:space:]'
}

strip_slashes() {
  local url="$1"
  while [ "${url%/}" != "${url}" ]; do url="${url%/}"; done
  printf '%s\n' "${url}"
}

# An absolute http(s) URL without credentials, query, fragment or spaces.
check_url() {
  local what="$1" url="$2"
  if ! printf '%s\n' "${url}" | grep -Eq '^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(/[^[:space:]?#]*)?$'; then
    die "${what} is not an http(s) URL without credentials, query or fragment (the value is not shown)"
  fi
  [ "$(printf '%s\n' "${url}" | wc -l | tr -d '[:space:]')" = 1 ] || die "${what} is not a single line"
}

url_host() {
  printf '%s\n' "$1" | sed -E 's#^[a-z]+://(\[[^]]*\]|[^/:]*).*$#\1#'
}

# Plain http only to this machine (tests), or with AITP_SETUP_ALLOW_HTTP=1.
check_download_scheme() {
  case "$1" in
    https://*) return 0 ;;
  esac
  case "$(url_host "$1")" in
    127.0.0.1|localhost|"[::1]") return 0 ;;
  esac
  [ "${AITP_SETUP_ALLOW_HTTP:-}" = 1 ] && return 0
  die "refusing to download over plain http from $1"
}

# --proxy: http://[user:password@]host:port. The value is never printed (it
# may hold a password); it has no quote, backslash or space, so it can be
# written into a double-quoted curl config value as it is.
check_proxy() {
  local port
  if ! printf '%s\n' "$1" | grep -Eq "^http://([A-Za-z0-9._~%!\$&'()*+,;=:-]+@)?([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}/?\$"; then
    die "--proxy must be http://host:port or http://user:password@host:port (the value is not shown)"
  fi
  [ "$(printf '%s\n' "$1" | wc -l | tr -d '[:space:]')" = 1 ] || die "--proxy is not a single line"
  port="${1%/}"
  port="${port##*:}"
  # Digits only before any numeric test: `[` would echo a non-number (which
  # can be part of the password) in its error.
  case "${port}" in
    '' | *[!0-9]*) die "--proxy has no valid port (the value is not shown)" ;;
  esac
  if [ "${#port}" -gt 5 ] || [ "${port}" -lt 1 ] || [ "${port}" -gt 65535 ]; then
    die "--proxy has no valid port (the value is not shown)"
  fi
}

# download URL FILE LIMIT (through main's local `download_proxy` when set)
download() {
  local protocols='=https' status
  case "$1" in
    http://*) protocols='=http,https' ;;
  esac
  if [ -n "${download_proxy:-}" ]; then
    # The proxy reaches curl as a config on standard input, never in its
    # arguments; `noproxy = ""` makes it apply despite NO_PROXY. -q (first)
    # skips ~/.curlrc (which could trace the proxy credentials to a file),
    # and without -S curl prints no error of its own: some quote the proxy
    # URL with its password. The exit status says what failed.
    status=0
    printf 'proxy = "%s"\nnoproxy = ""\n' "${download_proxy}" |
      curl -q -K - -fsL --proto "${protocols}" --proto-redir "${protocols}" --retry 2 \
        --connect-timeout 20 --max-filesize "$3" -o "$2" "$1" || status=$?
    [ "${status}" = 0 ] ||
      die "download failed: $1 (through the proxy given with --proxy; curl exit status ${status}, see https://curl.se/libcurl/c/libcurl-errors.html)"
  else
    curl -fsSL --proto "${protocols}" --proto-redir "${protocols}" --retry 2 \
      --connect-timeout 20 --max-filesize "$3" -o "$2" "$1" </dev/null ||
      die "download failed: $1"
  fi
  [ -f "$2" ] || die "download failed: $1"
  [ "$(file_size "$2")" -le "$3" ] || die "$1 is larger than $3 bytes"
}

# Compares two X.Y.Z versions; prints -1, 0 or 1.
compare_versions() {
  local IFS=.
  # shellcheck disable=SC2206
  local left=($1) right=($2) index
  for index in 0 1 2; do
    if [ "${left[index]}" -lt "${right[index]}" ]; then echo -1; return; fi
    if [ "${left[index]}" -gt "${right[index]}" ]; then echo 1; return; fi
  done
  echo 0
}

# The version an aitp program reports ("aitp X.Y.Z"), or nothing.
program_version() {
  local output
  output="$("$1" --version 2>/dev/null </dev/null)" || return 0
  if printf '%s\n' "${output}" | grep -Eqx "aitp ${VERSION_PATTERN}"; then
    printf '%s\n' "${output#aitp }"
  fi
}

platform_asset() {
  local system architecture
  case "$(uname -s)" in
    Linux) system=linux ;;
    Darwin) system=macos ;;
    *) die "unsupported operating system $(uname -s); on Windows use setup.ps1" ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) architecture=x86_64 ;;
    arm64|aarch64) architecture=aarch64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac
  # An x86_64 shell under Rosetta on Apple silicon: install the native program.
  if [ "${system}" = macos ] && [ "${architecture}" = x86_64 ] &&
    [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
    architecture=aarch64
  fi
  printf 'aitp-%s-%s\n' "${system}" "${architecture}"
}

# Checks the manifest at $1 (the canonical form the release writes: one line
# of sorted, compact JSON) and sets release_version, expected_sha256 and
# expected_size for asset $2.
read_manifest() {
  local manifest="$1" asset="$2" entry entries count
  [ "$(file_size "${manifest}")" -gt 0 ] || die "the manifest is empty"
  [ "$(tail -c 1 "${manifest}" | od -An -tx1 | tr -d '[:space:]')" = 0a ] ||
    die "the manifest does not end with a line break"
  [ "$(wc -l <"${manifest}" | tr -d '[:space:]')" = 1 ] || die "the manifest is not a single line"
  entries="\"${ASSET_NAME_PATTERN}\":${ENTRY_PATTERN}"
  grep -Eqx "\\{\"assets\":\\{${entries}(,${entries})*\\},\"distribution\":\"aitp\",\"manifest_schema\":1,\"version\":\"${VERSION_PATTERN}\"\\}" "${manifest}" ||
    die "the manifest is not an AITP release manifest (schema 1, distribution aitp)"
  # Every asset name once (as the release tools and the program require).
  [ -z "$(grep -Eo "[{,]\"${ASSET_NAME_PATTERN}\":\\{\"sha256\"" "${manifest}" | cut -c2- | sort | uniq -d)" ] ||
    die "the manifest lists an asset twice"
  release_version="$(sed -E 's/^.*,"version":"([^"]*)"\}$/\1/' "${manifest}")"
  entry="$(grep -Eo "[{,]\"${asset}\":${ENTRY_PATTERN}" "${manifest}" || true)"
  count="$(printf '%s' "${entry}" | grep -c . || true)"
  [ "${count}" = 1 ] || die "the manifest lists ${asset} ${count} times (expected once); this platform may not be released"
  expected_sha256="$(printf '%s\n' "${entry}" | sed -E 's/^.*"sha256":"([0-9a-f]{64})".*$/\1/')"
  expected_size="$(printf '%s\n' "${entry}" | sed -E 's/^.*"size":([0-9]+)\}$/\1/')"
  if [ "${expected_size}" -lt "${PROGRAM_MIN}" ] || [ "${expected_size}" -gt "${PROGRAM_MAX}" ]; then
    die "the manifest gives ${asset} a size of ${expected_size} bytes, not between ${PROGRAM_MIN} and ${PROGRAM_MAX}"
  fi
}

# Removed on exit: the work directory and a staged file not yet renamed.
cleanup_work=""
staged=""
# Key-bearing variables cleared on exit even on error (`N1`).
_cleanup_init_args=()
_cleanup_codex_args=()
_cleanup_grok_args=()
_cleanup_agy_args=()
cleanup() {
  api_key=""
  agy_api_key=""
  _cleanup_init_args=()
  _cleanup_codex_args=()
  _cleanup_grok_args=()
  _cleanup_agy_args=()
  [ -z "${cleanup_work}" ] || rm -rf -- "${cleanup_work}"
  [ -z "${staged}" ] || rm -f -- "${staged}"
}

# --- main -------------------------------------------------------------------

main() {
  local base_url="" have_key=0 have_agy_key=0
  local +x api_key="" agy_api_key=""
  local download_base="${AITP_SETUP_DOWNLOAD_BASE:-}" install_dir="${AITP_INSTALL_DIR:-}"
  local releases="${AITP_SETUP_RELEASES_URL:-${GITHUB_RELEASES}}"
  local no_start=0 codex=0 codex_only=0 grok_only=0 grok_replace=0
  local antigravity=0 antigravity_only=0 antigravity_replace=0
  local install_only=0 verbose=0 proxy_given=0
  # Not exported, whatever the caller's environment holds under that name:
  # the proxy must not reach `aitp init` through the environment.
  local +x download_proxy=""

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base-url|--api-key|--antigravity-api-key|--download-base|--install-dir|--proxy)
        [ "$#" -ge 2 ] || die "missing value for $1"
        case "$1" in
          --base-url) base_url="$2" ;;
          --api-key) api_key="$2"; have_key=1 ;;
          --antigravity-api-key) agy_api_key="$2"; have_agy_key=1 ;;
          --download-base) download_base="$2" ;;
          --install-dir) install_dir="$2" ;;
          --proxy) download_proxy="$2"; proxy_given=1 ;;
        esac
        shift 2
        ;;
      --base-url=*) base_url="${1#*=}"; shift ;;
      --api-key=*) api_key="${1#*=}"; have_key=1; shift ;;
      --antigravity-api-key=*) agy_api_key="${1#*=}"; have_agy_key=1; shift ;;
      --download-base=*) download_base="${1#*=}"; shift ;;
      --install-dir=*) install_dir="${1#*=}"; shift ;;
      --proxy=*) download_proxy="${1#*=}"; proxy_given=1; shift ;;
      --no-start) no_start=1; shift ;;
      --codex) codex=1; shift ;;
      --codex-only) codex_only=1; shift ;;
      --grok-only) grok_only=1; shift ;;
      --grok-replace) grok_replace=1; shift ;;
      --antigravity) antigravity=1; shift ;;
      --antigravity-only) antigravity_only=1; shift ;;
      --antigravity-replace) antigravity_replace=1; shift ;;
      --install-only) install_only=1; shift ;;
      --verbose) verbose=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *)
        usage >&2
        # Only an option name, never a value (it may be a key or a password).
        if printf '%s\n' "$1" | grep -Eqx -- '--?[A-Za-z][A-Za-z0-9-]*(=.*)?'; then
          die "unknown option: ${1%%=*}"
        fi
        die "unexpected argument (the value is not shown); did an option before it miss its value?"
        ;;
    esac
  done

  # Pre-download validation matrix for platform-selection flags (`B14`).
  if [ "${install_only}" = 1 ]; then
    [ "${codex_only}" = 0 ] || die "--codex-only cannot be used with --install-only"
    [ "${grok_only}" = 0 ] || die "--grok-only cannot be used with --install-only"
    [ "${grok_replace}" = 0 ] || die "--grok-replace cannot be used with --install-only"
    [ "${antigravity}" = 0 ] || die "--antigravity cannot be used with --install-only"
    [ "${antigravity_only}" = 0 ] || die "--antigravity-only cannot be used with --install-only"
    [ "${have_agy_key}" = 0 ] || die "--antigravity-api-key cannot be used with --install-only"
    [ "${antigravity_replace}" = 0 ] || die "--antigravity-replace cannot be used with --install-only"
  fi
  if [ "${codex_only}" = 1 ]; then
    [ "${codex}" = 0 ] || die "--codex-only cannot be used with --codex"
    [ "${grok_only}" = 0 ] || die "--codex-only cannot be used with --grok-only"
    [ "${grok_replace}" = 0 ] || die "--codex-only cannot be used with --grok-replace"
    [ "${antigravity}" = 0 ] || die "--codex-only cannot be used with --antigravity"
    [ "${antigravity_only}" = 0 ] || die "--codex-only cannot be used with --antigravity-only"
    [ "${have_agy_key}" = 0 ] || die "--codex-only cannot be used with --antigravity-api-key"
    [ "${antigravity_replace}" = 0 ] || die "--codex-only cannot be used with --antigravity-replace"
  fi
  if [ "${grok_only}" = 1 ]; then
    [ "${codex}" = 0 ] || die "--grok-only cannot be used with --codex"
    [ "${antigravity}" = 0 ] || die "--grok-only cannot be used with --antigravity"
    [ "${antigravity_only}" = 0 ] || die "--grok-only cannot be used with --antigravity-only"
    [ "${have_agy_key}" = 0 ] || die "--grok-only cannot be used with --antigravity-api-key"
    [ "${antigravity_replace}" = 0 ] || die "--grok-only cannot be used with --antigravity-replace"
  fi
  if [ "${grok_only}" = 0 ] && [ "${grok_replace}" = 1 ]; then
    die "--grok-replace requires --grok-only"
  fi
  if [ "${antigravity_only}" = 1 ]; then
    [ "${codex}" = 0 ] || die "--antigravity-only cannot be used with --codex"
    [ "${antigravity}" = 0 ] || die "--antigravity-only cannot be used with --antigravity"
    if [ "${have_key}" = 1 ] && [ "${have_agy_key}" = 1 ] && [ "${api_key}" != "${agy_api_key}" ]; then
      die "--api-key and --antigravity-api-key conflict (values not shown)"
    fi
  fi
  if [ "${antigravity}" = 1 ] && [ "${have_agy_key}" = 0 ]; then
    die "--antigravity requires --antigravity-api-key"
  fi
  if [ "${antigravity}" = 0 ] && [ "${antigravity_only}" = 0 ]; then
    [ "${have_agy_key}" = 0 ] || die "--antigravity-api-key requires --antigravity or --antigravity-only"
    [ "${antigravity_replace}" = 0 ] || die "--antigravity-replace requires --antigravity or --antigravity-only"
  fi

  if [ "${install_only}" = 0 ]; then
    [ -n "${base_url}" ] || { usage >&2; die "--base-url is required"; }
  fi
  [ -z "${base_url}" ] || check_url "--base-url" "${base_url}"
  [ "${proxy_given}" = 0 ] || check_proxy "${download_proxy}"
  # macOS: setup writes the current user's profile and loads a LaunchAgent in
  # that user's login session; root has neither (launchctl gui/0 fails).
  # Without a working `id`, bash's own EUID decides (never "not root").
  if [ "${install_only}" = 0 ] && [ "$(uname -s)" = Darwin ] &&
    [ "$(id -u 2>/dev/null || printf '%s' "${EUID}")" = 0 ]; then
    die "do not run setup as root (or with sudo) on macOS: leave the root shell (exit) or drop sudo, then run the same command as your normal macOS user"
  fi

  # The manifest of the latest release; the program comes from the release
  # the manifest names (or, for tests, both from one flat directory).
  local manifest_url asset_base=""
  if [ -n "${download_base}" ]; then
    download_base="$(strip_slashes "${download_base}")"
    check_url "the download base" "${download_base}"
    check_download_scheme "${download_base}"
    manifest_url="${download_base}/${MANIFEST_NAME}"
    asset_base="${download_base}"
  else
    releases="$(strip_slashes "${releases}")"
    check_url "the releases URL" "${releases}"
    check_download_scheme "${releases}"
    manifest_url="${releases}/latest/download/${MANIFEST_NAME}"
  fi

  if [ "${install_only}" = 0 ] && [ "${antigravity_only}" = 1 ] && [ "${have_agy_key}" = 0 ] && [ "${have_key}" = 1 ]; then
    agy_api_key="${api_key}"
    have_agy_key=1
  fi
  if [ "${install_only}" = 0 ] && [ "${antigravity_only}" = 0 ] && [ "${have_key}" = 0 ]; then
    if { : </dev/tty; } 2>/dev/null; then
      printf 'API key for %s: ' "${base_url}" >/dev/tty
      IFS= read -r -s api_key </dev/tty || true
      printf '\n' >/dev/tty
    else
      die "--api-key is required (no terminal to ask for it)"
    fi
  fi
  if [ "${install_only}" = 0 ] && [ "${antigravity_only}" = 1 ] && [ "${have_agy_key}" = 0 ]; then
    if { : </dev/tty; } 2>/dev/null; then
      printf 'Antigravity Gateway API key for %s: ' "${base_url}" >/dev/tty
      IFS= read -r -s agy_api_key </dev/tty || true
      printf '\n' >/dev/tty
    else
      die "--antigravity-api-key (or --api-key) is required (no terminal to ask for it)"
    fi
  fi
  if [ "${install_only}" = 0 ] && [ "${antigravity_only}" = 0 ]; then
    case "${api_key}" in
      ''|*[![:space:]]*) ;;
      *) api_key="" ;;
    esac
    [ -n "${api_key}" ] || die "the API key is empty"
    case "${api_key}" in
      *$'\n'*|*$'\r'*) die "the API key must be a single line" ;;
    esac
  fi
  if [ "${install_only}" = 0 ] && { [ "${antigravity}" = 1 ] || [ "${antigravity_only}" = 1 ]; }; then
    case "${agy_api_key}" in
      ''|*[![:space:]]*) ;;
      *) agy_api_key="" ;;
    esac
    [ -n "${agy_api_key}" ] || die "the Antigravity API key is empty"
    case "${agy_api_key}" in
      *$'\n'*|*$'\r'*) die "the Antigravity API key must be a single line" ;;
    esac
  fi

  [ -n "${install_dir}" ] || install_dir="${HOME:?HOME is not set}/.local/bin"
  case "${install_dir}" in
    /*) ;;
    *) install_dir="$(pwd)/${install_dir}" ;;
  esac

  command -v curl >/dev/null 2>&1 || die "curl is required"
  local asset install_path backup_path work candidate
  asset="$(platform_asset)"
  install_path="${install_dir}/aitp"
  backup_path="${install_dir}/aitp-previous"

  work="$(mktemp -d "${TMPDIR:-/tmp}/aitp-setup.XXXXXX")"
  cleanup_work="${work}"
  trap cleanup EXIT
  candidate="${work}/${asset}"

  detail "release manifest: ${manifest_url}"
  download "${manifest_url}" "${work}/${MANIFEST_NAME}" "${MANIFEST_LIMIT}"
  release_version="" expected_sha256="" expected_size=""
  read_manifest "${work}/${MANIFEST_NAME}" "${asset}"
  [ -n "${asset_base}" ] || asset_base="${releases}/download/v${release_version}"
  detail "latest release: aitp ${release_version} (${asset})"

  mkdir -p -- "${install_dir}"
  [ ! -L "${install_path}" ] || die "refusing to install over a symbolic link: ${install_path}"
  if [ -e "${install_path}" ] && [ ! -f "${install_path}" ]; then
    die "not a regular file: ${install_path}"
  fi

  local updated=0 installed_version="" final_version="${release_version}"
  if [ -f "${install_path}" ] && [ "$(sha256_file "${install_path}")" = "${expected_sha256}" ]; then
    detail "aitp ${release_version} is already installed at ${install_path}; download skipped"
    [ -x "${install_path}" ] || chmod 0755 "${install_path}"
  else
    if [ -f "${install_path}" ] && [ -x "${install_path}" ]; then
      installed_version="$(program_version "${install_path}")"
    fi
    if [ -n "${installed_version}" ] && [ "$(compare_versions "${installed_version}" "${release_version}")" = 1 ]; then
      detail "aitp ${installed_version} at ${install_path} is newer than ${release_version}; keeping it"
      final_version="${installed_version}"
    else
      detail "downloading ${asset_base}/${asset} (${expected_size} bytes)"
      [ "${verbose}" = 1 ] || note "Installing AITP ${release_version} ..."
      download "${asset_base}/${asset}" "${candidate}" "${expected_size}"
      [ "$(file_size "${candidate}")" = "${expected_size}" ] ||
        die "${asset} has $(file_size "${candidate}") bytes, the manifest says ${expected_size}; nothing installed"
      [ "$(sha256_file "${candidate}")" = "${expected_sha256}" ] ||
        die "${asset} does not match the manifest's SHA-256; nothing installed"
      chmod 0755 "${candidate}"
      [ "$(program_version "${candidate}")" = "${release_version}" ] ||
        die "the downloaded program does not report version ${release_version}; nothing installed"

      if [ -f "${install_path}" ]; then
        staged="$(mktemp "${install_dir}/.aitp.install.XXXXXX")"
        cp -- "${install_path}" "${staged}"
        chmod 0755 "${staged}"
        # Replace the entry itself, never write through a link.
        [ ! -L "${backup_path}" ] || rm -f -- "${backup_path}"
        [ ! -d "${backup_path}" ] || die "not a file: ${backup_path}"
        mv -f -- "${staged}" "${backup_path}"
        staged=""
      fi
      staged="$(mktemp "${install_dir}/.aitp.install.XXXXXX")"
      cp -- "${candidate}" "${staged}"
      chmod 0755 "${staged}"
      mv -f -- "${staged}" "${install_path}"
      staged=""
      updated=1
      if [ -n "${installed_version}" ]; then
        detail "updated ${install_path} from aitp ${installed_version} to ${release_version} (previous program: ${backup_path})"
      else
        detail "installed aitp ${release_version} at ${install_path}"
      fi
    fi
  fi

  local on_path=0
  case ":${PATH:-}:" in
    *":${install_dir}:"*|*":${install_dir}/:"*) on_path=1 ;;
  esac

  # AITP_SKIP_START=1 skips the start as --no-start does.
  local started=1
  if [ "${no_start}" = 1 ] || [ "${AITP_SKIP_START:-}" = 1 ]; then started=0; fi

  local aitp_command=aitp
  [ "${on_path}" = 1 ] || aitp_command="${install_path}"

  if [ "${install_only}" = 1 ]; then
    detail "done (--install-only: nothing configured)"
  else
    local skip_start="${AITP_SKIP_START:-}"
    local first_init=1
    local init_updated
    [ "${no_start}" = 0 ] || skip_start=1
    if [ "${codex_only}" = 1 ]; then
      init_updated=0
      if [ "${first_init}" = 1 ]; then init_updated="${updated}"; first_init=0; fi
      _cleanup_codex_args=(init-codex --base-url "${base_url}" --api-key "${api_key}")
      if [ "${verbose}" = 0 ]; then _cleanup_codex_args+=(--brief); fi
      detail "configuring Codex (aitp init-codex)"
      AITP_BINARY_UPDATED="${init_updated}" AITP_SKIP_START="${skip_start}" \
        "${install_path}" "${_cleanup_codex_args[@]}" </dev/null ||
        die "aitp init-codex failed"
      _cleanup_codex_args=()
    elif [ "${grok_only}" = 1 ]; then
      init_updated=0
      if [ "${first_init}" = 1 ]; then init_updated="${updated}"; first_init=0; fi
      _cleanup_grok_args=(init-grok --base-url "${base_url}" --api-key "${api_key}")
      if [ "${grok_replace}" = 1 ]; then _cleanup_grok_args+=(--replace); fi
      if [ "${verbose}" = 0 ]; then _cleanup_grok_args+=(--brief); fi
      detail "configuring Grok (aitp init-grok)"
      AITP_BINARY_UPDATED="${init_updated}" AITP_SKIP_START="${skip_start}" \
        "${install_path}" "${_cleanup_grok_args[@]}" </dev/null ||
        die "aitp init-grok failed"
      _cleanup_grok_args=()
    elif [ "${antigravity_only}" = 0 ]; then
      init_updated=0
      if [ "${first_init}" = 1 ]; then init_updated="${updated}"; first_init=0; fi
      _cleanup_init_args=(init --base-url "${base_url}" --api-key "${api_key}")
      if [ "${verbose}" = 0 ]; then _cleanup_init_args+=(--brief); fi
      detail "configuring Claude Code (aitp init)"
      AITP_BINARY_UPDATED="${init_updated}" AITP_SKIP_START="${skip_start}" \
        "${install_path}" "${_cleanup_init_args[@]}" </dev/null ||
        die "aitp init failed"
      _cleanup_init_args=()
      if [ "${codex}" = 1 ]; then
        init_updated=0
        if [ "${first_init}" = 1 ]; then init_updated="${updated}"; first_init=0; fi
        _cleanup_codex_args=(init-codex --base-url "${base_url}" --api-key "${api_key}")
        if [ "${verbose}" = 0 ]; then _cleanup_codex_args+=(--brief); fi
        detail "configuring Codex (aitp init-codex)"
        AITP_BINARY_UPDATED="${init_updated}" AITP_SKIP_START="${skip_start}" \
          "${install_path}" "${_cleanup_codex_args[@]}" </dev/null ||
          die "aitp init-codex failed"
        _cleanup_codex_args=()
      fi
    fi
    api_key=""
    if [ "${antigravity}" = 1 ] || [ "${antigravity_only}" = 1 ]; then
      init_updated=0
      if [ "${first_init}" = 1 ]; then init_updated="${updated}"; first_init=0; fi
      _cleanup_agy_args=(init-antigravity --base-url "${base_url}" --api-key "${agy_api_key}")
      if [ "${antigravity_replace}" = 1 ]; then _cleanup_agy_args+=(--replace); fi
      if [ "${verbose}" = 0 ]; then _cleanup_agy_args+=(--brief); fi
      detail "configuring Antigravity Gateway mode (aitp init-antigravity)"
      AITP_BINARY_UPDATED="${init_updated}" AITP_SKIP_START="${skip_start}" \
        "${install_path}" "${_cleanup_agy_args[@]}" </dev/null ||
        die "aitp init-antigravity failed"
      _cleanup_agy_args=()
    fi
  fi
  api_key=""
  agy_api_key=""

  # Moves every environment's local proxy onto the one local service and
  # reports each environment. Only its exit status counts: 0 is success,
  # anything else (another code, killed by a signal) fails the setup. Not
  # with --install-only, --no-start or AITP_SKIP_START=1 (nothing is moved
  # then; the summary says to run it).
  if [ "${install_only}" = 0 ] && [ "${started}" = 1 ]; then
    detail "checking the single local service and migrating older proxies if needed (aitp migrate)"
    local migrate_status=0
    "${install_path}" migrate </dev/null || migrate_status=$?
    if [ "${migrate_status}" != 0 ]; then
      say "error: aitp migrate failed (exit status ${migrate_status}); setup is NOT complete."
      say "error: see the reason it printed above; once that is fixed, run:"
      say "error:   ${aitp_command} migrate"
      exit 1
    fi
  fi

  if [ "${install_only}" = 1 ]; then
    note "Done: AITP ${final_version} is installed (nothing configured)."
  elif [ "${codex_only}" = 1 ] && [ "${started}" = 0 ]; then
    note "Done: Codex is set up for the AITP local proxy; setup did not start it."
  elif [ "${grok_only}" = 1 ] && [ "${started}" = 0 ]; then
    note "Done: Grok is set up for the AITP local proxy; setup did not start it."
  elif [ "${antigravity_only}" = 1 ] && [ "${started}" = 0 ]; then
    note "Done: Antigravity Gateway mode is set up; setup did not start the local proxy."
  elif [ "${started}" = 0 ]; then
    note "Done: Claude Code is set up for the AITP local proxy; setup did not start it."
  else
    note "Done: AITP is installed and its local service runs; each environment's state (and whether anything was migrated) is in the report above."
  fi
  if [ "${on_path}" = 0 ]; then
    say "${install_dir} is not on your PATH; to run aitp by name, add this line to your shell profile"
    say "and open a new terminal (or run it now in this one):"
    say "  export PATH=\"${install_dir}:\$PATH\""
  fi
  if [ "${install_only}" = 1 ] || [ "${started}" = 0 ]; then
    note "Next: ${aitp_command} migrate"
  fi
  if [ "${install_only}" = 0 ]; then
    if [ "${codex_only}" = 1 ]; then
      if [ "${started}" = 0 ]; then
        note "Next: ${aitp_command} --environment codex start, then run ${aitp_command} codex"
      else
        note "Next: run codex (or ${aitp_command} codex)"
      fi
    elif [ "${grok_only}" = 1 ]; then
      if [ "${started}" = 0 ]; then
        note "Next: ${aitp_command} --environment default start, then run grok (new terminals) or ${aitp_command} grok"
      else
        note "Next: run grok (new terminals) or ${aitp_command} grok"
      fi
    elif [ "${antigravity_only}" = 1 ]; then
      if [ "${started}" = 0 ]; then
        note "Next: ${aitp_command} --environment default start, then run agy"
      else
        note "Next: run agy (new terminals) or ${aitp_command} agy"
      fi
    elif [ "${started}" = 0 ]; then
      # Only what was configured: a bare `start` also refreshes a separately
      # selected Codex environment's running proxy.
      if [ "${codex}" = 1 ] || [ "${antigravity}" = 1 ]; then
        note "Next: ${aitp_command} start, then run claude"
      else
        note "Next: ${aitp_command} --environment claude start, then run claude"
      fi
    else
      note "Next: run claude"
    fi
    if [ "${codex}" = 1 ]; then
      note "Codex: run ${aitp_command} codex"
    fi
    if [ "${antigravity}" = 1 ]; then
      note "Antigravity: run agy (new terminals) or ${aitp_command} agy"
    fi
    note "Check: ${aitp_command} doctor    Remove: ${aitp_command} uninstall"
    note "Manage providers: ${aitp_command} ui"
  fi
  if [ "${proxy_given}" = 1 ]; then
    local upstream="${aitp_command} --environment claude upstream-proxy http://host:port" after=""
    if [ "${codex_only}" = 1 ]; then
      upstream="${aitp_command} --environment codex upstream-proxy http://host:port"
    elif [ "${grok_only}" = 1 ] || [ "${antigravity_only}" = 1 ]; then
      upstream="${aitp_command} --environment default upstream-proxy http://host:port"
    elif [ "${codex}" = 1 ] && [ "${antigravity}" = 1 ]; then
      upstream="${aitp_command} upstream-proxy http://host:port and ${aitp_command} --environment default upstream-proxy http://host:port"
    elif [ "${codex}" = 1 ]; then
      upstream="${aitp_command} upstream-proxy http://host:port"
    elif [ "${antigravity}" = 1 ]; then
      upstream="${aitp_command} --environment claude upstream-proxy http://host:port and ${aitp_command} --environment default upstream-proxy http://host:port"
    fi
    [ "${install_only}" = 0 ] || after=" after aitp init"
    note "Proxy: --proxy was used for the download only; to send AITP's own traffic through a proxy${after}: ${upstream}"
  fi
}

main "$@"
