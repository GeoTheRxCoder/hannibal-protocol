#!/usr/bin/env bash
# Hannibal Protocol - one-command local test simulation and Lab Console (Linux / macOS).
#
# Same steps as run-simulation.ps1:
#   1. check for the .NET 10 SDK and Python 3.11 or newer
#   2. create .venv and install the Python requirements
#   3. run one evaluation run (python -m evaluation run)
#   4. start the Lab Console on http://127.0.0.1:<port>/ (loopback only)
#
# No root needed. Installs no service and has no effector: every containment action is
# simulated. Results are engineering simulation evidence, not native Windows validation.
# On a non-Windows host only the simulator is built; the Windows-only projects
# (ETW collectors, services, WPF dashboard) are built by run-simulation.ps1 on Windows.
#
# Usage: ./run-simulation.sh [--no-suites] [--with-attack] [--replays N] [--port N]
#                            [--no-browser] [--console-only] [--no-console]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 PYTHONDONTWRITEBYTECODE=1

ATTACK_URL="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CACHE="$ROOT/.cache"
ATTACK_JSON="$CACHE/enterprise-attack.json"
ATTACK_DB="$CACHE/attack-kg.db"
VENV_PY="$ROOT/.venv/bin/python"

NO_SUITES=0 WITH_ATTACK=0 REPLAYS=2 PORT=8765 NO_BROWSER=0 CONSOLE_ONLY=0 NO_CONSOLE=0
usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --no-suites) NO_SUITES=1 ;;
    --with-attack) WITH_ATTACK=1 ;;
    --replays) REPLAYS="${2:?--replays needs a number}"; shift ;;
    --port) PORT="${2:?--port needs a number}"; shift ;;
    --no-browser) NO_BROWSER=1 ;;
    --console-only) CONSOLE_ONLY=1 ;;
    --no-console) NO_CONSOLE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
case "$REPLAYS" in [1-5]) ;; *) echo "--replays must be 1-5" >&2; exit 2 ;; esac
case "$PORT" in ''|*[!0-9]*) echo "--port must be a number" >&2; exit 2 ;; esac

say()  { printf '\033[32m==> %s\033[0m\n' "$*"; }
note() { printf '    %s\n' "$*"; }
fail() { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

echo
echo "Hannibal Protocol - local test simulation"
echo "Engineering simulation only: no effector, no installed service, no protection claim."
echo

# ------------------------------------------------------------------ 1. toolchain
say "Checking the .NET 10 SDK"
command -v dotnet >/dev/null 2>&1 || fail ".NET SDK not found. See https://dotnet.microsoft.com/download/dotnet/10.0"
SDK10="$(dotnet --list-sdks | awk '/^10\./ {v=$1} END {print v}')"
[ -n "$SDK10" ] || fail ".NET 10 SDK not found (installed: $(dotnet --list-sdks | awk '{print $1}' | paste -sd' ' -))."
note "found $SDK10"

say "Checking Python 3.11 or newer"
PY=""
for c in python3.13 python3.12 python3.11 python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PY="$(command -v "$c")"; break
  fi
done
[ -n "$PY" ] || fail "Python 3.11+ not found."
note "found $("$PY" -c 'import platform; print(platform.python_version())') ($PY)"

# ------------------------------------------------------------------ 2. venv
if [ ! -x "$VENV_PY" ]; then
  say "Creating .venv"
  "$PY" -m venv .venv || fail "could not create .venv (on Debian/Ubuntu: apt install python3-venv)"
fi
say "Installing Python requirements into .venv"
"$VENV_PY" -m pip install --disable-pip-version-check --quiet \
  -r ml/requirements.txt -r evaluation/requirements.txt pytest cryptography 'cbor2>=5.6,<7'

# ------------------------------------------------------------------ 3. ATT&CK (optional)
if [ "$WITH_ATTACK" = 1 ] && [ ! -f "$ATTACK_DB" ]; then
  mkdir -p "$CACHE"
  if [ ! -f "$ATTACK_JSON" ]; then
    say "Downloading MITRE ATT&CK (Enterprise, STIX 2.1)"
    curl -fL --retry 3 -o "$ATTACK_JSON.part" "$ATTACK_URL" && mv "$ATTACK_JSON.part" "$ATTACK_JSON"
  fi
  say "Building the local ATT&CK knowledge graph"
  "$VENV_PY" -m kg.build_attack_kg --attack-stix "$ATTACK_JSON" --out "$ATTACK_DB" >/dev/null
  note "MITRE ATT&CK is used under the MITRE ATT&CK Terms of Use. .cache/ is not committed."
fi

# ------------------------------------------------------------------ 4. evaluation run
RUN_FAILED=0
if [ "$CONSOLE_ONLY" = 0 ]; then
  ARGS=(-m evaluation run --replays "$REPLAYS")
  [ "$NO_SUITES" = 1 ] && ARGS+=(--no-suites)
  [ -f "$ATTACK_DB" ] && ARGS+=(--attack-db "$ATTACK_DB")
  say "Running: python ${ARGS[*]}"
  note "The first run restores NuGet packages and builds: allow a few minutes."
  if ! "$VENV_PY" "${ARGS[@]}"; then
    RUN_FAILED=1
    echo "The evaluation run did not complete. The console shows which step failed and its log." >&2
  fi
fi

# ------------------------------------------------------------------ 5. console
if [ "$NO_CONSOLE" = 1 ]; then
  [ "$RUN_FAILED" = 0 ] && say "Done. Start the console later with: ./run-simulation.sh --console-only"
  exit "$RUN_FAILED"
fi
say "Starting the Lab Console on http://127.0.0.1:$PORT/  (Ctrl+C to stop)"
note "Runs are kept in ./runs (not committed)."
CARGS=(-m console.server --port "$PORT")
[ "$NO_BROWSER" = 1 ] && CARGS+=(--no-browser)
"$VENV_PY" "${CARGS[@]}" || true
exit "$RUN_FAILED"
