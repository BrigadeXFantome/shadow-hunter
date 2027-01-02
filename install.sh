#!/usr/bin/env bash
# Projet-Shadow local installer.
# Usage: ./install.sh [--check] [--with-node|--full]
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
VENV="$ROOT/.venv"
PYTHON="${PYTHON:-python3}"
CHECK=0
WITH_NODE=0
FULL=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --check       Verify the local environment without modifying any files.
  --with-node   Also install Node dependencies when agent/npm/package.json exists.
  --full        Install Node dependencies and Python development requirements.
  -h, --help    Show this help.
EOF
}

for arg in "$@"; do
  case "$arg" in
    --check) CHECK=1 ;;
    --with-node) WITH_NODE=1 ;;
    --full) WITH_NODE=1; FULL=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! -f "$ROOT/agent/skills/pentx/scripts/pentx.py" ]]; then
  echo "error: run ./install.sh from a Projet-Shadow checkout" >&2
  exit 1
fi

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "error: python interpreter not found: $PYTHON" >&2
  exit 1
fi

if ! "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "error: Python 3.11 or newer is required" >&2
  exit 1
fi

PYPROJECT="$ROOT/pyproject.toml"
REQUIREMENTS=""
REQUIREMENTS_LOCK=""
DEV_REQUIREMENTS=""
PYPROJECT_INSTALL=0

if [[ -f "$PYPROJECT" ]] && grep -qE '^[[:space:]]*\[project\][[:space:]]*$' "$PYPROJECT"; then
  PYPROJECT_INSTALL=1
elif [[ -f "$ROOT/agent/skills/pentx/scripts/pyproject.toml" ]] && \
     grep -qE '^[[:space:]]*\[project\][[:space:]]*$' "$ROOT/agent/skills/pentx/scripts/pyproject.toml"; then
  PYPROJECT="$ROOT/agent/skills/pentx/scripts/pyproject.toml"
  PYPROJECT_INSTALL=1
fi

if [[ -f "$ROOT/requirements.txt" ]]; then
  REQUIREMENTS="$ROOT/requirements.txt"
elif [[ -f "$ROOT/agent/skills/pentx/scripts/requirements.txt" ]]; then
  REQUIREMENTS="$ROOT/agent/skills/pentx/scripts/requirements.txt"
fi

if [[ -n "$REQUIREMENTS" ]]; then
  REQUIREMENTS_LOCK="${REQUIREMENTS%.txt}.lock"
fi

if [[ -f "$ROOT/requirements-dev.txt" ]]; then
  DEV_REQUIREMENTS="$ROOT/requirements-dev.txt"
elif [[ -f "$ROOT/agent/skills/pentx/scripts/requirements-dev.txt" ]]; then
  DEV_REQUIREMENTS="$ROOT/agent/skills/pentx/scripts/requirements-dev.txt"
fi

NODE_DIR="$ROOT/agent/npm"
NODE_MANIFEST="$NODE_DIR/package.json"
if [[ "$WITH_NODE" -eq 1 ]]; then
  if [[ ! -f "$NODE_MANIFEST" ]]; then
    echo "error: --with-node requested but $NODE_MANIFEST does not exist" >&2
    exit 1
  fi
  if ! command -v npm >/dev/null 2>&1; then
    echo "error: --with-node requested but npm is not installed" >&2
    exit 1
  fi
fi

run_lock_python() {
  local mode="$1"
  local interpreter="$2"
  local lockfile="$3"
  local requirements_file="${4:-}"
  "$interpreter" - "$mode" "$lockfile" "$requirements_file" <<'PY'
import importlib.metadata
import re
import sys
from pathlib import Path

mode, lock_arg, requirements_arg = sys.argv[1:4]
lock_path = Path(lock_arg)
requirements_path = Path(requirements_arg) if requirements_arg else None

PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[A-Za-z0-9,._-]+\])?"
    r"==(?P<version>[A-Za-z0-9][A-Za-z0-9._+!-]*)$"
)
HASH_RE = re.compile(r"^--hash=(sha256|sha384|sha512):([0-9a-fA-F]+)$")
HASH_LENGTHS = {"sha256": 64, "sha384": 96, "sha512": 128}
SPEC_RE = re.compile(
    r"^(===|==|!=|<=|>=|<|>|~=)\s*([A-Za-z0-9][A-Za-z0-9._*+!-]*)$"
)
REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$")


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def logical_lines(text):
    current = ""
    start = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not current:
            start = lineno
        if line.endswith("\\"):
            current += line[:-1] + " "
            continue
        yield start, " ".join((current + line).split())
        current = ""
    if current.strip():
        raise ValueError(
            f"unterminated line continuation starting at line {start}"
        )


def parse_lock(path):
    entries = {}
    for lineno, line in logical_lines(path.read_text(encoding="utf-8")):
        if line.startswith("-"):
            raise ValueError(f"line {lineno}: unsupported option {line!r}")
        tokens = line.split()
        if not tokens:
            continue
        match = PIN_RE.match(tokens[0])
        if not match:
            raise ValueError(
                f"line {lineno}: expected an exact name==version pin, "
                f"got {tokens[0]!r}"
            )
        name = normalize(match.group("name"))
        if name in entries:
            raise ValueError(f"line {lineno}: duplicate pin for {name}")
        hashes = []
        for token in tokens[1:]:
            hash_match = HASH_RE.match(token)
            if not hash_match:
                raise ValueError(
                    f"line {lineno}: unsupported token {token!r}; "
                    "only --hash entries are allowed"
                )
            algorithm, digest = hash_match.groups()
            if len(digest) != HASH_LENGTHS[algorithm]:
                raise ValueError(
                    f"line {lineno}: invalid {algorithm} digest length for {name}"
                )
            hashes.append(digest.lower())
        if not hashes:
            raise ValueError(f"line {lineno}: {name} is pinned without --hash")
        entries[name] = (match.group("version"), tuple(hashes))
    if not entries:
        raise ValueError("lockfile contains no pinned requirements")
    return entries


def version_key(value):
    core = value.split("+", 1)[0]
    parts = core.split(".")
    if not parts or any(not part.isdigit() for part in parts):
        raise ValueError(f"unsupported version {value!r}")
    return tuple(int(part) for part in parts)


def compare_versions(left, right):
    left_key = version_key(left)
    right_key = version_key(right)
    width = max(len(left_key), len(right_key))
    left_key += (0,) * (width - len(left_key))
    right_key += (0,) * (width - len(right_key))
    return (left_key > right_key) - (left_key < right_key)


def satisfies(version, clause):
    match = SPEC_RE.match(clause)
    if not match:
        raise ValueError(f"unsupported version specifier {clause!r}")
    operator, target = match.groups()
    if operator in {"==", "!="} and target.endswith(".*"):
        prefix = target[:-2].split(".")
        if not prefix or any(not part.isdigit() for part in prefix):
            raise ValueError(f"unsupported version specifier {clause!r}")
        parts = version_key(version)
        matches = len(parts) >= len(prefix) and parts[: len(prefix)] == tuple(
            int(part) for part in prefix
        )
        return matches if operator == "==" else not matches
    if operator == "~=":
        target_key = version_key(target)
        if len(target_key) < 2:
            raise ValueError(
                f"unsupported compatible-release specifier {clause!r}"
            )
        prefix = target_key[:-1]
        upper_key = prefix[:-1] + (prefix[-1] + 1,)
        upper = ".".join(str(part) for part in upper_key)
        return (
            compare_versions(version, target) >= 0
            and compare_versions(version, upper) < 0
        )
    comparison = compare_versions(version, target)
    if operator == "===":
        return version == target
    if operator == "==":
        return comparison == 0
    if operator == "!=":
        return comparison != 0
    if operator == "<=":
        return comparison <= 0
    if operator == ">=":
        return comparison >= 0
    if operator == "<":
        return comparison < 0
    if operator == ">":
        return comparison > 0
    raise ValueError(f"unsupported version specifier {clause!r}")


def check_requirements_manifest(requirements_path, entries):
    for lineno, line in logical_lines(requirements_path.read_text(encoding="utf-8")):
        if line.startswith("-"):
            raise ValueError(
                f"{requirements_path.name}:{lineno}: unsupported option {line!r}"
            )
        match = REQ_RE.match(line)
        if not match:
            raise ValueError(
                f"{requirements_path.name}:{lineno}: "
                f"cannot parse requirement {line!r}"
            )
        name = normalize(match.group(1))
        specifier = match.group(2).strip()
        if name not in entries:
            raise ValueError(
                f"{requirements_path.name}:{lineno}: {name} is not pinned "
                f"in {lock_path.name}"
            )
        if not specifier:
            continue
        for clause in specifier.split(","):
            clause = clause.strip()
            if not clause:
                raise ValueError(
                    f"{requirements_path.name}:{lineno}: "
                    f"empty version specifier for {name}"
                )
            if not satisfies(entries[name][0], clause):
                raise ValueError(
                    f"{requirements_path.name}:{lineno}: locked "
                    f"{name}=={entries[name][0]} does not satisfy {clause}"
                )


try:
    entries = parse_lock(lock_path)
    if mode == "validate":
        if requirements_path is None:
            raise ValueError("requirements manifest path is required")
        check_requirements_manifest(requirements_path, entries)
    elif mode == "installed":
        missing = []
        mismatched = []
        for name, (version, _hashes) in entries.items():
            try:
                installed = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                missing.append(name)
                continue
            if installed != version:
                mismatched.append(
                    f"{name} (locked {version}, installed {installed})"
                )
        if missing or mismatched:
            if missing:
                print(
                    "missing Python requirements: " + ", ".join(sorted(missing))
                )
            if mismatched:
                print(
                    "installed Python requirements do not match lock: "
                    + ", ".join(sorted(mismatched))
                )
            raise SystemExit(1)
    else:
        raise ValueError(f"unknown mode {mode!r}")
except (OSError, ValueError) as exc:
    print(f"lockfile check failed: {exc}", file=sys.stderr)
    raise SystemExit(1)
PY
}

install_locked_requirements() {
  local interpreter="$1"
  local lockfile="$2"
  local platform
  platform="$("$interpreter" -c 'import platform, sys; print(f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} on {platform.system()} {platform.machine()}")')"
  if ! "$interpreter" -m pip install --disable-pip-version-check --no-input \
      --require-hashes -r "$lockfile"; then
    echo "error: failed to install hash-pinned requirements from $lockfile" >&2
    echo "error: lockfile is incompatible with $platform or failed integrity verification" >&2
    echo "error: refusing to fall back to unpinned requirements" >&2
    exit 1
  fi
}

if [[ "$PYPROJECT_INSTALL" -eq 0 ]]; then
  if [[ -z "$REQUIREMENTS" ]]; then
    echo "error: runtime requirements manifest not found" >&2
    exit 1
  fi
  if [[ ! -f "$REQUIREMENTS_LOCK" ]]; then
    echo "error: hash-pinned lockfile missing: $REQUIREMENTS_LOCK" >&2
    echo "error: expected next to $REQUIREMENTS; refusing to install unpinned requirements" >&2
    exit 1
  fi
  if ! run_lock_python validate "$PYTHON" "$REQUIREMENTS_LOCK" "$REQUIREMENTS"; then
    echo "error: requirements lockfile is malformed or inconsistent with $REQUIREMENTS" >&2
    exit 1
  fi
fi

if [[ "$CHECK" -eq 1 ]]; then
  if [[ "$PYPROJECT_INSTALL" -eq 1 ]]; then
    if [[ ! -x "$VENV/bin/python" ]]; then
      echo "error: virtual environment missing: $VENV" >&2
      exit 1
    fi
  else
    if [[ ! -x "$VENV/bin/python" ]]; then
      echo "error: virtual environment missing: $VENV" >&2
      exit 1
    fi
    if ! run_lock_python installed "$VENV/bin/python" "$REQUIREMENTS_LOCK"; then
      echo "error: Python requirements are not installed or do not match $REQUIREMENTS_LOCK; run ./install.sh" >&2
      exit 1
    fi
  fi
  if [[ "$WITH_NODE" -eq 1 ]]; then
    if [[ ! -d "$NODE_DIR/node_modules" ]]; then
      echo "error: Node dependencies are not installed; run ./install.sh --with-node" >&2
      exit 1
    fi
  fi
  echo "check OK"
  exit 0
fi

if [[ ! -d "$VENV" ]]; then
  "$PYTHON" -m venv "$VENV"
fi

VENV_PYTHON="$VENV/bin/python"
if [[ ! -x "$VENV_PYTHON" ]]; then
  echo "error: virtual environment is missing its Python interpreter: $VENV" >&2
  exit 1
fi
if ! "$VENV_PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "error: virtual environment Python 3.11 or newer is required: $VENV" >&2
  exit 1
fi

if [[ "$PYPROJECT_INSTALL" -eq 1 ]]; then
  "$VENV_PYTHON" -m pip install --disable-pip-version-check --no-input "$PYPROJECT"
else
  install_locked_requirements "$VENV_PYTHON" "$REQUIREMENTS_LOCK"
fi

if [[ "$WITH_NODE" -eq 1 ]]; then
  npm install --prefix "$NODE_DIR"
fi

if [[ "$FULL" -eq 1 && -n "$DEV_REQUIREMENTS" ]]; then
  "$VENV_PYTHON" -m pip install --disable-pip-version-check --no-input -r "$DEV_REQUIREMENTS"
fi

echo "Installed Projet-Shadow into $VENV"
echo "Run: $VENV_PYTHON agent/skills/pentx/scripts/pentx.py --check"
