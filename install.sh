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

check_python_requirements() {
  local interpreter="$1"
  shift
  "$interpreter" - "$@" <<'PY'
import importlib.metadata
import re
import sys

missing = []
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if not match:
                continue
            name = match.group(1)
            try:
                importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                missing.append(name)
if missing:
    print("missing Python requirements: " + ", ".join(sorted(set(missing))))
    raise SystemExit(1)
PY
}

if [[ "$CHECK" -eq 1 ]]; then
  if [[ "$PYPROJECT_INSTALL" -eq 1 && ! -x "$VENV/bin/python" ]]; then
    echo "error: virtual environment missing: $VENV" >&2
    exit 1
  fi
  if [[ -n "$REQUIREMENTS" ]]; then
    if [[ ! -x "$VENV/bin/python" ]]; then
      echo "error: virtual environment missing: $VENV" >&2
      exit 1
    fi
    check_python_requirements "$VENV/bin/python" "$REQUIREMENTS" || {
      echo "error: Python requirements are not installed; run ./install.sh" >&2
      exit 1
    }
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

if [[ "$PYPROJECT_INSTALL" -eq 1 ]]; then
  "$VENV_PYTHON" -m pip install --disable-pip-version-check --no-input "$PYPROJECT"
elif [[ -n "$REQUIREMENTS" ]]; then
  "$VENV_PYTHON" -m pip install --disable-pip-version-check --no-input -r "$REQUIREMENTS"
fi

if [[ "$WITH_NODE" -eq 1 ]]; then
  npm install --prefix "$NODE_DIR"
fi

if [[ "$FULL" -eq 1 && -n "$DEV_REQUIREMENTS" ]]; then
  "$VENV_PYTHON" -m pip install --disable-pip-version-check --no-input -r "$DEV_REQUIREMENTS"
fi

echo "Installed Projet-Shadow into $VENV"
echo "Run: $VENV_PYTHON agent/skills/pentx/scripts/pentx.py --check"
