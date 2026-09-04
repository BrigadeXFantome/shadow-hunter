#!/usr/bin/env bash
set -euo pipefail
REPO="yashas-13/pentx-vapt-skill"
BRANCH="main"
INSTALL_DIR="${HOME}/.pi/agent/skills/pentx"

echo "🔧 Installing Pentx VAPT skill..."
mkdir -p "${INSTALL_DIR}"
curl -fsSL "https://github.com/${REPO}/archive/refs/heads/${BRANCH}.tar.gz" | \
  tar -xz --strip-components=1 -C "${INSTALL_DIR}"

# Check tools
python3 "${INSTALL_DIR}/scripts/pentx.py" --check

echo "✅ Pentx installed to ${INSTALL_DIR}"
echo "📖 Run: python3 ${INSTALL_DIR}/scripts/pentx.py https://target.example.com ./output --no-exploit"
