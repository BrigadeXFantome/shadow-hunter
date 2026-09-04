#!/usr/bin/env bash
# pentest-pi — one-line fresh Termux setup
# Usage: bash <(curl -sL https://raw.githubusercontent.com/yashas-13/pentest-pi/main/install.sh)
set -e

echo "▸ System packages..."
pkg update -y && pkg install -y git nodejs python nmap php golang curl tar

# Go tools not in pkg repos — build from source
export PATH="$HOME/go/bin:$PATH"
for spec in "nuclei:projectdiscovery/nuclei/v3/cmd/nuclei" "httpx:projectdiscovery/httpx/cmd/httpx" "ffuf:ffuf/ffuf/v2"; do
  tool="${spec%%:*}"; pkg="${spec##*:}"
  command -v "$tool" >/dev/null 2>&1 && continue
  echo "▸ Installing $tool..."
  go install "github.com/$pkg@latest" 2>/dev/null || echo "⚠ $tool install failed (non-critical)"
done

# Python tools
pip3 install --quiet --upgrade sqlmap requests beautifulsoup4 progressbar2

# Global pi
npm i -g @earendil-works/pi-coding-agent 2>/dev/null || npm i -g @earendil-works/pi-coding-agent

# Repo
if [ -d "$HOME/.pentest-pi" ]; then
  echo "▸ Repo exists — updating..."
  git -C "$HOME/.pentest-pi" pull --ff-only
else
  echo "▸ Cloning pentest-pi..."
  git clone https://github.com/yashas-13/pentest-pi.git "$HOME/.pentest-pi"
fi

# Launcher
cat > "$PREFIX/bin/pentest-pi" <<'LAUNCHER'
#!/data/data/com.termux/files/usr/bin/bash
export PI_CODING_AGENT_DIR="/data/data/com.termux/files/home/.pentest-pi/agent"
export PI_CODING_AGENT=true
exec node /data/data/com.termux/files/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/cli.js "$@"
LAUNCHER
chmod +x "$PREFIX/bin/pentest-pi"

# Nuclei templates
echo "▸ Nuclei templates..."
mkdir -p "$HOME/nuclei-templates"
curl -sL https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz | tar xz --strip-components=1 -C "$HOME/nuclei-templates"

echo "✅ pentest-pi ready — verify: pentest-pi --version"
pentest-pi --version 2>&1 || true
