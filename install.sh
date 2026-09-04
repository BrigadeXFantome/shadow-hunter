#!/usr/bin/env bash
# pentest-pi — one-line fresh Termux setup
# Usage: bash <(curl -sL https://raw.githubusercontent.com/yashas-13/pentest-pi/main/install.sh)
set -e
echo "▸ System packages..."
pkg update -y && pkg install -y git nodejs python nmap nuclei httpx sqlmap ffuf php curl tar
echo "▸ Global pi..."
npm i -g @earendil-works/pi-coding-agent
echo "▸ Python deps..."
pip install --quiet --upgrade requests beautifulsoup4 progressbar2
if [ -d "$HOME/.pentest-pi" ]; then
  echo "▸ Repo exists — update..."; git -C "$HOME/.pentest-pi" pull --ff-only; else
  echo "▸ Clone pentest-pi..."; git clone https://github.com/yashas-13/pentest-pi.git "$HOME/.pentest-pi"; fi
echo "▸ Launcher..."
mkdir -p "$PREFIX/bin"
cat > "$PREFIX/bin/pentest-pi" <<'LAUNCHER'
#!/data/data/com.termux/files/usr/bin/bash
export PI_CODING_AGENT_DIR="/data/data/com.termux/files/home/.pentest-pi/agent"
export PI_CODING_AGENT=true
exec node /data/data/com.termux/files/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/cli.js "$@"
LAUNCHER
chmod +x "$PREFIX/bin/pentest-pi"
echo "▸ Nuclei templates..."
mkdir -p "$HOME/nuclei-templates"
curl -sL https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz | tar xz --strip-components=1 -C "$HOME/nuclei-templates"
echo "✅ pentest-pi ready — verify: pentest-pi --version"
pentest-pi --version 2>&1 || true
