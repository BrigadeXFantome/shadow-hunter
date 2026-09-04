#!/usr/bin/env bash
# pentest-pi — one-line fresh Termux setup
# Usage: bash <(curl -sL https://raw.githubusercontent.com/yashas-13/pentest-pi/main/install.sh)
set -e

echo "▸ System packages..."
pkg update -y && pkg install -y git nodejs python nmap php golang curl tar unzip

# Fetch prebuilt Go binaries (go install is too slow on ARM)
export PATH="$HOME/go/bin:$PATH"
download_tool() {
  local name="$1" url="$2" archive="$3"
  command -v "$name" >/dev/null 2>&1 && return 0
  echo "▸ Installing $name..."
  curl -sL "$url" -o "$PREFIX/tmp/$archive" 2>/dev/null || { echo "⚠ $name download failed"; return 1; }
  if [[ "$archive" == *.zip ]]; then
    unzip -oq "$PREFIX/tmp/$archive" -d "$PREFIX/tmp" 2>/dev/null
  else
    tar xzf "$PREFIX/tmp/$archive" -C "$PREFIX/tmp" 2>/dev/null
  fi
  mv "$PREFIX/tmp/$name" "$PREFIX/bin/$name" 2>/dev/null && chmod +x "$PREFIX/bin/$name" && rm -f "$PREFIX/tmp/$archive" && return 0
  echo "⚠ $name install failed (non-critical)"
  rm -f "$PREFIX/tmp/$archive"
  return 1
}

download_tool nuclei \
  "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_arm64.zip" \
  nuclei.zip || true

download_tool httpx \
  "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_linux_arm64.zip" \
  httpx.zip || true

download_tool ffuf \
  "https://github.com/ffuf/ffuf/releases/latest/download/ffuf_linux_arm64.tar.gz" \
  ffuf.tar.gz || true

# Python tools
echo "▸ Python tools..."
pip3 install --quiet --upgrade sqlmap requests beautifulsoup4 progressbar2 2>/dev/null

# Global pi
echo "▸ pi-coding-agent..."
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
