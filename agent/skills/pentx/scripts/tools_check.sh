#!/usr/bin/env bash
# tools_check.sh — list available pentest tools, onex integration, owscan check
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SKILL_DIR="$(dirname "$SCRIPT_DIR")"
ONEX_DIR="$SKILL_DIR/tools/onex"
OWSCAN_DIR="$SKILL_DIR/tools/owscan"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║              Pentx Tool Availability Check                  ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# ── Core Tools ──
echo "─── Core Tools (Required) ───"
required_ok=0
required_total=0
for t in nmap nuclei httpx sqlmap ffuf python3; do
  required_total=$((required_total + 1))
  if command -v "$t" >/dev/null 2>&1; then
    printf "  ${GREEN}✅%-14s${NC} %s\n" "$t" "$(command -v $t)"
    required_ok=$((required_ok + 1))
  else
    printf "  ${RED}❌%-14s${NC} MISSING\n" "$t"
  fi
done

echo ""
echo "─── Optional Tools ───"
optional_ok=0
optional_total=0
for t in nikto amass subfinder gobuster wpscan hydra masscan whatweb; do
  optional_total=$((optional_total + 1))
  if command -v "$t" >/dev/null 2>&1; then
    printf "  ${GREEN}✅%-14s${NC} %s\n" "$t" "$(command -v $t)"
    optional_ok=$((optional_ok + 1))
  else
    printf "  ${YELLOW}⚠️ %-14s${NC} MISSING (optional)\n" "$t"
  fi
done

echo ""
echo "─── Python Packages ───"
for p in requests beautifulsoup4 idna; do
  mod="${p//-/_}"
  # beautifulsoup4 imports as bs4
  [ "$p" = "beautifulsoup4" ] && mod="bs4"
  if python3 -c "import $mod" 2>/dev/null; then
    printf "  ${GREEN}✅%-14s${NC}\n" "$p"
  else
    printf "  ${RED}❌%-14s${NC} MISSING — pip install $p\n" "$p"
  fi
done

echo ""
echo "─── Pentx Integrations ───"

# Onex check
if [ -f "$ONEX_DIR/onex" ] && [ -x "$ONEX_DIR/onex" ]; then
  printf "  ${GREEN}✅%-14s${NC} %s\n" "onex" "$ONEX_DIR/onex"
else
  printf "  ${YELLOW}⚠️ %-14s${NC} Not installed — git clone https://github.com/jackind424/onex.git %s\n" "onex" "$ONEX_DIR"
fi

# OWScan check
if [ -f "$OWSCAN_DIR/owscan.php" ]; then
  printf "  ${GREEN}✅%-14s${NC} %s\n" "owscan" "$OWSCAN_DIR/owscan.php"
  if command -v php >/dev/null 2>&1; then
    printf "  ${GREEN}✅%-14s${NC} %s\n" "php" "$(command -v php)"
  else
    printf "  ${RED}❌%-14s${NC} MISSING — apt install php\n" "php"
  fi
else
  printf "  ${YELLOW}⚠️ %-14s${NC} Not installed — git clone https://github.com/gameye98/owscan.git %s\n" "owscan" "$OWSCAN_DIR"
fi

# ── REA (Reverse Engineer Anything) ──
echo ""
echo "─── REA Integration (Reverse Engineering) ───"
if command -v rea >/dev/null 2>&1; then
  printf "  ${GREEN}✅%-14s${NC} %s\n" "rea" "$(command -v rea)"
  printf "  %-16s %s\n" "" "$(rea --version 2>/dev/null | head -1)"
  if [ -e "$HOME/.agents/skills/reverse-engineer-anything" ]; then
    printf "  ${GREEN}✅%-14s${NC} skill installed\n" "rea-skill"
  else
    printf "  ${YELLOW}⚠ %-14s${NC} run: rea setup --client pi --yes\n" "rea-skill"
  fi
else
  printf "  ${YELLOW}⚠ %-14s${NC} MISSING — npm install -g rea-agents@6.8.0\n" "rea"
fi
echo ""
echo "─── Nuclei Templates ───"
NUCLEI_DIR="$HOME/nuclei-templates"
if [ -d "$NUCLEI_DIR" ]; then
  count=$(find "$NUCLEI_DIR" -name "*.yaml" 2>/dev/null | wc -l)
  if [ "$count" -gt 0 ]; then
    printf "  ${GREEN}✅%-14s${NC} %s templates\n" "nuclei-templates" "$count"
  else
    printf "  ${YELLOW}⚠️ %-14s${NC} Empty — run: nuclei -update-templates\n" "nuclei-templates"
  fi
else
  printf "  ${RED}❌%-14s${NC} Missing — run: nuclei -update-templates\n" "nuclei-templates"
fi

echo ""
echo "─── Summary ───"
total_ok=$((required_ok + optional_ok))
total_all=$((required_total + optional_total))
echo "  Required: $required_ok/$required_total | Optional: $optional_ok/$optional_total | Total: $total_ok/$total_all"

echo ""
echo "─── Install Commands ───"
echo "  Auto-install all missing:  python3 $SCRIPT_DIR/lib/tool_manager.py auto"
echo "  Check tool status:         python3 $SCRIPT_DIR/lib/tool_manager.py status"
echo "  Manual tool install:       python3 $SCRIPT_DIR/lib/tool_manager.py install <tool>"
echo ""
echo "  Termux:  pkg install nmap nikto php"
echo "  Go:      go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
echo "           go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
echo "           go install github.com/ffuf/ffuf@latest"
echo "  Python:  pip install --require-hashes -r $SCRIPT_DIR/requirements.lock && pip install sqlmap"
echo ""

# Exit code: 1 if required tools missing
if [ "$required_ok" -lt "$required_total" ]; then
  exit 1
fi
exit 0
