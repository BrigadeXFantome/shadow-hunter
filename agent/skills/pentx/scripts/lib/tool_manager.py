#!/usr/bin/env python3
"""
tool_manager.py — onex integration for pentx tool installation
  - Install missing pentx tools via onex
  - Check onex availability
  - List available tools
  - Auto-install missing dependencies
"""

import sys
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any, List, Dict, Tuple, Optional

ONEX_DIR = Path(__file__).resolve().parent.parent.parent / "tools" / "onex"
ONEX_BIN = ONEX_DIR / "onex"

# ── Tool → onex package name mapping ──
# pentx tool name → onex package name (if different)
TOOL_ONEX_MAP = {
    "nikto": "nikto",
    "amass": "amass",
    "subfinder": "subfinder",
    "gobuster": "gobuster",
    "wpscan": "wpscan",
    "hydra": "hydra",
    "whatweb": "whatweb",
    "masscan": "masscan",
    "dirb": "dirb",
    "wfuzz": "wfuzz",
    "zaproxy": "owasp-zap",
    "burpsuite": "burpsuite",
}

# ── pentx required tools ──
PENTX_REQUIRED = ["nmap", "nuclei", "httpx", "sqlmap", "ffuf"]
PENTX_OPTIONAL = ["nikto", "amass", "subfinder", "gobuster", "whatweb", "hydra"]

def have(tool: str) -> bool:
    """Check if tool is in PATH."""
    return shutil.which(str(tool)) is not None

def run_cmd(cmd, timeout: int = 120, cwd=None) -> Tuple[str, str, int]:
    """Run a command without a shell, return (stdout, stderr, returncode)."""
    if isinstance(cmd, str):
        try:
            args = shlex.split(cmd)
        except ValueError as exc:
            return "", f"INVALID COMMAND: {exc}", 2
    else:
        args = [str(part) for part in cmd]
    if not args:
        return "", "INVALID COMMAND: empty command", 2
    try:
        proc = subprocess.run(args, shell=False, capture_output=True, text=True,
                              timeout=timeout, cwd=cwd)
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"TIMEOUT after {timeout}s", 124
    except Exception as e:
        return "", f"EXCEPTION: {e}", 1

def onex_available() -> bool:
    """Check if onex is installed and accessible."""
    return ONEX_BIN.exists() and bool(ONEX_BIN.stat().st_mode & 0o111)

def onex_install(tool: str) -> Tuple[bool, str]:
    """
    Install a tool via onex.
    Returns (success: bool, message: str)
    """
    if not onex_available():
        return False, f"onex not found at {ONEX_BIN}. Run: git clone https://github.com/jackind424/onex.git {ONEX_DIR}"

    pkg = TOOL_ONEX_MAP.get(tool, tool)
    cmd = ["sh", str(ONEX_BIN), "install", str(pkg)]
    out, err, rc = run_cmd(cmd, timeout=300, cwd=str(ONEX_DIR))

    if have(tool):
        return True, f"Installed {tool} (package: {pkg})"
    if rc == 0:
        return False, f"onex reported success for {tool}, but the binary is not available in PATH"
    return False, f"Failed to install {tool}: {err[:200]}"

def install_missing(tools: Optional[List[str]] = None) -> Dict[str, Tuple[bool, str]]:
    """
    Install all missing pentx tools via onex.
    Returns dict of {tool: (success, message)}.
    """
    if tools is None:
        tools = PENTX_REQUIRED + PENTX_OPTIONAL

    results = {}
    for tool in tools:
        if have(tool):
            results[tool] = (True, "already installed")
        else:
            results[tool] = onex_install(tool)
    return results

def list_available_tools() -> List[Dict]:
    """List all tools available in onex (parsed from tools.dat)."""
    tools_dat = ONEX_DIR / "data" / "tools.dat"
    if not tools_dat.exists():
        return []

    tools = []
    for line in tools_dat.read_text().splitlines():
        parts = line.strip().split("|")
        if len(parts) >= 6:
            name = parts[0]
            category = parts[2] or "uncategorized"
            tools.append({
                "name": name,
                "category": category,
                "installed": have(name.lower()),
            })
    return tools

def check_pentx_tools() -> Dict[str, Dict]:
    """Check status of all pentx tools (required + optional)."""
    status = {}
    for tool in PENTX_REQUIRED + PENTX_OPTIONAL:
        status[tool] = {
            "required": tool in PENTX_REQUIRED,
            "installed": have(tool),
            "onex_pkg": TOOL_ONEX_MAP.get(tool, tool),
        }
    return status

def auto_install_missing() -> Tuple[int, int, List[str]]:
    """
    Auto-install all missing pentx tools.
    Returns (installed_count, failed_count, messages).
    """
    installed = 0
    failed = 0
    messages = []

    for tool in PENTX_REQUIRED + PENTX_OPTIONAL:
        if have(tool):
            continue
        success, msg = onex_install(tool)
        messages.append(f"[{'OK' if success else 'FAIL'}] {tool}: {msg}")
        if success:
            installed += 1
        else:
            failed += 1

    return installed, failed, messages

def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for the tool manager."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("Usage: tool_manager.py [status|install|list|auto]")
        print("  status  — Check pentx tool status")
        print("  install — Install a tool: tool_manager.py install <tool>")
        print("  list    — List all onex tools")
        print("  auto    — Auto-install missing pentx tools")
        return 1

    cmd = args[0]

    if cmd == "status":
        status = check_pentx_tools()
        print("\n=== Pentx Tool Status ===\n")
        for tool, info in status.items():
            icon = "✅" if info["installed"] else "❌"
            req = "REQUIRED" if info["required"] else "optional"
            print(f"  {icon} {tool:<15} [{req}]  onex:{info['onex_pkg']}")
        print()
        installed = sum(1 for s in status.values() if s["installed"])
        print(f"  {installed}/{len(status)} tools installed")

    elif cmd == "install":
        if len(args) < 2:
            print("Usage: tool_manager.py install <tool_name>")
            return 1
        tool = args[1]
        success, msg = onex_install(tool)
        print(f"{'✅' if success else '❌'} {msg}")

    elif cmd == "list":
        tools = list_available_tools()
        print(f"\n=== Onex Tools ({len(tools)} total) ===\n")
        cats: Dict[str, List[Dict[str, Any]]] = {}
        for t in tools:
            cats.setdefault(t["category"], []).append(t)
        for cat, items in sorted(cats.items()):
            print(f"  [{cat}]")
            for t in items[:5]:
                icon = "✅" if t["installed"] else "  "
                print(f"    {icon} {t['name']}")
            if len(items) > 5:
                print(f"    ... and {len(items)-5} more")
        print()

    elif cmd == "auto":
        print("=== Auto-installing missing pentx tools ===\n")
        installed, failed, messages = auto_install_missing()
        for msg in messages:
            print(f"  {msg}")
        print(f"\n  Result: {installed} installed, {failed} failed")

    else:
        print(f"Unknown command: {cmd}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
