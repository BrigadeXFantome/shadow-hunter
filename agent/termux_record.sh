#!/usr/bin/env bash
# termux_record.sh - Record a terminal session and render an MP4.
# Usage: termux_record.sh [--output-dir DIR] [--check]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
RECORDER="$SCRIPT_DIR/terminal_recorder.py"
OUTPUT_DIR=""
CHECK=0

usage() {
  cat <<'EOF'
Usage: termux_record.sh [options]

Options:
  --output-dir DIR  Directory for logs and videos (default: $TERMUX_RECORDINGS_DIR or ~/termux-recordings)
  --check           Verify dependencies without creating files
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir)
      [[ $# -ge 2 ]] || { echo "error: --output-dir requires a value" >&2; exit 2; }
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --check) CHECK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! -f "$RECORDER" ]]; then
  echo "error: recorder not found: $RECORDER" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 not found" >&2
  exit 1
fi

if [[ "$CHECK" -eq 1 ]]; then
  python3 "$RECORDER" --check
  exit 0
fi

LOG_DIR="${OUTPUT_DIR:-${TERMUX_RECORDINGS_DIR:-$HOME/termux-recordings}}"
umask 077
mkdir -p -- "$LOG_DIR"
chmod 700 "$LOG_DIR" 2>/dev/null || true

echo "========================================"
echo "Termux Terminal Session Recorder"
echo "========================================"
echo "This will start a new bash shell."
echo "Type commands normally. When done, type 'exit'."
echo "The session will be recorded and an MP4 video generated."
echo "========================================"

timestamp="$(date +%Y%m%d_%H%M%S)"
session_log="$LOG_DIR/session_${timestamp}.log"
timing_log="$LOG_DIR/timing_${timestamp}.timing"
video_file="$LOG_DIR/terminal_${timestamp}.mp4"

echo "Log files:"
echo "  $session_log"
echo "  $timing_log"
echo ""
echo "Starting session... (type 'exit' to finish)"
echo ""

if ! script -q -t "$timing_log" "$session_log"; then
  echo "error: session recording failed" >&2
  exit 1
fi
chmod 600 "$session_log" "$timing_log" 2>/dev/null || true

echo ""
echo "Session ended. Generating video..."
if python3 "$RECORDER" --replay "$session_log" "$timing_log" --output "$video_file"; then
  if [[ -s "$video_file" ]]; then
    echo "Video saved: $video_file"
    ls -la -- "$video_file"
  else
    echo "error: video file was not created: $video_file" >&2
    exit 1
  fi
else
  echo "error: video generation failed; logs remain in $LOG_DIR" >&2
  exit 1
fi

echo ""
echo "To play video: mpv \"$video_file\"  (or termux-open \"$video_file\")"
