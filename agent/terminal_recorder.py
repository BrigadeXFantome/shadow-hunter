#!/usr/bin/env python3
import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ASS_HEADER = """[Script Info]
Title: Terminal Session
ScriptType: v4.00+
WrapStyle: 0
ScaledBorderAndShadow: yes
PlayResX: 1280
PlayResY: 720

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Terminal,Courier New,24,&H00FFFFFF,&H000000FF,&H00000000,&H00000000,-1,0,0,0,100,100,0,0,1,1,0,7,40,40,40,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
"""


def recordings_dir(override=None):
    return Path(
        override or os.environ.get("TERMUX_RECORDINGS_DIR", "~/termux-recordings")
    ).expanduser()


def _ensure_private_dir(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _atomic_write(path, content, mode=0o600):
    path = Path(path)
    _ensure_private_dir(path.parent)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return path


def _require_tool(name):
    resolved = shutil.which(name)
    if not resolved:
        raise RuntimeError(f"required tool not found on PATH: {name}")
    return resolved


def start_session(output_dir):
    log_dir = _ensure_private_dir(recordings_dir(output_dir))
    _require_tool("script")
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    session_log = log_dir / f"session_{timestamp}.log"
    timing_log = log_dir / f"timing_{timestamp}.timing"
    video_file = log_dir / f"terminal_{timestamp}.mp4"

    print(f"Starting session... logs in {session_log}")
    result = subprocess.run(
        ["script", "-q", "-t", str(timing_log), str(session_log)],
        check=False,
    )
    for path in (session_log, timing_log):
        if path.exists():
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    if result.returncode != 0:
        raise RuntimeError(f"script exited with status {result.returncode}")
    print("Session ended. Generating video...")
    return session_log, timing_log, video_file


def parse_timing(timing_path):
    entries = []
    with open(timing_path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            match = re.match(r"^([0-9.]+)\s+(\d+)$", line)
            if match:
                entries.append((float(match.group(1)), int(match.group(2))))
    return entries


def _fmt_time(seconds):
    hours = int(seconds // 3600)
    minutes = int((seconds % 3600) // 60)
    remaining = seconds % 60
    return f"{hours}:{minutes:02d}:{remaining:05.2f}"


def render_ass(timing_entries, log_path, output_ass):
    log_path = Path(log_path)
    if not log_path.is_file():
        raise ValueError(f"session log not found: {log_path}")
    with open(log_path, "rb") as handle:
        log_data = handle.read()

    ass_content = ASS_HEADER
    current_screen = [""]
    max_lines = 24
    last_time = 0.0
    pointer = 0
    text_content = ""

    for timestamp, byte_count in timing_entries:
        chunk = log_data[pointer : pointer + byte_count].decode("utf-8", errors="replace")
        pointer += byte_count

        for char in chunk:
            if char == "\r":
                current_screen[-1] = ""
            elif char == "\b":
                if current_screen[-1]:
                    current_screen[-1] = current_screen[-1][:-1]
            elif char == "\n":
                current_screen.append("")
                if len(current_screen) > max_lines:
                    current_screen.pop(0)
            elif ord(char) >= 32 or char == "\t":
                current_screen[-1] += char
                if len(current_screen[-1]) > 80:
                    current_screen[-1] = current_screen[-1][-80:]

        text_content = "\\N".join(
            line.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
            for line in current_screen
        )
        ass_content += (
            f"Dialogue: 0,{_fmt_time(last_time)},{_fmt_time(timestamp)},"
            f"Terminal,,0,0,0,,{text_content}\n"
        )
        last_time = timestamp

    final_end = last_time + 2.0
    ass_content += (
        f"Dialogue: 0,{_fmt_time(last_time)},{_fmt_time(final_end)},"
        f"Terminal,,0,0,0,,{text_content}\n"
    )
    _atomic_write(output_ass, ass_content)
    return final_end


def render_video(ass_file, duration, output_video):
    ffmpeg = _require_tool("ffmpeg")
    ass_path = Path(ass_file).resolve()
    if not ass_path.is_file():
        raise ValueError(f"subtitle file not found: {ass_path}")
    output = Path(output_video)
    _ensure_private_dir(output.parent)
    temporary = output.with_name(f".{output.name}.{os.getpid()}.tmp.mp4")
    command = [
        ffmpeg,
        "-y",
        "-loglevel",
        "error",
        "-f",
        "lavfi",
        "-i",
        f"color=c=black:s=1280x720:d={duration + 0.5}:r=30",
        "-vf",
        f"ass={ass_path.name}",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        str(temporary),
    ]
    try:
        subprocess.run(command, check=True, cwd=str(ass_path.parent))
        if not temporary.is_file() or temporary.stat().st_size == 0:
            raise RuntimeError("ffmpeg did not produce a video file")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, output)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"ffmpeg failed with status {exc.returncode}") from exc
    finally:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def replay_session(session_log, timing_file, output_video=None, output_dir=None):
    session_log = Path(session_log).expanduser()
    timing_file = Path(timing_file).expanduser()
    if not timing_file.is_file():
        raise ValueError(f"timing file not found: {timing_file}")
    entries = parse_timing(timing_file)
    if not entries:
        raise ValueError(f"no timing entries found in: {timing_file}")
    if output_video:
        video_file = Path(output_video).expanduser()
    else:
        video_file = recordings_dir(output_dir) / "replay.mp4"
    _ensure_private_dir(video_file.parent)
    ass_file = video_file.with_suffix(".ass")
    duration = render_ass(entries, session_log, ass_file)
    render_video(ass_file, duration, video_file)
    print(f"Video saved to {video_file}")
    return video_file


def check_environment():
    missing = [name for name in ("script", "ffmpeg") if not shutil.which(name)]
    if missing:
        print("error: missing required tools: " + ", ".join(missing), file=sys.stderr)
        return 1
    print(f"recordings directory: {recordings_dir()}")
    print("check OK")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--output", help="Output video path for --replay")
    parser.add_argument("--output-dir", help="Recordings/output directory")
    parser.add_argument("--check", action="store_true", help="Check required tools without writing")
    parser.add_argument("session_log", nargs="?")
    parser.add_argument("timing_file", nargs="?")
    args = parser.parse_args(argv)

    if args.check:
        return check_environment()

    try:
        if args.replay:
            if not args.session_log or not args.timing_file:
                parser.error("--replay requires session_log and timing_file")
            replay_session(
                args.session_log,
                args.timing_file,
                output_video=args.output,
                output_dir=args.output_dir,
            )
        else:
            if args.session_log or args.timing_file or args.output:
                parser.error("unexpected positional arguments without --replay")
            session_log, timing_log, video_file = start_session(args.output_dir)
            if not timing_log.exists():
                raise RuntimeError(f"timing log not found: {timing_log}")
            entries = parse_timing(timing_log)
            if not entries:
                raise RuntimeError(f"no timing data recorded in: {timing_log}")
            ass_file = video_file.with_suffix(".ass")
            duration = render_ass(entries, session_log, ass_file)
            render_video(ass_file, duration, video_file)
            print(f"Video saved to {video_file}")
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
