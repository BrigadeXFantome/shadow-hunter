#!/usr/bin/env python3
import argparse
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def output_dir(override=None):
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


def simulate_session(commands):
    timing = []
    current_time = 0.0
    prompt = "~/ $ "

    timing.append((current_time, "Termux Terminal Session Started\n\n"))
    current_time += 1.0

    for command in commands:
        timing.append((current_time, prompt))
        current_time += 0.5

        for char in command:
            timing.append((current_time, char))
            current_time += 0.1

        timing.append((current_time, "\n"))
        current_time += 0.2

        try:
            start_run = time.time()
            result = subprocess.run(
                shlex.split(command),
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=30,
            )
            elapsed = time.time() - start_run
            output = result.stdout
            if result.returncode != 0:
                output = f"{output}[exit status {result.returncode}]\n"
        except Exception as exc:
            output = f"Error running command: {exc}\n"
            elapsed = 0.1

        timing.append((current_time, output))
        current_time += max(elapsed, 0.5)
        timing.append((current_time, "\n"))
        current_time += 0.2

    return timing


def _fmt_time(seconds):
    hours = int(seconds // 3600)
    minutes = int((seconds % 3600) // 60)
    remaining = seconds % 60
    return f"{hours}:{minutes:02d}:{remaining:05.2f}"


def render_ass_subtitles(timing_events, output_ass):
    ass_content = """[Script Info]
Title: Terminal Session Demo
ScriptType: v4.00+
WrapStyle: 0
ScaledBorderAndShadow: yes
PlayResX: 1280
PlayResY: 720

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Terminal,Courier New,26,&H0000FF00,&H000000FF,&H00000000,&H00000000,1,0,0,0,100,100,0,0,1,0,0,7,40,40,40,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
"""
    current_screen = [""]
    max_lines = 22
    next_time = 0.0

    for index, (event_time, chunk) in enumerate(timing_events):
        if index + 1 < len(timing_events):
            next_time = timing_events[index + 1][0]
        else:
            next_time = event_time + 3.0

        for char in chunk:
            if char == "\n":
                current_screen.append("")
                if len(current_screen) > max_lines:
                    current_screen.pop(0)
            elif char == "\r":
                current_screen[-1] = ""
            else:
                current_screen[-1] += char
                if len(current_screen[-1]) > 80:
                    current_screen.append("")
                    if len(current_screen) > max_lines:
                        current_screen.pop(0)
                    current_screen[-1] += char

        screen_text = "\\N".join(
            line.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
            for line in current_screen
        )
        ass_content += (
            f"Dialogue: 0,{_fmt_time(event_time)},{_fmt_time(next_time)},"
            f"Terminal,,0,0,0,,{screen_text}\n"
        )

    _atomic_write(output_ass, ass_content)
    return next_time


def _render_video(ffmpeg, ass_file, duration, mp4_file):
    ass_path = Path(ass_file).resolve()
    output = Path(mp4_file)
    temporary = output.with_name(f".{output.name}.{os.getpid()}.tmp.mp4")
    command = [
        ffmpeg,
        "-y",
        "-loglevel",
        "error",
        "-f",
        "lavfi",
        "-i",
        f"color=c=black:s=1280x720:d={duration}:r=25",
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
        os.chmod(temporary, 0o600)
        os.replace(temporary, output)
    except FileNotFoundError as exc:
        raise RuntimeError("ffmpeg not found on PATH") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"ffmpeg failed with status {exc.returncode}") from exc
    finally:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def check_environment():
    if not shutil.which("ffmpeg"):
        print("error: ffmpeg not found on PATH", file=sys.stderr)
        return 1
    print(f"output directory: {output_dir()}")
    print("check OK")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", help="Recordings/output directory")
    parser.add_argument("--check", action="store_true", help="Check required tools without writing")
    args = parser.parse_args(argv)

    if args.check:
        return check_environment()

    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        print("error: ffmpeg not found on PATH", file=sys.stderr)
        return 1

    commands = [
        "pwd",
        "ls -la --color=never .",
        "uname -a",
        "whoami",
        "free -h",
        "uptime",
    ]
    print("Simulating command session...")
    events = simulate_session(commands)
    out_dir = _ensure_private_dir(output_dir(args.output_dir))
    ass_file = out_dir / "demo_session.ass"
    mp4_file = out_dir / "termux_session_record.mp4"

    print(f"Generating ASS subtitle file: {ass_file}")
    total_duration = render_ass_subtitles(events, ass_file)
    print(f"Rendering MP4 using FFmpeg (duration: {total_duration:.2f}s)...")
    try:
        _render_video(ffmpeg, ass_file, total_duration, mp4_file)
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Video recorded at: {mp4_file}")
    print(f"File size: {mp4_file.stat().st_size / 1024 / 1024:.2f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
