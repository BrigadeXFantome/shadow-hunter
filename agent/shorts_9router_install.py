#!/usr/bin/env python3
"""Generate a vertical YouTube Shorts demo for a 9router + OmniRoute workflow."""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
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


def generate_shorts():
    commands = [
        "# 9router + OmniRoute on Termux (simulated demo)",
        "",
        "pkg update && pkg upgrade -y",
        "pkg install nodejs git ffmpeg python -y",
        "",
        "# Install 9router globally",
        "npm install -g 9router",
        "",
        "# Verify 9router",
        "9router --version",
        "",
        "# Install OmniRoute (9router CLI wrapper)",
        "npm install -g @9router/omniroute",
        "",
        "# Verify OmniRoute",
        "omniroute --help",
        "",
        "# Initialize 9router config",
        "9router init",
        "",
        "# Start 9router gateway",
        "9router start",
        "",
        "# Test API endpoint",
        "curl http://localhost:20128/v1/models",
        "",
        "Done! 9router + OmniRoute ready on Termux",
    ]
    timing = []
    current_time = 0.0
    prompt = "~/ $ "

    for line in commands:
        if line.startswith("#") or line == "":
            timing.append((current_time, line + "\n"))
            current_time += 1.2 if line else 0.5
            continue

        timing.append((current_time, prompt))
        current_time += 0.3
        for char in line:
            timing.append((current_time, char))
            current_time += 0.05
        timing.append((current_time, "\n"))
        current_time += 0.4

        if "version" in line or "help" in line:
            output = "v1.2.3\n"
        elif "init" in line:
            output = "Config created at ~/.9router/\n"
        elif "start" in line:
            output = "Gateway running on :20128\n"
        elif "curl" in line:
            output = '{"data":[{"id":"gpt-4o","object":"model"}]}\n'
        else:
            output = "[simulated ok]\n"
        timing.append((current_time, output))
        current_time += 0.8
        timing.append((current_time, "\n"))
        current_time += 0.2

    return timing, current_time


def _fmt_time(seconds):
    hours = int(seconds // 3600)
    minutes = int((seconds % 3600) // 60)
    remaining = seconds % 60
    return f"{hours}:{minutes:02d}:{remaining:05.2f}"


def render_ass_vertical(timing_events, output_ass, total_duration):
    ass_content = """[Script Info]
Title: Termux Shorts - 9router Install
ScriptType: v4.00+
WrapStyle: 0
ScaledBorderAndShadow: yes
PlayResX: 720
PlayResY: 1280

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Terminal,JetBrains Mono,36,&H0000FF00,&H000000FF,&H00000000,&H00000000,1,0,0,0,100,100,0,0,1,0,0,7,30,30,50,1
Style: Title,JetBrains Mono,48,&H00FFFFFF,&H000000FF,&H00000000,&H00000000,1,0,0,0,100,100,0,0,1,2,0,2,30,30,100,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
"""
    current_screen = [""]
    max_lines = 28

    for index, (event_time, chunk) in enumerate(timing_events):
        if index + 1 < len(timing_events):
            next_time = timing_events[index + 1][0]
        else:
            next_time = event_time + 2.0

        for char in chunk:
            if char == "\n":
                current_screen.append("")
                if len(current_screen) > max_lines:
                    current_screen.pop(0)
            elif char == "\r":
                current_screen[-1] = ""
            else:
                current_screen[-1] += char
                if len(current_screen[-1]) > 35:
                    overflow = current_screen[-1][35:]
                    current_screen[-1] = current_screen[-1][:35]
                    current_screen.append(overflow)
                    if len(current_screen) > max_lines:
                        current_screen.pop(0)

        style = "Title" if current_screen and current_screen[0].startswith("#") else "Terminal"
        screen_text = "\\N".join(
            line.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
            for line in current_screen[-max_lines:]
        )
        ass_content += (
            f"Dialogue: 0,{_fmt_time(event_time)},{_fmt_time(next_time)},"
            f"{style},,0,0,0,,{screen_text}\n"
        )

    _atomic_write(output_ass, ass_content)
    return total_duration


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
        f"color=c=black:s=720x1280:d={duration}:r=30",
        "-vf",
        f"ass={ass_path.name}",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-preset",
        "fast",
        "-crf",
        "24",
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


def _copy_to_downloads(mp4_file):
    downloads = Path(
        os.environ.get("TERMUX_DOWNLOADS_DIR", "~/storage/downloads")
    ).expanduser()
    if not downloads.is_dir():
        raise ValueError(f"downloads directory not found: {downloads}")
    destination = downloads / Path(mp4_file).name
    shutil.copy2(mp4_file, destination)
    if not destination.is_file() or destination.stat().st_size == 0:
        raise RuntimeError(f"failed to copy video to {destination}")
    return destination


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
    parser.add_argument("--copy-to-downloads", action="store_true")
    parser.add_argument("--check", action="store_true", help="Check required tools without writing")
    args = parser.parse_args(argv)

    if args.check:
        return check_environment()
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        print("error: ffmpeg not found on PATH", file=sys.stderr)
        return 1

    print("Generating 9router + OmniRoute Termux Shorts...")
    events, duration = generate_shorts()
    print(f"Duration: {duration:.1f}s, Events: {len(events)}")
    out_dir = _ensure_private_dir(output_dir(args.output_dir))
    ass_file = out_dir / "shorts_9router_install.ass"
    mp4_file = out_dir / "shorts_9router_install.mp4"

    print("Rendering ASS...")
    render_ass_vertical(events, ass_file, duration)
    print("Rendering MP4 (vertical 720x1280)...")
    try:
        _render_video(ffmpeg, ass_file, duration, mp4_file)
        if args.copy_to_downloads:
            destination = _copy_to_downloads(mp4_file)
            print(f"Copied to Downloads: {destination}")
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    size = mp4_file.stat().st_size / 1024
    print(f"Shorts ready: {mp4_file} ({size:.0f} KB, {duration:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
