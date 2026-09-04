#!/usr/bin/env python3
import sys
import os
import re
import subprocess
from pathlib import Path

def get_duration(video_path):
    cmd = [
        "ffprobe", "-v", "error", "-show_entries", "format=duration",
        "-of", "default=noprint_wrappers=1:nokey=1", video_path
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return float(res.stdout.strip())

def detect_silence(video_path, noise_db, duration_s):
    cmd = [
        "ffmpeg", "-i", video_path,
        "-af", f"silencedetect=noise={noise_db}dB:d={duration_s}",
        "-f", "null", "-"
    ]
    # ffmpeg outputs silence logs to stderr
    res = subprocess.run(cmd, capture_output=True, text=True)
    
    silence_starts = []
    silence_ends = []
    
    # Parse output:
    # [silencedetect @ ...] silence_start: 1.234
    # [silencedetect @ ...] silence_end: 4.567 | silence_duration: 3.333
    for line in res.stderr.splitlines():
        if "silence_start:" in line:
            match = re.search(r"silence_start:\s*([\d\.]+)", line)
            if match:
                silence_starts.append(float(match.group(1)))
        elif "silence_end:" in line:
            match = re.search(r"silence_end:\s*([\d\.]+)", line)
            if match:
                silence_ends.append(float(match.group(1)))
                
    # Align lists in case of mismatched lines
    min_len = min(len(silence_starts), len(silence_ends))
    silences = list(zip(silence_starts[:min_len], silence_ends[:min_len]))
    
    # Handle edge case where silence started but didn't end before EOF
    if len(silence_starts) > min_len:
        total_duration = get_duration(video_path)
        silences.append((silence_starts[-1], total_duration))
        
    return silences

def calculate_active_intervals(silences, total_duration):
    if not silences:
        return [(0.0, total_duration)]
        
    active = []
    last_end = 0.0
    
    for start, end in silences:
        if start > last_end + 0.1:  # ignore gaps smaller than 100ms
            active.append((last_end, start))
        last_end = end
        
    if last_end + 0.1 < total_duration:
        active.append((last_end, total_duration))
        
    return active

def trim_video(video_path, intervals, output_path):
    if not intervals:
        print("No active intervals found. Entire video is silent.")
        return
        
    # Build filter complex
    # e.g. [0:v]trim=start=A:end=B,setpts=PTS-STARTPTS[v0]; [0:a]atrim=start=A:end=B,asetpts=PTS-STARTPTS[a0]; ...
    # [v0][a0][v1][a1]concat=n=N:v=1:a=1[outv][outa]
    filter_parts = []
    concat_inputs = []
    
    for idx, (start, end) in enumerate(intervals):
        v_name = f"v{idx}"
        a_name = f"a{idx}"
        filter_parts.append(f"[0:v]trim=start={start}:end={end},setpts=PTS-STARTPTS[{v_name}]")
        filter_parts.append(f"[0:a]atrim=start={start}:end={end},asetpts=PTS-STARTPTS[{a_name}]")
        concat_inputs.append(f"[{v_name}][{a_name}]")
        
    filter_complex = ";".join(filter_parts) + ";" + "".join(concat_inputs) + f"concat=n={len(intervals)}:v=1:a=1[outv][outa]"
    
    cmd = [
        "ffmpeg", "-y", "-i", video_path,
        "-filter_complex", filter_complex,
        "-map", "[outv]", "-map", "[outa]",
        "-c:v", "libx264", "-preset", "fast", "-crf", "23",
        "-c:a", "aac", "-b:a", "192k",
        output_path
    ]
    
    print(f"Running ffmpeg to cut video into {len(intervals)} intervals...")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print("FFmpeg error:")
        print(res.stderr)
        sys.exit(1)
        
    print(f"Successfully edited video. Saved to: {output_path}")

def main():
    if len(sys.argv) < 3:
        print("Usage: silence_trimmer.py <input_video> <output_video> [noise_db_threshold] [duration_seconds]")
        print("Default threshold: -35 dB, duration: 0.5s")
        sys.exit(1)
        
    video_path = sys.argv[1]
    output_path = sys.argv[2]
    noise_db = -35 if len(sys.argv) < 4 else int(sys.argv[3])
    duration_s = 0.5 if len(sys.argv) < 5 else float(sys.argv[4])
    
    if not os.path.exists(video_path):
        print(f"Error: Input video '{video_path}' not found.")
        sys.exit(1)
        
    print(f"Analyzing '{video_path}' for silence (threshold: {noise_db}dB, duration: {duration_s}s)...")
    total_dur = get_duration(video_path)
    silences = detect_silence(video_path, noise_db, duration_s)
    
    print(f"Detected {len(silences)} silent intervals:")
    for start, end in silences:
        print(f"  Silence from {start:.2f}s to {end:.2f}s (dur: {end-start:.2f}s)")
        
    intervals = calculate_active_intervals(silences, total_dur)
    print(f"Active parts ({len(intervals)} intervals):")
    for start, end in intervals:
        print(f"  Keep from {start:.2f}s to {end:.2f}s (dur: {end-start:.2f}s)")
        
    trim_video(video_path, intervals, output_path)

if __name__ == "__main__":
    main()
