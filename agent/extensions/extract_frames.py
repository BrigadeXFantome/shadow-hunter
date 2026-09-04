#!/usr/bin/env python3
import sys
import os
import subprocess
import json
import base64
from pathlib import Path

def get_duration(video_path):
    cmd = [
        "ffprobe", 
        "-v", "error", 
        "-show_entries", "format=duration", 
        "-of", "default=noprint_wrappers=1:nokey=1", 
        video_path
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return float(result.stdout.strip())
    except Exception as e:
        # Fallback using ffmpeg if ffprobe fails
        cmd = ["ffmpeg", "-i", video_path]
        result = subprocess.run(cmd, capture_output=True, text=True)
        # Look for Duration: 00:00:00.00
        for line in result.stderr.split('\n'):
            if "Duration" in line:
                parts = line.split("Duration:")[1].split(",")[0].strip().split(":")
                return float(parts[0])*3600 + float(parts[1])*60 + float(parts[2])
    raise ValueError("Could not determine video duration")

def main():
    if len(sys.argv) != 4:
        print("Usage: python extract_frames.py <video_path> <num_frames> <output_dir>")
        sys.exit(1)
        
    video_path = sys.argv[1]
    num_frames = int(sys.argv[2])
    output_dir = sys.argv[3]
    
    if not os.path.exists(video_path):
        print(f"Error: Video file not found: {video_path}")
        sys.exit(1)
        
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    
    try:
        duration = get_duration(video_path)
    except Exception as e:
        print(f"Error getting duration: {e}")
        sys.exit(1)
        
    if num_frames <= 0:
        print("Error: num_frames must be positive")
        sys.exit(1)
        
    # Calculate timestamps
    if num_frames == 1:
        timestamps = [duration / 2.0]
    else:
        timestamps = [i * (duration / (num_frames - 1)) for i in range(num_frames)]
        
    encoded_frames = []
    
    for i, ts in enumerate(timestamps):
        # Prevent seeking past duration
        ts = min(ts, duration - 0.1)
        ts = max(0.0, ts)
        
        frame_filename = os.path.join(output_dir, f"frame_{i+1:03d}.png")
        
        # ffmpeg command to extract frame at specific timestamp
        # -ss before -i is faster because it performs fast input seeking
        cmd = [
            "ffmpeg",
            "-y",
            "-ss", f"{ts:.3f}",
            "-i", video_path,
            "-frames:v", "1",
            "-q:v", "2",
            frame_filename
        ]
        
        # Hide output
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        if not os.path.exists(frame_filename) or os.path.getsize(frame_filename) == 0:
            # Try ss after -i if before failed or yielded empty
            cmd_alt = [
                "ffmpeg",
                "-y",
                "-i", video_path,
                "-ss", f"{ts:.3f}",
                "-frames:v", "1",
                "-q:v", "2",
                frame_filename
            ]
            subprocess.run(cmd_alt, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
        if os.path.exists(frame_filename) and os.path.getsize(frame_filename) > 0:
            with open(frame_filename, "rb") as img_file:
                b64_data = base64.b64encode(img_file.read()).decode("utf-8")
                encoded_frames.append({
                    "frame_index": i + 1,
                    "timestamp": ts,
                    "base64": b64_data,
                    "path": frame_filename
                })
        else:
            print(f"Warning: Failed to extract frame at {ts:.3f}s")
            
    # Write JSON output
    output_path = os.path.join(output_dir, "frames.json")
    with open(output_path, 'w') as f:
        json.dump(encoded_frames, f, indent=2)
        
    # Print JSON output to stdout
    print(json.dumps(encoded_frames))

if __name__ == "__main__":
    main()