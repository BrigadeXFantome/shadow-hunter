#!/usr/bin/env python3
import sys
import json
import urllib.request

def main():
    json_path = "/data/data/com.termux/files/home/.pi/agent/tmp/gemini_video_frames/frames.json"
    with open(json_path, "r") as f:
        frames = json.load(f)
        
    messages = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "Describe the events, content, and visual features of this video based on these extracted frames in sequence. Keep the description technical and concise."},
                *[
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": f"data:image/png;base64,{frame['base64']}",
                            "detail": "low"
                        }
                    } for frame in frames
                ]
            ]
        }
    ]
    
    url = "http://localhost:20128/v1/chat/completions"
    data = json.dumps({
        "model": "ag/claude-sonnet-4-6",
        "messages": messages,
        "max_tokens": 1000
    }).encode("utf-8")
    
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    
    try:
        with urllib.request.urlopen(req) as response:
            res = json.loads(response.read().decode("utf-8"))
            print(res["choices"][0]["message"]["content"])
    except Exception as e:
        print(f"Error calling 9router: {e}")

if __name__ == "__main__":
    main()
