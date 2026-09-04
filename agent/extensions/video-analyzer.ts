import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { exec } from "node:child_process";
import { promisify } from "node:util";
import { join } from "node:path";
import { existsSync, mkdirSync, rmSync } from "node:fs";

const execAsync = promisify(exec);

// Base directory for temp frames
const BASE_TMP_DIR = join(process.env.HOME || "/tmp", ".pi/agent/tmp");

// 9router endpoint for vision models
const VISION_API_URL = "http://localhost:20128/v1/chat/completions";
const VISION_MODEL = "ag/claude-sonnet-4-6";

export default function videoAnalyzerExtension(pi: ExtensionAPI) {
  pi.registerTool({
    name: "analyze_video",
    label: "Analyze Video",
    description: "Extract frames from a video and analyze them using a vision model (e.g., Claude Sonnet 4.6).",
    promptSnippet: "Analyze video content using vision models",
    promptGuidelines: ["Use analyze_video to describe or extract information from video files."],
    parameters: Type.Object({
      video_path: Type.String({ description: "Path to the video file to analyze" }),
      prompt: Type.Optional(Type.String({ description: "Analysis prompt/instruction for the vision model (default: 'Summarize the video content')" })),
      num_frames: Type.Optional(Type.Integer({ description: "Number of frames to extract (default: 8)" })),
    }),
    async execute(_toolCallId, params, signal, onUpdate, ctx) {
      const { video_path, prompt = "Summarize the video content", num_frames = 8 } = params;
      
      // Validate video exists
      if (!existsSync(video_path)) {
        return {
          content: [{ type: "text", text: `Error: Video file not found at ${video_path}` }],
          isError: true
        };
      }

      // Create temp dir for this analysis run
      const timestamp = Date.now();
      const tmpDir = join(BASE_TMP_DIR, `vid_analysis_${timestamp}`);
      mkdirSync(tmpDir, { recursive: true });

      try {
        // 1. Extract frames using the Python helper script
        // Note: We look for the script in the same directory as this extension or fallback to global
        const scriptDir = join(process.env.HOME || "", ".pi/agent/extensions");
        const scriptPath = join(scriptDir, "extract_frames.py");
        
        if (!existsSync(scriptPath)) {
          return {
            content: [{ type: "text", text: `Error: Helper script not found at ${scriptPath}` }],
            isError: true
          };
        }

        onUpdate("Extracting frames from video...");
        const { stdout: framesJson, stderr } = await execAsync(
          `python3 "${scriptPath}" "${video_path}" ${num_frames} "${tmpDir}"`,
          { timeout: 60000 }
        );

        if (stderr) {
          console.error("Extraction stderr:", stderr);
        }

        if (!framesJson) {
          return {
            content: [{ type: "text", text: "Error: Failed to extract frames from video" }],
            isError: true
          };
        }

        const frames = JSON.parse(framesJson.trim());
        if (!frames || frames.length === 0) {
          return {
            content: [{ type: "text", text: "Error: No frames could be extracted from the video" }],
            isError: true
          };
        }

        // 2. Prepare multimodal prompt for vision model
        const messages = [
          {
            role: "user",
            content: [
              { type: "text", text: prompt },
              ...frames.map((frame: any) => ({
                type: "image_url",
                image_url: {
                  url: `data:image/png;base64,${frame.base64}`,
                  detail: "low" // Use "low" for video frames to save tokens/cost
                }
              }))
            ]
          }
        ];

        // 3. Call vision model via 9router
        onUpdate(`Analyzing ${frames.length} frames with ${VISION_MODEL}...`);
        const response = await fetch(VISION_API_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            model: VISION_MODEL,
            messages,
            max_tokens: 4096,
          }),
          signal
        });

        if (!response.ok) {
          const errText = await response.text();
          throw new Error(`Vision API error (${response.status}): ${errText}`);
        }

        const result = await response.json();
        const analysisText = result.choices?.[0]?.message?.content;

        if (!analysisText) {
          throw new Error("No analysis text received from vision model");
        }

        // Cleanup temp files on success
        rmSync(tmpDir, { recursive: true, force: true });

        return {
          content: [{ type: "text", text: analysisText }],
          details: {
            frames_used: frames.length,
            timestamps: frames.map((f: any) => f.timestamp),
            model: VISION_MODEL
          }
        };

      } catch (error: any) {
        // Cleanup on error too
        if (existsSync(tmpDir)) rmSync(tmpDir, { recursive: true, force: true });
        
        return {
          content: [{ type: "text", text: `Error analyzing video: ${error.message}` }],
          isError: true
        };
      }
    },
  });
}