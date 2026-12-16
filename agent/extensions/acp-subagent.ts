/**
 * ACP Sub-Agent Extension
 * 
 * Spawns and controls coding agents (Claude, Codex, etc.) as ACP sub-agents
 * through the openclaw ACP runtime. Each sub-agent runs in an isolated session
 * and streams results back to the parent.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { spawn, ChildProcess } from "node:child_process";
import { appendFileSync, mkdirSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

interface AcpAgent {
  id: string;
  name: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  cwd?: string;
}

interface AcpSession {
  id: string;
  agentId: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  pid?: number;
  startTime: number;
  endTime?: number;
  output: string;
  error?: string;
}

const ACP_DIR = join(process.env.HOME || '', '.pi', 'acp');
const ACP_SESSIONS_DIR = join(ACP_DIR, 'sessions');

// Available ACP agents
const ACP_AGENTS: Record<string, AcpAgent> = {
  'claude': {
    id: 'claude',
    name: 'Claude Code',
    command: 'claude',
    args: ['--print', '--dangerously-skip-permissions'],
    env: {
      'ANTHROPIC_API_KEY': process.env.ANTHROPIC_API_KEY || '',
      'ANTHROPIC_BASE_URL': process.env.ANTHROPIC_BASE_URL || 'http://localhost:20128/v1'
    }
  },
  'codex': {
    id: 'codex',
    name: 'Codex CLI',
    command: 'codex',
    args: ['--quiet', 'full-auto'],
    env: {
      'OPENAI_API_KEY': process.env.PENTX_9ROUTER_API_KEY || 'REPLACE_WITH_LOCAL_CONFIG',
      'OPENAI_BASE_URL': process.env.OPENAI_BASE_URL || 'http://localhost:20128/v1',
      'OPENAI_MODEL': 'ag/gpt-oss-120b-medium'
    }
  },
  'qwen': {
    id: 'qwen',
    name: 'Qwen Code',
    command: 'qwen',
    args: ['--prompt'],
    env: {
      'OPENAI_API_KEY': process.env.PENTX_9ROUTER_API_KEY || 'REPLACE_WITH_LOCAL_CONFIG',
      'OPENAI_BASE_URL': 'http://localhost:20128/v1',
      'OPENAI_MODEL': 'ag/claude-sonnet-4-6'
    }
  }
};

function ensureAcpDirs(): void {
  if (!existsSync(ACP_DIR)) mkdirSync(ACP_DIR, { recursive: true });
  if (!existsSync(ACP_SESSIONS_DIR)) mkdirSync(ACP_SESSIONS_DIR, { recursive: true });
}

function createSession(agentId: string): AcpSession {
  ensureAcpDirs();
  const session: AcpSession = {
    id: `acp-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    agentId,
    status: 'pending',
    startTime: Date.now(),
    output: ''
  };
  const sessionPath = join(ACP_SESSIONS_DIR, `${session.id}.json`);
  writeFileSync(sessionPath, JSON.stringify(session, null, 2));
  return session;
}

function updateSession(session: AcpSession): void {
  const sessionPath = join(ACP_SESSIONS_DIR, `${session.id}.json`);
  writeFileSync(sessionPath, JSON.stringify(session, null, 2));
}

function spawnAcpAgent(agentId: string, task: string, cwd?: string): Promise<{ sessionId: string; output: string; exitCode: number }> {
  return new Promise((resolve, reject) => {
    const agent = ACP_AGENTS[agentId];
    if (!agent) {
      reject(new Error(`Unknown ACP agent: ${agentId}. Available: ${Object.keys(ACP_AGENTS).join(', ')}`));
      return;
    }

    const session = createSession(agentId);
    session.status = 'running';

    const args = [...agent.args, task];
    const env = { ...process.env, ...agent.env };
    const workDir = cwd || process.cwd();

    const child = spawn(agent.command, args, {
      cwd: workDir,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false
    });

    session.pid = child.pid;
    updateSession(session);

    let stdout = '';
    let stderr = '';

    child.stdout?.on('data', (data: Buffer) => {
      const chunk = data.toString();
      stdout += chunk;
      session.output = stdout;
      updateSession(session);
    });

    child.stderr?.on('data', (data: Buffer) => {
      stderr += data.toString();
    });

    child.on('close', (code: number | null) => {
      session.endTime = Date.now();
      session.status = code === 0 ? 'completed' : 'failed';
      session.output = stdout;
      if (code !== 0) session.error = stderr;
      updateSession(session);

      resolve({
        sessionId: session.id,
        output: stdout,
        exitCode: code || 0
      });
    });

    child.on('error', (err: Error) => {
      session.endTime = Date.now();
      session.status = 'failed';
      session.error = err.message;
      updateSession(session);
      reject(err);
    });
  });
}

export default function (pi: ExtensionAPI) {
  // Register ACP sub-agent tool
  pi.registerTool({
    name: 'acp_spawn',
    label: 'ACP Sub-Agent',
    description: 'Spawn a coding agent (claude, codex, qwen) as an ACP sub-agent to execute a task',
    promptSnippet: 'Spawn coding sub-agents for parallel task execution',
    parameters: Type.Object({
      agent: Type.String({ description: 'Agent ID: claude, codex, or qwen' }),
      task: Type.String({ description: 'Task prompt for the sub-agent' }),
      cwd: Type.Optional(Type.String({ description: 'Working directory for the sub-agent' }))
    }),
    async execute(toolCallId, params, signal, onUpdate, ctx) {
      const { agent, task, cwd } = params;

      if (!ACP_AGENTS[agent]) {
        return {
          content: [{ type: 'text', text: `Unknown agent: ${agent}. Available: ${Object.keys(ACP_AGENTS).join(', ')}` }],
          details: { error: 'unknown_agent' }
        };
      }

      try {
        await onUpdate({ content: [{ type: 'text', text: `Spawning ${agent} sub-agent...` }] });

        const result = await spawnAcpAgent(agent, task, cwd);

        return {
          content: [{ type: 'text', text: `[${agent}] Exit ${result.exitCode}\n\n${result.output}` }],
          details: {
            sessionId: result.sessionId,
            agent,
            exitCode: result.exitCode
          }
        };
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        return {
          content: [{ type: 'text', text: `ACP spawn failed: ${msg}` }],
          details: { error: msg }
        };
      }
    },
    promptGuidelines: [
      'Use acp_spawn when the task requires a different coding agent (Claude, Codex, Qwen) to execute code independently.',
      'Use acp_spawn for parallel task execution across multiple agents.',
      'Use acp_spawn when you need specialized model capabilities (e.g., Claude for analysis, Codex for generation).'
    ]
  });

  // Register ACP list agents tool
  pi.registerTool({
    name: 'acp_list_agents',
    label: 'List ACP Agents',
    description: 'List available ACP sub-agents and their status',
    parameters: Type.Object({}),
    async execute() {
      const agents = Object.values(ACP_AGENTS).map(a => ({
        id: a.id,
        name: a.name,
        command: a.command,
        available: true // Could check if command exists
      }));

      return {
        content: [{ type: 'text', text: JSON.stringify(agents, null, 2) }],
        details: { agents }
      };
    }
  });

  // Register ACP sessions tool
  pi.registerTool({
    name: 'acp_sessions',
    label: 'ACP Sessions',
    description: 'List ACP sub-agent sessions and their status',
    parameters: Type.Object({
      sessionId: Type.Optional(Type.String({ description: 'Specific session ID to check' }))
    }),
    async execute(toolCallId, params) {
      ensureAcpDirs();

      if (params.sessionId) {
        const sessionPath = join(ACP_SESSIONS_DIR, `${params.sessionId}.json`);
        if (existsSync(sessionPath)) {
          const session = JSON.parse(readFileSync(sessionPath, 'utf-8'));
          return {
            content: [{ type: 'text', text: JSON.stringify(session, null, 2) }],
            details: { session }
          };
        }
        return {
          content: [{ type: 'text', text: `Session ${params.sessionId} not found` }],
          details: { error: 'not_found' }
        };
      }

      // List all sessions
      const { readdirSync } = await import('node:fs');
      const files = readdirSync(ACP_SESSIONS_DIR).filter(f => f.endsWith('.json'));
      const sessions = files.map(f => {
        const data = JSON.parse(readFileSync(join(ACP_SESSIONS_DIR, f), 'utf-8'));
        return {
          id: data.id,
          agent: data.agentId,
          status: data.status,
          startTime: data.startTime,
          endTime: data.endTime
        };
      }).sort((a, b) => b.startTime - a.startTime);

      return {
        content: [{ type: 'text', text: JSON.stringify(sessions.slice(0, 20), null, 2) }],
        details: { sessions, total: sessions.length }
      };
    }
  });

  // Register deep planning tool (uses metis-like analysis)
  pi.registerTool({
    name: 'deep_plan',
    label: 'Deep Planning',
    description: 'Analyze a complex request with deep planning - identifies ambiguities, failure points, and creates a structured implementation plan',
    parameters: Type.Object({
      request: Type.String({ description: 'The request to analyze and plan' }),
      context: Type.Optional(Type.String({ description: 'Additional context or constraints' }))
    }),
    async execute(toolCallId, params) {
      const { request, context } = params;

      // Deep planning analysis
      const analysis = {
        request,
        context: context || '',
        ambiguities: [] as string[],
        risks: [] as string[],
        steps: [] as { phase: string; tasks: string[]; dependencies: string[] }[],
        successCriteria: [] as string[]
      };

      // Identify ambiguities
      if (request.includes('implement') || request.includes('add') || request.includes('create')) {
        analysis.ambiguities.push('Scope is open-ended - need concrete deliverables');
      }
      if (request.includes('fix') || request.includes('bug')) {
        analysis.ambiguities.push('Need specific error messages or reproduction steps');
      }

      // Identify risks
      if (request.includes('deploy') || request.includes('production')) {
        analysis.risks.push('Production deployment - verify staging first');
      }
      if (request.includes('database') || request.includes('schema')) {
        analysis.risks.push('Data migration needed - backup required');
      }

      // Generate steps
      analysis.steps = [
        {
          phase: 'Research',
          tasks: ['Read relevant files', 'Check existing patterns', 'Identify dependencies'],
          dependencies: []
        },
        {
          phase: 'Plan',
          tasks: ['Define scope', 'Create implementation plan', 'Identify test cases'],
          dependencies: ['Research']
        },
        {
          phase: 'Implement',
          tasks: ['Write code', 'Follow existing patterns', 'Add tests'],
          dependencies: ['Plan']
        },
        {
          phase: 'Verify',
          tasks: ['Run tests', 'Check diagnostics', 'Review changes'],
          dependencies: ['Implement']
        }
      ];

      // Success criteria
      analysis.successCriteria = [
        'All tests pass',
        'No type errors',
        'Build succeeds',
        'Code follows existing patterns'
      ];

      return {
        content: [{ type: 'text', text: JSON.stringify(analysis, null, 2) }],
        details: { analysis }
      };
    },
    promptGuidelines: [
      'Use deep_plan before implementing complex features or multi-step changes.',
      'Use deep_plan when the request is ambiguous or has multiple interpretations.'
    ]
  });

  // Log extension loaded
  pi.on('session_start', async (_event, ctx) => {
    ctx.ui.notify('ACP Sub-Agent extension loaded', 'info');
  });
}
