import { workerEnvironment } from './worker-environment.js';
import { acquireRuntime } from './runtime-gate.js';
import type { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import * as fs from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import os from 'node:os';

const ROOT = process.env.MCP_WORKSPACE_ROOT ?? "";
const INPUT = path.join(ROOT, 'files', 'audio');
const OUTPUT = path.join(ROOT, 'files', 'transcripts');
const PYTHON = process.env.MCP_PYTHON_EXE ?? "";
const MODELS = process.env.MCP_WHISPER_MODELS ?? "";
const BIN = process.env.MCP_FFMPEG_BIN ?? "";
const WORKER = fileURLToPath(new URL('./whisper-runtime.py', import.meta.url));
const LOG = path.join(ROOT, 'audit', 'workspace-audit.jsonl');
const parameters = z.object({
  model: z.enum(['large-v3-turbo', 'large-v3', 'medium']).default('large-v3-turbo'),
  task: z.enum(['transcribe', 'translate']).default('transcribe'),
  language: z.string().regex(/^[a-z]{2,3}$/).nullable().default('cs'),
  device: z.enum(['cpu', 'cuda']).default('cpu'), threads: z.number().int().min(1).max(32).default(4),
  audioStream: z.number().int().min(0).max(31).default(0),
  channel: z.number().int().min(0).max(63).nullable().default(null), mixChannels: z.boolean().default(false),
  clips: z.array(z.number().finite().min(0).max(12000)).max(100).default([]),
  temperatures: z.array(z.number().min(0).max(1)).min(1).max(11).default([0]),
  beamSize: z.number().int().min(1).max(10).default(5), bestOf: z.number().int().min(1).max(10).default(5),
  patience: z.number().min(0.1).max(5).nullable().default(null), lengthPenalty: z.number().min(0).max(2).nullable().default(null),
  suppressTokens: z.string().regex(/^-?\d+(,-?\d+)*$/).max(2000).default('-1'),
  initialPrompt: z.string().max(2000).nullable().default(null), carryInitialPrompt: z.boolean().default(false),
  conditionOnPreviousText: z.boolean().default(false),
  compressionRatioThreshold: z.number().min(0.1).max(20).nullable().default(2.4),
  logprobThreshold: z.number().min(-20).max(0).nullable().default(-1),
  noSpeechThreshold: z.number().min(0).max(1).nullable().default(0.6),
  wordTimestamps: z.boolean().default(false), hallucinationSilenceThreshold: z.number().min(0.1).max(600).nullable().default(null),
  prependPunctuations: z.string().max(100).default('\"\'“¿([{-'), appendPunctuations: z.string().max(100).default('\"\'.。,，!！?？:：”) ]}、'),
  highlightWords: z.boolean().default(false), maxLineWidth: z.number().int().min(10).max(200).nullable().default(null),
  maxLineCount: z.number().int().min(1).max(10).nullable().default(null),
  maxWordsPerLine: z.number().int().min(1).max(100).nullable().default(null),
  outputFormat: z.enum(['all', 'txt', 'srt', 'vtt', 'tsv', 'json']).default('all'),
}).strict();
const sourceSchema = z.object({ relativePath: z.string().min(1).max(1000), expectedSha256: z.string().regex(/^[a-f0-9]{64}$/) }).strict();
const extensions = new Set(['.wav', '.mp3', '.flac', '.ogg', '.opus', '.m4a', '.mp4', '.mkv', '.webm', '.mov', '.aac', '.wma']);
type State = 'preparing' | 'awaiting_approval' | 'running' | 'completed' | 'failed' | 'cancelled' | 'unknown_after_stop';
type Job = { id: string; action: string; state: State; createdAt: string; updatedAt: string; dir: string;
  processStartedAt?: string; osCreationTime?: string; pid?: number; child?: ChildProcess; cancel: AbortController;
  error?: string; result?: unknown; stopRequested?: boolean; workerSpawned?: boolean };
const jobs = new Map<string, Job>();
let busy = false;
function result(v: unknown) { return { content: [{ type: 'text' as const, text: JSON.stringify(v, null, 2) }] }; }
function failure(e: unknown) { return { ...result({ error: e instanceof Error ? e.message : String(e) }), isError: true }; }
function inside(root: string, target: string) {
  const rel = path.relative(root, target);
  return rel === '' || (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep));
}
async function cleanExisting(target: string, directory: boolean) {
  const absolute = path.resolve(target);
  let current = path.parse(absolute).root;
  for (const part of absolute.slice(current.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, part);
    const st = await fs.lstat(current);
    if (st.isSymbolicLink() || path.relative(current, await fs.realpath(current)) !== '') throw new Error('Alias/junction rejected: ' + current);
    if (st.isFile() && st.nlink !== 1) throw new Error('Hardlink rejected');
  }
  const st = await fs.stat(absolute);
  if (directory ? !st.isDirectory() : !st.isFile()) throw new Error('Unexpected file type');
  return absolute;
}
async function hash(file: string) {
  const h = crypto.createHash('sha256');
  for await (const b of createReadStream(file)) h.update(b);
  return h.digest('hex');
}
async function validateInput(relative: string, expected: string) {
  if (path.isAbsolute(relative) || /[:\x00-\x1f]/.test(relative) || relative.split(/[\\/]/).some(x => !x || x === '.' || x === '..' || /[. ]$/.test(x))) throw new Error('Unsafe relative recording path');
  const absolute = path.resolve(INPUT, relative);
  if (!inside(INPUT, absolute) || absolute === INPUT) throw new Error('Source outside audio');
  await cleanExisting(absolute, false);
  const st = await fs.stat(absolute);
  if (!extensions.has(path.extname(absolute).toLowerCase()) || st.size > 2 * 1024 ** 3) throw new Error('Unsupported audio/video extension or size over 2 GiB');
  if (await hash(absolute) !== expected) throw new Error('Source hash changed');
  return { relative, absolute, sha256: expected, bytes: st.size };
}
async function context() {
  if (process.platform !== 'win32' || process.env.MCP_ENABLE_WHISPER !== '1') throw new Error('Whisper disabled. Windows operator must set MCP_ENABLE_WHISPER=1.');
  if (![ROOT, PYTHON, MODELS, BIN].every(p => path.isAbsolute(p))) throw new Error("Configure absolute Whisper paths.");
  await Promise.all([cleanExisting(INPUT, true), cleanExisting(OUTPUT, true), cleanExisting(MODELS, true),
    cleanExisting(PYTHON, false), cleanExisting(path.join(BIN, 'ffmpeg.exe'), false), cleanExisting(path.join(BIN, 'ffprobe.exe'), false), cleanExisting(WORKER, false)]);
}
function publicJob(j: Job) {
  return { runId: j.id, action: j.action, state: j.state, createdAt: j.createdAt, updatedAt: j.updatedAt,
    pid: j.pid, processStartedAt: j.processStartedAt, osCreationTime: j.osCreationTime, outputDirectory: j.dir, error: j.error, result: j.result, stopRequested: !!j.stopRequested,
    note: 'Background job on Windows, not sandbox. Only in-memory live child ownership is actionable; no automatic resume after restart.' };
}
async function persist(j: Job) {
  await cleanExisting(j.dir, true);
  // Internal state is the only rewritten file; raw ASR artifacts are new and immutable to the tool.
  const file = path.join(j.dir, 'state.json');
  try { await cleanExisting(file, false); } catch (e: any) { if (e.code !== 'ENOENT') throw e; }
  await fs.writeFile(file, JSON.stringify(publicJob(j), null, 2), { encoding: 'utf8' });
}
async function audit(j: Job, status: string) {
  await fs.appendFile(LOG, JSON.stringify({ timestamp: new Date().toISOString(), actor: 'workspace-mcp',
    operationId: j.id, action: 'whisper', status, kind: j.action, state: j.state }) + '\n');
}
async function state(j: Job, s: State) { j.state = s; j.updatedAt = new Date().toISOString(); await persist(j); }
async function approve(j: Job, summary: unknown) {
  const script = String.raw`
$ErrorActionPreference='Stop'
try {
 if (-not [Environment]::UserInteractive) { throw 'Interactive Windows required' }
 [Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false)
 Add-Type -AssemblyName System.Windows.Forms
 $text=([Console]::In.ReadToEnd() | ConvertFrom-Json | ConvertTo-Json -Depth 12)
 $a=[System.Windows.Forms.MessageBox]::Show($text,'Whisper: schvaleni planu','YesNo','Question','Button2')
 if ($a -ne 'Yes') { exit 10 }
 $b=[System.Windows.Forms.MessageBox]::Show(('Spustit tento lokalni beh?'+[Environment]::NewLine+$text),'Whisper: potvrzeni provedeni','YesNo','Warning','Button2')
 if ($b -ne 'Yes') { exit 11 }
 [Console]::Out.Write('APPROVED')
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 12 }
`;
  await new Promise<void>((resolve, reject) => {
    const child = execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      ['-NoLogo', '-NoProfile', '-STA', '-Command', script],
      { windowsHide: true, timeout: 120000, maxBuffer: 8192, signal: j.cancel.signal }, (error, stdout, stderr) => {
        j.child = undefined;
        if (error || stdout.trim() !== 'APPROVED') reject(new Error('Approval denied, expired or failed: ' + (stderr.trim() || String(error?.code || 'missing approval'))));
        else resolve();
      });
    j.child = child;
    child.stdin?.on('error', () => {}); child.stdin?.end(JSON.stringify(summary));
  });
}
async function worker(j: Job, spec: unknown) {
  return new Promise<unknown>((resolve, reject) => {
    const child = spawn(PYTHON, ['-I', '-B', WORKER], { shell: false, windowsHide: true,
      env: { ...workerEnvironment(), PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8' }, stdio: ['pipe', 'pipe', 'pipe'] });
    j.child = child; j.workerSpawned = true; j.pid = child.pid; j.processStartedAt = new Date().toISOString();
    let out = '', err = '', overflow = false;
    child.stdout?.on('data', b => { if (out.length < 1_000_000) out += b.toString('utf8'); else overflow = true; });
    child.stderr?.on('data', b => { if (err.length < 10000) err += b.toString('utf8'); });
    child.stdin?.on('error', () => {});
    child.once('error', reject);
    child.once('close', (code) => {
      j.child = undefined; child.stdin?.end();
      if (overflow) return reject(new Error('Worker output exceeded bound'));
      let parsed: any;
      try { parsed = JSON.parse(out); } catch { return reject(new Error('Worker failed without JSON result: ' + err.slice(-4000))); }
      if (code !== 0 || parsed.failed) reject(new Error(parsed.error || ('Worker exit ' + code)));
      else resolve(parsed);
    });
    child.stdin?.write(JSON.stringify({ ...(spec as object), _control: 'stdin-v1' }) + '\n');
    void processIdentity(child).then(async identity => {
      j.osCreationTime = identity.creationTime;
      await persist(j);
    }).catch(e => {
      // Never infer a live PID after a fast exit; result completion still comes via close.
      if (child.exitCode === null && child.signalCode === null) j.error = 'Process identity unavailable: ' + String(e);
    });
  });
}
async function launch(action: 'preflight' | 'transcribe', inputs: z.infer<typeof sourceSchema>[], p: z.infer<typeof parameters>, resumeRunId?: string) {
  if (busy) throw new Error('One active Whisper job allowed; inspect status first');
  const releaseRuntime = await acquireRuntime('whisper:' + action, OUTPUT);
  busy = true;
  try {
    await context();
    if (p.task === 'translate' && p.model === 'large-v3-turbo') throw new Error('Translate requires medium or large-v3');
    if ((p.highlightWords || p.maxLineWidth || p.maxLineCount || p.maxWordsPerLine || p.hallucinationSilenceThreshold) && !p.wordTimestamps) throw new Error('Requested subtitle/silence option requires wordTimestamps');
    if (p.maxLineWidth && p.maxWordsPerLine) throw new Error('Choose maxLineWidth OR maxWordsPerLine');
    if (p.clips.some((v, i, a) => i > 0 && a[i - 1] >= v)) throw new Error('Clip boundaries must be increasing');
    if (p.mixChannels && p.channel !== null) throw new Error('Choose channel selection OR channel mixing');
    const validated: Awaited<ReturnType<typeof validateInput>>[] = [];
    for (const input of inputs) validated.push(await validateInput(input.relativePath, input.expectedSha256));
    if (resumeRunId) await cleanExisting(path.join(OUTPUT, resumeRunId), true);
    const id = crypto.randomUUID(), dir = path.join(OUTPUT, id);
    await fs.mkdir(dir); // unique run, never recursive or overwrite
    const now = new Date().toISOString();
    const j: Job = { id, action, state: 'preparing', createdAt: now, updatedAt: now, dir, cancel: new AbortController() };
    jobs.set(id, j);
    await persist(j); await audit(j, 'started');
    const spec = { action, models: MODELS, ffmpeg: path.join(BIN, 'ffmpeg.exe'), ffprobe: path.join(BIN, 'ffprobe.exe'),
      output: dir, resumeRunId, maxDecodeSeconds: 3600, hostMemory: { totalBytes: os.totalmem(), freeBytes: os.freemem(), logicalCPUs: os.availableParallelism() }, inputs: validated, parameters: p };
    await fs.writeFile(path.join(dir, 'plan.json'), JSON.stringify(spec, null, 2), { flag: 'wx' });
    const run = async () => {
      try {
        if (action === 'transcribe') {
          await state(j, 'awaiting_approval');
          await approve(j, { runId: id, action, inputs: validated.map(x => ({ relative: x.relative, sha256: x.sha256, bytes: x.bytes })),
            parameters: p, resumeRunId, outputDirectory: dir, localOnly: true, sourceMutationAllowed: false, installAllowed: false });
        }
        if (j.cancel.signal.aborted) throw new Error('Cancelled before execution');
        await context();
        for (const x of validated) await validateInput(x.relative, x.sha256);
        await state(j, 'running');
        j.result = await worker(j, spec);
        if (j.cancel.signal.aborted) throw new Error('Cancelled; outputs incomplete');
        await state(j, 'completed'); await audit(j, 'success');
      } catch (e) {
        j.error = e instanceof Error ? e.message : String(e);
        await state(j, j.cancel.signal.aborted ? (j.workerSpawned ? 'unknown_after_stop' : 'cancelled') : 'failed');
        await audit(j, 'failed');
      } finally { busy = false; releaseRuntime(); }
    };
    void run().catch(e => { j.error = 'State/audit failure: ' + String(e); j.state = 'failed'; busy = false; releaseRuntime(); });
    return publicJob(j);
  } catch (e) { busy = false; releaseRuntime(); throw e; }
}
async function status(id: string) {
  const j = jobs.get(id);
  if (j) return publicJob(j);
  await context();
  const dir = path.join(OUTPUT, id); await cleanExisting(dir, true);
  const file = path.join(dir, 'state.json'); await cleanExisting(file, false);
  const saved = JSON.parse(await fs.readFile(file, 'utf8'));
  return { ...saved, state: ['running', 'preparing', 'awaiting_approval'].includes(saved.state) ? 'unknown_after_restart' : saved.state,
    liveProcessVerified: false, stopAllowed: false, note: 'Historical record only; saved PID is never used for stop.' };
}
async function processIdentity(child: ChildProcess): Promise<{ creationTime: string }> {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) throw new Error('Child already exited');
  const script = String.raw`
$ErrorActionPreference='Stop'
$idToCheck=[int][Console]::In.ReadToEnd()
$p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$idToCheck)
if (-not $p) { throw 'Process missing' }
@{creationTime=$p.CreationDate.ToUniversalTime().ToString('o');executable=$p.ExecutablePath} | ConvertTo-Json -Compress
`;
  return new Promise((resolve, reject) => {
    const query = execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      ['-NoLogo', '-NoProfile', '-Command', script], { windowsHide: true, timeout: 10000, maxBuffer: 4096 }, (error, out) => {
        if (error) return reject(error);
        try {
          const identity = JSON.parse(out);
          if (identity.executable?.toLowerCase() !== PYTHON.toLowerCase() || !identity.creationTime || child.exitCode !== null || child.signalCode !== null) throw new Error('Owned Python identity not verified');
          resolve(identity);
        } catch (e) { reject(e); }
      });
    query.stdin?.on('error', () => {}); query.stdin?.end(String(child.pid));
  });
}
async function stop(id: string) {
  const j = jobs.get(id);
  if (!j || !j.child || j.child.exitCode !== null || j.child.signalCode !== null) throw new Error('No verified live owned child to stop');
  if (j.state === 'awaiting_approval') {
    await audit(j, 'stop_requested'); j.cancel.abort();
    return { runId: id, stopRequested: true, stoppedVerified: false };
  }
  const child = j.child;
  if (j.stopRequested) throw new Error('Stop already requested; inspect status, do not retry');
  if (!child.stdin || !child.stdin.writable) throw new Error('Private control channel unavailable; no stop attempted');
  await audit(j, 'stop_requested');
  if (j.child !== child || child.exitCode !== null || child.signalCode !== null) throw new Error('Run changed; no stop attempted');
  j.stopRequested = true;
  j.cancel.abort();
  await new Promise<void>((resolve, reject) => child.stdin!.write('cancel\n', error => error ? reject(error) : resolve()));
  return { runId: id, stopRequested: true, stoppedVerified: false,
    next: 'Cooperative request; inference can take time. Status remains uncertain until reviewed; partial outputs retained.' };
}
export function registerWhisperTools(server: McpServer) {
  server.registerTool('whisper_preflight', { description: 'Local Windows background preflight; checks actual imports, versions, FFmpeg and all three model hashes. No install/download/inference. Requires enabled scoped roots.', inputSchema: z.object({}).strict() },
    async () => { try { return result(await launch('preflight', [], parameters.parse({}))); } catch (e) { return failure(e); } });
  server.registerTool('whisper_start', { description: 'Starts bounded local ASR/English translation batch from audio. New versioned outputs only in transcripts. Two Windows confirmations. Returns runId immediately; poll status. No automatic downloads or installs.',
    inputSchema: z.object({ inputs: z.array(sourceSchema).min(1).max(20), parameters: parameters.optional(), resumeRunId: z.string().uuid().optional() }).strict() },
    async ({ inputs, parameters: p, resumeRunId }) => { try { return result(await launch('transcribe', inputs, parameters.parse(p ?? {}), resumeRunId)); } catch (e) { return failure(e); } });
  server.registerTool('whisper_status', { description: 'Read local owned run state/result. Historical PID is not proof of live execution.', inputSchema: z.object({ runId: z.string().uuid() }).strict(), annotations: { readOnlyHint: true } },
    async ({ runId }) => { try { return result(await status(runId)); } catch (e) { return failure(e); } });
  server.registerTool('whisper_stop', { description: 'Requests cooperative cancellation through the live worker control pipe. Inference may finish first; descendant quiescence is not proven. No PID or process name. Partial outputs retained.', inputSchema: z.object({ runId: z.string().uuid() }).strict() },
    async ({ runId }) => { try { return result(await stop(runId)); } catch (e) { return failure(e); } });
}
