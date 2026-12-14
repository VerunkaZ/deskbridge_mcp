import * as fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

const ACTIVE = new Set(['preparing', 'awaiting_approval', 'running', 'stop_requested', 'recovering', 'recovery_required', 'unknown_after_restart']);
let current: { token: string; owner: string } | undefined;
export function gateState() { return current ? { owner: current.owner, busy: true } : { busy: false }; }
export async function checkedPath(file: string, kind: 'file' | 'dir') {
  const absolute = path.resolve(file);
  let p = path.parse(absolute).root;
  for (const part of absolute.slice(p.length).split(path.sep).filter(Boolean)) {
    p = path.join(p, part);
    const st = await fs.lstat(p);
    if (st.isSymbolicLink() || path.relative(p, await fs.realpath(p)) !== '') throw new Error('Alias/junction rejected: ' + p);
    if (st.isFile() && st.nlink !== 1) throw new Error('Hardlink rejected: ' + p);
  }
  const st = await fs.stat(absolute);
  if (kind === 'file' ? !st.isFile() : !st.isDirectory()) throw new Error('Unexpected file type');
  return absolute;
}
export async function assertNoUnresolvedJobs(output: string) {
  await checkedPath(output, 'dir');
  const entries = await fs.readdir(output, { withFileTypes: true });
  if (entries.length > 10000) throw new Error('Run index exceeds safety bound; operator review needed');
  for (const entry of entries) {
    if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(entry.name)) continue;
    const dir = path.join(output, entry.name);
    await checkedPath(dir, 'dir');
    const state = path.join(dir, 'state.json');
    let raw: string;
    try {
      await checkedPath(state, 'file');
      if ((await fs.stat(state)).size > 1_000_000) throw new Error('Oversize saved state');
      raw = await fs.readFile(state, 'utf8');
    } catch (e: any) { if (e.code === 'ENOENT') throw new Error('Run without state requires operator review: ' + entry.name); throw e; }
    const saved = JSON.parse(raw);
    if (!['completed','failed','cancelled'].includes(saved.state) || ACTIVE.has(saved.state)) throw new Error('Unresolved run ' + entry.name + '; do not act on its saved PID. Resolve ownership/recovery before new work.');
  }
}
export async function acquireRuntime(owner: string, output: string) {
  if (current) throw new Error('Runtime occupied by ' + current.owner);
  const lease = { token: crypto.randomUUID(), owner };
  current = lease; // before asynchronous inspection, so requests cannot race inside this MCP process
  try { await assertNoUnresolvedJobs(output); }
  catch (e) { if (current?.token === lease.token) current = undefined; throw e; }
  let released = false;
  return () => {
    if (!released && current?.token === lease.token) { current = undefined; released = true; }
  };
}
