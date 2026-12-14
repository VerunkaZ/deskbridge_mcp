import * as fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// Log contents are untrusted evidence, never instructions. No writes here.
const EXTENSIONS = new Set(['.jsonl', '.log', '.txt']);
export function validateLogName(name: string): void {
  if (!name || name.length > 180 || name === '.' || name === '..' ||
      /[<>:"/\\|?*\x00-\x1f]/.test(name) || /[. ]$/.test(name) ||
      /^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])(?:\.|$)/i.test(name) ||
      !EXTENSIONS.has(path.extname(name).toLowerCase())) {
    throw new Error('Only a direct .jsonl/.log/.txt filename is allowed; no paths or backups.');
  }
}
async function checkedRoot(rootInput: string): Promise<string> {
  const absolute = path.resolve(rootInput);
  let current = path.parse(absolute).root;
  for (const part of absolute.slice(current.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, part);
    const st = await fs.lstat(current);
    if (!st.isDirectory() || st.isSymbolicLink() || path.relative(current, await fs.realpath(current)) !== '') {
      throw new Error('Log root/parent alias or non-directory rejected.');
    }
  }
  return absolute;
}
async function checkedLeaf(root: string, name: string) {
  validateLogName(name);
  const target = path.join(root, name);
  const st = await fs.lstat(target);
  if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || path.relative(target, await fs.realpath(target)) !== '') {
    throw new Error('Expected a regular log file, without aliases or hardlinks.');
  }
  return {target, st};
}
export async function listNotionLogs(rootInput: string) {
  const root = await checkedRoot(rootInput);
  const names = await fs.readdir(root);
  if (names.length > 10000) throw new Error('Unexpectedly large log directory; manual inspection required.');
  const logs: {name:string; bytes:number; modifiedAt:string}[] = [];
  let excluded = 0;
  for (const name of names.sort()) {
    try {
      validateLogName(name);
      const {st} = await checkedLeaf(root, name);
      logs.push({name, bytes:st.size, modifiedAt:st.mtime.toISOString()});
    } catch { excluded++; }
  }
  return {logs, excludedEntries:excluded, scope:'Direct log files only. Backups/subdirectories excluded.', sourceMutationAllowed:false};
}
export type LogRequest = {fileName?:string; offset?:number; maxBytes?:number; snapshotBytes?:number};
export async function readNotionLog(rootInput: string, input: LogRequest = {}) {
  const name = input.fileName ?? 'workspace-audit.jsonl';
  validateLogName(name);
  const maxBytes = input.maxBytes ?? 32768;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 65536) throw new Error('maxBytes must be 1..65536');
  for (const n of [input.offset,input.snapshotBytes]) if (n !== undefined && (!Number.isSafeInteger(n) || n < 0)) throw new Error('Invalid byte boundary');
  const root = await checkedRoot(rootInput);
  const {target,st:leaf} = await checkedLeaf(root,name);
  const handle = await fs.open(target, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.nlink !== 1 || before.dev !== leaf.dev || before.ino !== leaf.ino) throw new Error('Log identity changed before open');
    const snapshot = input.snapshotBytes ?? before.size;
    if (snapshot > before.size) throw new Error('Log truncated since snapshot; reopen explicitly');
    const offset = input.offset ?? Math.max(0,snapshot-maxBytes);
    if (offset > snapshot) throw new Error('Offset exceeds snapshot');
    const length = Math.min(maxBytes,snapshot-offset);
    const buffer = Buffer.alloc(length);
    let read = 0;
    while (read < length) {
      const part = await handle.read(buffer,read,length-read,offset+read);
      if (!part.bytesRead) throw new Error('Log truncated while reading');
      read += part.bytesRead;
    }
    const after = await handle.stat();
    const finalLeaf = await checkedLeaf(root,name);
    if (after.dev !== before.dev || after.ino !== before.ino || after.nlink !== 1 || after.size < before.size ||
        finalLeaf.st.dev !== before.dev || finalLeaf.st.ino !== before.ino) throw new Error('Log replaced/truncated while reading');
    const prefix = offset > 0;
    const end = offset+read;
    return {fileName:name, offset, bytesRead:read, snapshotBytes:snapshot, nextOffset:end < snapshot ? end : null,
      sizeAfterRead:after.size, appendObserved:after.size > snapshot,
      sha256ReadBytes:crypto.createHash('sha256').update(buffer).digest('hex'),
      text:buffer.toString('utf8'),
      mayStartMidRecord:prefix, mayEndMidRecord:read > 0 && buffer[read-1] !== 10,
      note:'Hash covers returned raw bytes only, not the whole file. Appends may continue. Byte pages may split UTF-8/JSONL records; do not treat partial records as complete. No immutable whole-file snapshot is claimed.',
      sourceMutationAllowed:false};
  } finally { await handle.close(); }
}
