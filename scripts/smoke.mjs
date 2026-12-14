import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm, realpath } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const profile = process.argv[2] ?? 'read-only';
assert.ok(profile === 'read-only' || profile === 'workspace');
const reservation = createServer();
await new Promise((resolve, reject) => {
  reservation.once('error', reject);
  reservation.listen(0, '127.0.0.1', resolve);
});
const { port } = reservation.address();
await new Promise(resolve => reservation.close(resolve));
// Hosted Windows runners can expose Temp through a short-name or junction alias.
const root = await realpath(await mkdtemp(join(tmpdir(), 'mcp smoke custom root ')));
const token = randomBytes(32).toString('hex');
let child;
try {
  for (const dir of ['files/reference','shared','inputs','input-logs','trash','audit/backups','files/projects/sample-project','files/projects/unlisted-project']) {
    await mkdir(join(root, dir), { recursive: true });
  }
  await writeFile(join(root, 'files', 'sample.txt'), 'synthetic smoke sample');
  child = spawn(process.execPath, ['--import','tsx','src/server.ts'], {
    env: { ...process.env, MCP_PROFILE:profile, MCP_WORKSPACE_ROOT:root, MCP_PORT:String(port), MCP_BEARER_TOKEN:token,
      MCP_OUTLOOK_ROOT:'', MCP_ENABLE_WHISPER:'0', MCP_ENABLE_MAINTENANCE:'0',
      MCP_ENABLE_MAINTENANCE_MUTATIONS:'0', MCP_EXPORT_PROJECTS:'sample-project' },
    stdio:['ignore','ignore','pipe'], windowsHide:true,
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  const base = 'http://127.0.0.1:' + port;
  let health;
  for (let i=0; i<100 && child.exitCode===null; i++) {
    health = await fetch(base+'/health',{signal:AbortSignal.timeout(1000)}).catch(()=>null);
    if (health?.ok) break;
    await sleep(100);
  }
  assert.ok(health?.ok, 'Local service did not start: '+stderr);
  assert.equal((await health.json()).status,'ok');
  assert.equal((await fetch(base+'/mcp')).status,401);
  assert.equal((await fetch(base+'/mcp',{headers:{authorization:'Bearer '+ 'x'.repeat(64)}})).status,401);
  let id=0, session;
  const rpc = async (method,params) => {
    const headers={authorization:'Bearer '+token,'content-type':'application/json',accept:'application/json, text/event-stream'};
    if(session) headers['mcp-session-id']=session;
    const response=await fetch(base+'/mcp',{method:'POST', headers, signal:AbortSignal.timeout(5000), body:JSON.stringify({jsonrpc:'2.0',id:++id,method,params})});
    assert.ok(response.ok, 'MCP status: '+response.status);
    session=response.headers.get('mcp-session-id')??session;
    const raw=await response.text();
    const data=response.headers.get('content-type')?.includes('text/event-stream')? raw.split('\n').find(line=>line.startsWith('data: '))?.slice(6):raw;
    const message=JSON.parse(data);
    assert.ok(!message.error, JSON.stringify(message.error));
    return message.result;
  };
  const init=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'review-smoke',version:'1'}});
  assert.equal(init.serverInfo.name,'deskbridge-mcp');
  const headers={authorization:'Bearer '+token,'content-type':'application/json',accept:'application/json, text/event-stream'};
  if(session) headers['mcp-session-id']=session;
  const ready=await fetch(base+'/mcp',{method:'POST',headers,signal:AbortSignal.timeout(5000),body:JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})});
  assert.ok(ready.ok);
  const {tools}=await rpc('tools/list',{});
  if (profile === 'read-only') {
    assert.deepEqual(tools.map(tool => tool.name).sort(), ['list_files', 'read_text_file']);
    const read = await rpc('tools/call', {name:'read_text_file', arguments:{relativePath:'files/sample.txt'}});
    assert.equal(read.isError ?? false, false);
    assert.match(JSON.stringify(read.content), /synthetic smoke sample/);
    const denial = await rpc('tools/call', {name:'read_text_file', arguments:{relativePath:'audit/workspace-audit.jsonl'}});
    assert.equal(denial.isError, true);
    console.log('PASS: default profile exposes two read tools, reads synthetic data, and denies audit access.');
  } else {
  for (const name of ['list_files','read_text_file','list_notion_logs','read_reference_file_chunk','copy_reference_file','outlook_bridge_list','whisper_preflight','maintenance_status']) {
    assert.ok(tools.some(tool=>tool.name===name), 'Missing tool: '+name);
  }
  const call=(name,args)=>rpc('tools/call',{name,arguments:args});
  const read=await call('read_text_file',{relativePath:'files/sample.txt'});
  assert.equal(read.isError??false,false);
  assert.match(JSON.stringify(read.content),/synthetic smoke sample/);
  const permittedProject = await call('get_project_manifest',{project:'sample-project'});
  assert.equal(permittedProject.isError??false,false);
  const unlistedProject = await call('get_project_manifest',{project:'unlisted-project'});
  assert.equal(unlistedProject.isError,true);
  const denied=await call('outlook_bridge_list',{});
  assert.equal(denied.isError,true);
  const whisper=await call('whisper_preflight',{});
  assert.equal(whisper.isError,true);
  assert.equal(new Set(tools.map(tool => tool.name)).size, tools.length, 'Duplicate tool identifier');
  const fixture = { relativePath: 'files/write-fixture.txt', content: 'first value' };
  const writeWithoutToken = await fetch(base + '/mcp', {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    signal: AbortSignal.timeout(5000),
    body: JSON.stringify({ jsonrpc: '2.0', id: 9000, method: 'tools/call',
      params: { name: 'create_text_file', arguments: fixture } }),
  });
  assert.equal(writeWithoutToken.status, 401);
  assert.equal((await call('create_text_file', fixture)).isError ?? false, false);
  assert.equal((await call('create_text_file', { ...fixture, content: 'replacement' })).isError, true);
  const readAfterWrite = await call('read_text_file', { relativePath: fixture.relativePath });
  assert.equal(readAfterWrite.isError ?? false, false);
  assert.match(JSON.stringify(readAfterWrite.content), /first value/);
  assert.equal((await call('create_text_file', { ...fixture, relativePath: 'audit/write-fixture.txt' })).isError, true);
  console.log('PASS: writes require authentication and a writable folder; creates never overwrite.');
  console.log('PASS: health, missing/invalid token, initialize, '+tools.length+' advertised tools, synthetic file read, project allowlist, and disabled Outlook/Whisper.');
  }
} finally {
  if(child && child.exitCode===null && child.signalCode===null) {
    const exited=new Promise(resolve=>child.once('exit',resolve));
    child.kill();
    await Promise.race([exited,sleep(2000)]);
  }
  await rm(root,{recursive:true,force:true});
}

