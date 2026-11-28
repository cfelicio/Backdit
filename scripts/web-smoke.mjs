#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const defaultBin =
  process.platform === 'win32'
    ? path.resolve('target/release/backdit.exe')
    : path.resolve('target/release/backdit');

const binPath = path.resolve(process.argv[2] || defaultBin);
if (!fs.existsSync(binPath)) {
  throw new Error(`Compiled backdit binary not found at: ${binPath}`);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        server.close();
        reject(new Error('Failed to acquire ephemeral port'));
        return;
      }
      const port = addr.port;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitFor(label, timeoutMs, fn) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const result = await fn();
      if (result !== undefined && result !== false && result !== null) {
        return result;
      }
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(
    `Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? `: ${lastErr.message}` : ''}`,
  );
}

function assertSecurityHeaders(res) {
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  const csp = res.headers.get('content-security-policy') || '';
  assert.match(csp, /script-src 'self'/);
}

function spawnDaemon(args, cwd, env) {
  const logs = [];
  const child = spawn(binPath, args, {
    cwd,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => logs.push(chunk.toString()));
  child.stderr.on('data', (chunk) => logs.push(chunk.toString()));
  return { child, logs };
}

async function stopChild(proc) {
  if (!proc || proc.child.exitCode !== null) return;
  const exited = new Promise((resolve) => proc.child.once('exit', resolve));
  proc.child.kill('SIGTERM');
  const winner = await Promise.race([
    exited.then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), 5000)),
  ]);
  if (!winner && proc.child.exitCode === null) {
    proc.child.kill('SIGKILL');
    await exited;
  }
}

async function main() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'backdit-web-smoke-'));
  const isolatedCwd = path.join(tmpRoot, 'isolated-cwd');
  const cfgDir = path.join(tmpRoot, 'config');
  const dataDir = path.join(tmpRoot, 'data');
  const chunksDir = path.join(tmpRoot, 'chunks');
  fs.mkdirSync(isolatedCwd, { recursive: true });
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(chunksDir, { recursive: true });

  let activeProc = null;

  try {
    const apiPort = await getFreePort();
    const p2pPort = await getFreePort();
    const baseUrl = `http://127.0.0.1:${apiPort}`;

    const env = {
      ...process.env,
      BACKDIT_CONFIG_DIR: cfgDir,
      BACKDIT_DATA_DIR: dataDir,
      BACKDIT_CHUNKS_DIR: chunksDir,
      BACKDIT_API_BIND: '127.0.0.1',
      BACKDIT_API_PORT: String(apiPort),
      BACKDIT_P2P_PORT: String(p2pPort),
      BACKDIT_ENABLE_UPNP: 'false',
      BACKDIT_ALLOW_LOCAL_PEERS: 'true',
      RUST_LOG: 'info',
    };

    console.log(`[web-smoke] Spawning isolated daemon from ${isolatedCwd} on ${baseUrl}`);
    activeProc = spawnDaemon(['daemon'], isolatedCwd, env);

    const initTokenPath = path.join(cfgDir, 'init_token');
    const apiTokenPath = path.join(cfgDir, 'api_token');

    await waitFor('init_token and setup HTTP listener', 20000, async () => {
      if (activeProc.child.exitCode !== null) {
        throw new Error(`Daemon exited early (${activeProc.child.exitCode}):\n${activeProc.logs.join('')}`);
      }
      if (!fs.existsSync(initTokenPath) || !fs.existsSync(apiTokenPath)) return false;
      const res = await fetch(`${baseUrl}/`);
      return res.status === 200 ? res : false;
    });

    const initToken = fs.readFileSync(initTokenPath, 'utf8').trim();
    const apiToken = fs.readFileSync(apiTokenPath, 'utf8').trim();
    assert.equal(initToken.length, 64);
    assert.equal(apiToken.length, 64);

    // 1. Setup Web UI HTML + security headers + .gitkeep exclusion
    const rootInitRes = await fetch(`${baseUrl}/`);
    assert.equal(rootInitRes.status, 200);
    assert.match(rootInitRes.headers.get('content-type') || '', /text\/html/);
    assertSecurityHeaders(rootInitRes);
    const rootHtml = await rootInitRes.text();
    assert.match(rootHtml, /<div id="root"/);

    const gitkeepInitRes = await fetch(`${baseUrl}/.gitkeep`);
    assert.notEqual(gitkeepInitRes.status, 200, '/.gitkeep must not be served');

    // 2. Unauthenticated /api/v1/status must return 401 JSON (never HTML)
    const unauthStatus = await fetch(`${baseUrl}/api/v1/status`);
    assert.equal(unauthStatus.status, 401);
    assert.match(unauthStatus.headers.get('content-type') || '', /application\/json/);

    // 3. Authenticated init flow + one-time launch code exchange
    const initMintRes = await fetch(`${baseUrl}/api/v1/auth/launch-code`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${initToken}` },
    });
    assert.equal(initMintRes.status, 200);
    const initMintJson = await initMintRes.json();
    assert.equal(initMintJson.code.length, 64);

    const initExRes = await fetch(`${baseUrl}/api/v1/auth/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: initMintJson.code }),
    });
    assert.equal(initExRes.status, 200);
    const initExJson = await initExRes.json();
    assert.equal(initExJson.token, initToken);
    assert.equal(initExJson.mode, 'init');

    const initReplayRes = await fetch(`${baseUrl}/api/v1/auth/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: initMintJson.code }),
    });
    assert.equal(initReplayRes.status, 401);

    const setupFsRes = await fetch(`${baseUrl}/api/v1/fs/list?include_files=true`, {
      headers: { Authorization: `Bearer ${initToken}` },
    });
    assert.equal(setupFsRes.status, 200);
    const setupFsJson = await setupFsRes.json();
    assert.ok(Array.isArray(setupFsJson.entries), 'fs/list must return entries array');

    const initRes = await fetch(`${baseUrl}/api/v1/init`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${initToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        data_dir: dataDir,
        chunks_dir: chunksDir,
        quota_gb: 5,
        port: p2pPort,
      }),
    });
    assert.equal(initRes.status, 200);
    const initJson = await initRes.json();
    assert.equal(initJson.success, true);
    assert.equal(initJson.mnemonic.length, 24);
    assert.equal(initJson.api_token, apiToken, 'init must return api_token for seamless handoff');

    const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
    const cargoToml = fs.readFileSync(path.join(repoRoot, 'Cargo.toml'), 'utf8');
    const versionMatch = cargoToml.match(/^version\s*=\s*"([^"]+)"/m);
    assert.ok(versionMatch, 'Could not parse package version from Cargo.toml');
    const expectedVersion = versionMatch[1];

    // 4. Wait for full daemon startup and /healthz
    const healthz = await waitFor('/healthz 200 OK', 25000, async () => {
      if (activeProc.child.exitCode !== null) {
        throw new Error(`Daemon exited during startup:\n${activeProc.logs.join('')}`);
      }
      const res = await fetch(`${baseUrl}/healthz`);
      if (res.status !== 200) return false;
      return await res.json();
    });
    assert.equal(healthz.status, 'ok');
    assert.equal(healthz.version, expectedVersion);
    assert.equal(healthz.profile, 'desktop');
    console.log('[web-smoke] GET /healthz OK:', JSON.stringify(healthz));

    // 5. Full daemon Web UI & headers
    const rootRes = await fetch(`${baseUrl}/`);
    assert.equal(rootRes.status, 200);
    assert.match(rootRes.headers.get('content-type') || '', /text\/html/);
    assertSecurityHeaders(rootRes);

    const gitkeepRes = await fetch(`${baseUrl}/.gitkeep`);
    assert.notEqual(gitkeepRes.status, 200, '/.gitkeep must not be served');

    // 6. Unauthenticated /api/v1/status returns 401 JSON
    const unauthFullStatus = await fetch(`${baseUrl}/api/v1/status`);
    assert.equal(unauthFullStatus.status, 401);
    assert.match(unauthFullStatus.headers.get('content-type') || '', /application\/json/);

    // 7. Authenticated status, launch-code exchange, fs/list, and Prometheus
    const authHeaders = { Authorization: `Bearer ${apiToken}` };
    const daemonMintRes = await fetch(`${baseUrl}/api/v1/auth/launch-code`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(daemonMintRes.status, 200);
    const daemonMintJson = await daemonMintRes.json();
    assert.equal(daemonMintJson.code.length, 64);

    const daemonExRes = await fetch(`${baseUrl}/api/v1/auth/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: daemonMintJson.code }),
    });
    assert.equal(daemonExRes.status, 200);
    const daemonExJson = await daemonExRes.json();
    assert.equal(daemonExJson.token, apiToken);
    assert.equal(daemonExJson.mode, 'daemon');

    const daemonReplayRes = await fetch(`${baseUrl}/api/v1/auth/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: daemonMintJson.code }),
    });
    assert.equal(daemonReplayRes.status, 401);

    const statusRes = await fetch(`${baseUrl}/api/v1/status`, { headers: authHeaders });
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.version, expectedVersion);
    assert.ok(statusJson.peer_id, 'status must include peer_id');

    const fsRes = await fetch(`${baseUrl}/api/v1/fs/list?include_files=true`, {
      headers: authHeaders,
    });
    assert.equal(fsRes.status, 200);
    const fsJson = await fsRes.json();
    assert.ok(Array.isArray(fsJson.entries));

    const promRes = await fetch(`${baseUrl}/metrics/prometheus`, { headers: authHeaders });
    assert.equal(promRes.status, 200);
    assert.match(promRes.headers.get('content-type') || '', /text\/plain/);
    const promText = await promRes.text();
    assert.match(promText, /^backdit_up 1$/m);

    // 8. Local-path API validation endpoints & config metadata respond deterministically
    const cfgRes = await fetch(`${baseUrl}/api/v1/config`, { headers: authHeaders });
    assert.equal(cfgRes.status, 200);
    const cfgJson = await cfgRes.json();
    assert.ok(cfgJson.network?.api_port, 'config must include network.api_port');
    assert.ok(cfgJson.config_dir, 'config must include config_dir');
    assert.ok(cfgJson.logs_dir, 'config must include logs_dir');

    const badLocalEmpty = await fetch(`${baseUrl}/api/v1/files/upload-local`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: '' }),
    });
    assert.equal(badLocalEmpty.status, 400);
    assert.match(badLocalEmpty.headers.get('content-type') || '', /application\/json/);

    const missingLocal = await fetch(`${baseUrl}/api/v1/files/upload-local`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: path.join(tmpRoot, 'does-not-exist.bin') }),
    });
    assert.equal(missingLocal.status, 404);
    assert.match(missingLocal.headers.get('content-type') || '', /application\/json/);

    const badLocalDownload = await fetch(`${baseUrl}/api/v1/files/not-a-uuid/download-local`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ dest_dir: isolatedCwd }),
    });
    assert.equal(badLocalDownload.status, 400);
    assert.match(badLocalDownload.headers.get('content-type') || '', /application\/json/);

    // 9. Graceful shutdown and restart with --no-web-ui
    const shutdownRes = await fetch(`${baseUrl}/api/v1/shutdown`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(shutdownRes.status, 200);
    await waitFor('daemon graceful exit', 20000, () => activeProc.child.exitCode !== null);
    activeProc = null;

    const apiPort2 = await getFreePort();
    const p2pPort2 = await getFreePort();
    const baseUrl2 = `http://127.0.0.1:${apiPort2}`;
    const env2 = {
      ...env,
      BACKDIT_API_PORT: String(apiPort2),
      BACKDIT_P2P_PORT: String(p2pPort2),
    };

    console.log(`[web-smoke] Restarting with --no-web-ui on ${baseUrl2}`);
    activeProc = spawnDaemon(['daemon', '--no-web-ui'], isolatedCwd, env2);

    const healthz2 = await waitFor('/healthz after --no-web-ui restart', 25000, async () => {
      if (activeProc.child.exitCode !== null) {
        throw new Error(`--no-web-ui daemon exited early:\n${activeProc.logs.join('')}`);
      }
      const res = await fetch(`${baseUrl2}/healthz`);
      if (res.status !== 200) return false;
      return await res.json();
    });
    assert.equal(healthz2.status, 'ok');
    assert.equal(healthz2.version, expectedVersion);

    const disabledRoot = await fetch(`${baseUrl2}/`);
    assert.notEqual(disabledRoot.status, 200, '--no-web-ui must not serve HTML on /');
    assert.doesNotMatch(disabledRoot.headers.get('content-type') || '', /text\/html/);

    const shutdownRes2 = await fetch(`${baseUrl2}/api/v1/shutdown`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(shutdownRes2.status, 200);
    await waitFor('--no-web-ui daemon exit', 20000, () => activeProc.child.exitCode !== null);
    activeProc = null;

    console.log('[web-smoke] All isolated embedded Web UI and HTTP API smoke assertions passed.');
  } finally {
    await stopChild(activeProc);
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[web-smoke] FAILED:', err);
  process.exit(1);
});
