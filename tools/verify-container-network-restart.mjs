// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, openSync, closeSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

export const workerSource = `
import { DurableObject } from 'cloudflare:workers';
export class Probe extends DurableObject {
  async fetch(request) {
    const [name, operation] = new URL(request.url).pathname.slice(1).split('/');
    if (!['enabled', 'disabled'].includes(name)) throw new Error('Unknown case');
    if (operation === 'id') return Response.json({actor: this.ctx.id.toString()});
    const container = this.ctx.container;
    if (operation === 'start') {
      if (container.running || await this.ctx.storage.get('starts') !== undefined) {
        throw new Error('The test must never start a case twice');
      }
      await this.ctx.storage.put('starts', 1);
      container.start({enableInternet: name === 'enabled'});
      const initialized = await (await container.exec(['/bin/sh', '-c',
        'printf "started\\n" >> /tmp/network-restart-starts'])).output();
      if (initialized.exitCode !== 0) throw new Error('Could not record the original start');
    } else if (operation !== 'probe') throw new Error('Unknown operation');
    if (!container.running) throw new Error('The original container is not running');
    // exec is ordered after start by the actual container API; no readiness delay.
    const counter = await (await container.exec(['/bin/cat', '/tmp/network-restart-starts'])).output();
    const scanned = await (await container.exec(['ssh-keyscan', '-t', 'ed25519', '-p',
      String(this.env.PORT), this.env.HOST])).output();
    return Response.json({actor: this.ctx.id.toString(), starts: await this.ctx.storage.get('starts'),
      counterExit: counter.exitCode, counter: new TextDecoder().decode(counter.stdout),
      exit: scanned.exitCode, stdout: new TextDecoder().decode(scanned.stdout),
      stderr: new TextDecoder().decode(scanned.stderr)});
  }
}
export default {fetch(request, env) {
  const name = new URL(request.url).pathname.slice(1).split('/')[0];
  return env.PROBE.getByName(name).fetch(request);
}};
`;

async function main() {
  const { values } = parseArgs({ options: {
    workerd: { type: 'string' }, 'ssh-image': { type: 'string' }, 'proxy-image': { type: 'string' },
    host: { type: 'string' }, port: { type: 'string' }, 'host-key-file': { type: 'string' },
    'docker-socket': { type: 'string', default: '/var/run/docker.sock' }, help: { type: 'boolean' },
  }, allowPositionals: false });
  if (values.help) {
    console.log('node tools/verify-container-network-restart.mjs --workerd BINARY --ssh-image IMAGE --proxy-image IMAGE --host HOST --port PORT --host-key-file PUBLIC_KEY [--docker-socket PATH]');
    return;
  }
  for (const name of ['workerd', 'ssh-image', 'proxy-image', 'host', 'port', 'host-key-file']) {
    assert.ok(values[name], `Missing --${name}`);
  }
  const binary = realpathSync(values.workerd);
  const port = Number(values.port);
  assert.ok(Number.isSafeInteger(port) && port > 0 && port <= 65535, 'Invalid SSH port');
  assert.ok(!values.host.startsWith('-'), 'Invalid SSH host');
  assert.ok(values['docker-socket'].startsWith('/'), 'Docker socket must be an absolute local path');
  const fields = (line) => line.replaceAll('\t', ' ').trim().split(' ').filter(Boolean);
  const publicLines = readFileSync(values['host-key-file'], 'utf8').trim().split('\n');
  assert.equal(publicLines.length, 1, 'Supply exactly one public ed25519 host key');
  const key = fields(publicLines[0]);
  const keyIndex = key.indexOf('ssh-ed25519');
  assert.ok(keyIndex >= 0 && key[keyIndex + 1], 'Supply a public ed25519 host key');
  const expected = `ssh-ed25519 ${key[keyIndex + 1]}`;
  const docker = (...args) => execFileSync('docker', ['--host', `unix://${values['docker-socket']}`, ...args], { encoding: 'utf8' });
  const inspect = (...ids) => JSON.parse(docker('inspect', ...ids));
  for (const image of [values['ssh-image'], values['proxy-image']]) docker('image', 'inspect', image);
  const scope = `network-restart-${randomUUID()}`;
  const uniqueKey = createHash('sha256').update(`tools/verify-container-network-restart.mjs/Probe/${scope}`).digest('base64url');
  const root = mkdtempSync(join(tmpdir(), 'workerd-network-restart-'));
  const config = join(root, 'config.capnp');
  mkdirSync(join(root, 'storage'));
  writeFileSync(join(root, 'worker.mjs'), workerSource);
  writeFileSync(config, `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "storage", disk = (path = ${JSON.stringify(join(root, 'storage'))}, writable = true)),
    (name = "main", worker = (
    modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
    compatibilityDate = "2026-09-03", compatibilityFlags = ["nodejs_compat"],
    containerEngine = (localDocker = (socketPath = ${JSON.stringify(`unix:${values['docker-socket']}`)},
      containerEgressInterceptorImage = ${JSON.stringify(values['proxy-image'])})),
    durableObjectNamespaces = [(className = "Probe", uniqueKey = ${JSON.stringify(uniqueKey)},
      enableSql = true, container = (imageName = ${JSON.stringify(values['ssh-image'])}))],
    durableObjectStorage = (localDisk = "storage"),
    bindings = [(name = "PROBE", durableObjectNamespace = "Probe"),
      (name = "HOST", text = ${JSON.stringify(values.host)}), (name = "PORT", text = ${JSON.stringify(String(port))})],
  ))],
  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "main")],
);
`);
  console.log(`Private fixture/logs: ${root}; scope: ${scope}`);
  const report = { scope, binary, phase: 'setup' };
  const expectedNames = new Set();
  let active;
  const interrupted = new AbortController();
  const interrupt = () => { interrupted.abort(); active?.child.kill('SIGKILL'); };
  process.once('SIGINT', interrupt);
  process.once('SIGTERM', interrupt);
  const stopOwnWorkerd = async () => {
    if (!active) return;
    active.child.kill('SIGKILL');
    const status = await active.closed;
    active = undefined;
    return status;
  };
  const start = async (generation) => {
    interrupted.signal.throwIfAborted();
    const log = openSync(join(root, `workerd-${generation}.log`), 'a');
    const child = spawn(binary, ['serve', config, '--experimental', '--control-fd=3'],
      { stdio: ['ignore', log, log, 'pipe'] });
    closeSync(log);
    const closed = new Promise((done) => {
      child.once('error', (error) => done({ error: error.message }));
      child.once('close', (code, signal) => done({ code, signal }));
    });
    active = { child, closed };
    const ready = new Promise((done, reject) => {
      const lines = createInterface({ input: child.stdio[3] });
      lines.on('line', (line) => {
        try {
          const message = JSON.parse(line);
          if (message.event === 'listen' && message.socket === 'http') {
            assert.ok(Number.isInteger(message.port) && message.port > 0);
            done(message.port);
          }
        } catch (error) { reject(error); }
      });
      lines.once('close', () => reject(new Error('Control stream closed before listen')));
      child.stdio[3].once('error', reject);
    });
    return await Promise.race([ready, closed.then((status) => { throw new Error(`Workerd exited before listen: ${JSON.stringify(status)}`); })]);
  };
  const call = async (httpPort, name, operation) => {
    const response = await fetch(`http://127.0.0.1:${httpPort}/${name}/${operation}`, { signal: interrupted.signal });
    const body = await response.text();
    assert.equal(response.status, 200, `${name}/${operation}: ${body}`);
    return JSON.parse(body);
  };
  const owned = () => {
    const ids = docker('container', 'ls', '--all', '--quiet', '--filter', `name=workerd-${uniqueKey}-`).trim().split('\n').filter(Boolean);
    return ids.length ? inspect(...ids).map((item) => {
      assert.ok(expectedNames.has(item.Name), `Not one of the two test-owned cases: ${item.Name}`);
      return item;
    }) : [];
  };
  const snapshot = () => owned().map((item) => ({ id: item.Id, name: item.Name,
    pid: item.State.Pid, started: item.State.StartedAt, running: item.State.Running,
    restarts: item.RestartCount })).sort((a, b) => a.name.localeCompare(b.name));
  const check = (reply, enabled) => {
    assert.equal(reply.starts, 1);
    assert.equal(reply.counterExit, 0);
    assert.equal(reply.counter, 'started\n');
    if (enabled) {
      assert.equal(reply.exit, 0, JSON.stringify(reply));
      assert.ok(reply.stdout.trim().split('\n').some((line) => fields(line).slice(1, 3).join(' ') === expected), JSON.stringify(reply));
    } else {
      assert.notEqual(reply.exit, 0, JSON.stringify(reply));
      assert.equal(reply.stdout.trim(), '', JSON.stringify(reply));
    }
  };
  let failure;
  try {
    let httpPort = await start('before');
    const firstPid = active.child.pid;
    report.identities = {};
    for (const name of ['enabled', 'disabled']) {
      report.identities[name] = (await call(httpPort, name, 'id')).actor;
      const app = `/workerd-${uniqueKey}-${report.identities[name]}`;
      expectedNames.add(app); expectedNames.add(`${app}-proxy`);
    }
    report.initial = {};
    for (const name of ['enabled', 'disabled']) {
      report.initial[name] = await call(httpPort, name, 'start');
      assert.equal(report.initial[name].actor, report.identities[name]);
      check(report.initial[name], name === 'enabled');
    }
    report.before = snapshot();
    assert.equal(report.before.length, 4, 'Exactly two application/sidecar pairs');
    assert.deepEqual(report.before.map((item) => item.name).sort(), [...expectedNames].sort());
    assert.ok(report.before.every((item) => item.running && item.pid > 0));
    console.log('Initial true/false SSH and single-start controls passed');
    report.phase = 'restart';
    assert.equal((await stopOwnWorkerd()).signal, 'SIGKILL');
    assert.deepEqual(snapshot(), report.before, 'Containers changed when ONLY workerd was killed');
    httpPort = await start('after');
    assert.notEqual(active.child.pid, firstPid);
    report.after = {};
    for (const name of ['enabled', 'disabled']) report.after[name] = await call(httpPort, name, 'probe');
    assert.deepEqual(snapshot(), report.before, 'Reattachment must not restart/recreate either pair');
    for (const name of ['enabled', 'disabled']) {
      assert.equal(report.after[name].actor, report.initial[name].actor);
      check(report.after[name], name === 'enabled');
    }
    report.phase = 'passed';
  } catch (error) { failure = error; report.error = String(error); }
  finally {
    try {
      await stopOwnWorkerd();
      // Exact test-owned IDs only, applications before their network sidecars.
      const containers = owned();
      const volumes = new Set();
      for (const item of containers) {
        if (failure) {
          const log = openSync(join(root, `${item.Id}.log`), 'w');
          try {
            execFileSync('docker', ['--host', `unix://${values['docker-socket']}`, 'logs', '--timestamps', item.Id],
              { stdio: ['ignore', log, log] });
          } finally { closeSync(log); }
        }
        const app = item.Name.slice(1).endsWith('-proxy') ? item.Name.slice(1, -6) : item.Name.slice(1);
        for (const mount of item.Mounts.filter((mount) => mount.Type === 'volume')) {
          assert.equal(mount.Name, `${app}-proxy-certs`, 'Only the test-owned trust volume may be removed');
          volumes.add(mount.Name);
        }
      }
      for (const item of containers.sort((a, b) => Number(a.Name.endsWith('-proxy')) - Number(b.Name.endsWith('-proxy')))) docker('container', 'rm', '--force', item.Id);
      for (const name of volumes) docker('volume', 'rm', name);
    } catch (error) {
      report.cleanupError = String(error);
      failure = failure ? new AggregateError([failure, error], 'Regression and cleanup failed') : error;
    }
    writeFileSync(join(root, 'report.json'), JSON.stringify(report, null, 2));
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
    if (!failure) rmSync(root, { recursive: true });
    else console.error(`FAILED phase=${report.phase}; logs/report preserved at ${root}`);
  }
  if (failure) throw failure;
  console.log(JSON.stringify(report));
  console.log('PASS: same app/proxy IDs/PIDs and single starts; enabled SSH preserved, disabled SSH refused');
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) await main();
