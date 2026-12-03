// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { WorkerdServerHarness } from '../server-harness.mjs';

// A real TCP WebSocket peer which never sends a Close frame, including when it sees EOF.
// Do not use a browser/Node WebSocket here: its automatic Close reply hides this regression.
class SilentSocket {
  buffer = Buffer.alloc(0);
  ended = false;
  receivedBytes = 0;
  wake;

  constructor(port, path) {
    this.socket = connect({ host: '127.0.0.1', port });
    this.closed = new Promise((resolveClosed, reject) => {
      this.socket.on('data', (data) => {
        this.receivedBytes += data.length;
        this.buffer = Buffer.concat([this.buffer, data]);
        this.wake?.();
      });
      this.socket.on('error', (error) => {
        if (error.code !== 'ECONNRESET') reject(error);
      });
      this.socket.on('close', () => {
        this.ended = true;
        this.wake?.();
        resolveClosed();
      });
    });
    this.socket.write(
      `GET ${path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n` +
      'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n' +
      `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\n\r\n`
    );
  }

  async available(predicate) {
    while (!predicate()) {
      assert(!this.ended, 'WebSocket disconnected before expected data');
      await new Promise((resolveData) => { this.wake = resolveData; });
      this.wake = undefined;
    }
  }

  async upgrade() {
    await this.available(() => this.buffer.includes('\r\n\r\n'));
    const end = this.buffer.indexOf('\r\n\r\n') + 4;
    const headers = this.buffer.subarray(0, end).toString();
    this.buffer = this.buffer.subarray(end);
    this.receivedBytes -= end;
    assert(headers.startsWith('HTTP/1.1 101 '), headers);
  }

  async read(length) {
    await this.available(() => this.buffer.length >= length);
    const data = this.buffer.subarray(0, length);
    this.buffer = this.buffer.subarray(length);
    return data;
  }

  send(text) {
    const data = Buffer.from(text);
    assert(data.length < 126);
    const mask = randomBytes(4);
    const frame = Buffer.alloc(6 + data.length);
    frame[0] = 0x81;
    frame[1] = 0x80 | data.length;
    mask.copy(frame, 2);
    for (let i = 0; i < data.length; ++i) frame[6 + i] = data[i] ^ mask[i % 4];
    this.socket.write(frame);
  }

  async acknowledgment(value) {
    const header = await this.read(2);
    assert.equal(header[0], 0x81, 'expected an unfragmented text acknowledgment');
    assert.equal(header[1] & 0x80, 0);
    let length = header[1];
    if (length === 126) length = (await this.read(2)).readUInt16BE();
    assert(length < 65536);
    const result = JSON.parse((await this.read(length)).toString());
    assert.equal(result.value, value);
    return result;
  }
}

// Operator requirement, 2026-12-03: immediately disconnect inbound WebSockets on SIGTERM without a handshake;
// ordinary HTTP must finish, and durable writes acknowledged before TERM must survive restart.
test('SIGTERM drains HTTP with silent, proxied, hibernating and late-upgrade WebSockets', async () => {
  const root = await mkdtemp(join(tmpdir(), 'workerd-shutdown-'));
  const template = await readFile(process.env.WORKERD_CONFIG, 'utf8');
  const workerSource = await readFile(process.env.WORKERD_WORKER);
  const sockets = [];
  let upstream;
  let main;
  let stopping;
  let http;
  async function start(name, upstreamPort) {
    const directory = join(root, name);
    await mkdir(directory, { recursive: true });
    const storage = join(directory, 'storage');
    await mkdir(storage, { recursive: true });
    await writeFile(join(directory, 'worker.mjs'), workerSource, { flag: 'wx', mode: 0o600 });
    const config = template
      .replace('UNIQUE_KEY', JSON.stringify(createHash('sha256').update('shutdown-test/Store').digest('base64url')))
      .replace('UPSTREAM_ADDRESS', JSON.stringify(`127.0.0.1:${upstreamPort}`))
      .replace('STORAGE_PATH', JSON.stringify(storage));
    const configPath = join(directory, 'config.capnp');
    await writeFile(configPath, config, { flag: 'wx', mode: 0o600 });
    const harness = new WorkerdServerHarness({
      workerdBinary: resolve(process.env.WORKERD_BINARY),
      workerdConfig: configPath,
      listenPortNames: ['http'],
    });
    return launch(harness);
  }
  async function launch(harness) {
    await harness.start();
    const port = await harness.getListenPort('http');
    return { harness, port, url: `http://127.0.0.1:${port}` };
  }
  async function socket(path) {
    const peer = new SilentSocket(main.port, path);
    sockets.push(peer);
    await peer.upgrade();
    return peer;
  }
  try {
    upstream = await start('upstream', 1);
    main = await start('main', upstream.port);
    const ordinary = await socket('/ws');
    const nonreading = await socket('/flood');
    // Start receiving a large frame, then leave the peer nonreading while workerd writes.
    await nonreading.read(2);
    nonreading.socket.pause();
    const durable = await socket('/store/ws');
    const hibernatable = await socket('/hibernate/ws');
    const proxy = await socket('/proxy');
    durable.send('acknowledged-before-term');
    await durable.acknowledgment('acknowledged-before-term');
    hibernatable.send('first');
    const first = await hibernatable.acknowledgment('first');
    // The existing hibernation tests advance ten seconds of idle time. Here the same runtime
    // uses real time: prove it recreated the actor, then let it go idle again before SIGTERM.
    await delay(11000);
    hibernatable.send('acknowledged-after-hibernation');
    const second = await hibernatable.acknowledgment('acknowledged-after-hibernation');
    assert(second.generation > first.generation, 'actor must actually have hibernated');
    await delay(11000);

    let responseStarted;
    let httpFinished = false;
    const started = new Promise((resolveStarted) => { responseStarted = resolveStarted; });
    const response = new Promise((resolveResponse, reject) => {
      http = request(`${main.url}/http`, { method: 'POST' }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          body += chunk;
          if (body.startsWith('started:')) responseStarted();
        });
        res.once('end', () => {
          httpFinished = true;
          resolveResponse({ status: res.statusCode, body });
        });
        res.once('error', reject);
      });
      http.once('error', reject);
      http.write('before');
    });
    await started;
    assert(!httpFinished && !http.writableEnded, 'HTTP must be active with an unfinished upload');

    const late = new SilentSocket(main.port, '/late');
    sockets.push(late);
    let controlSockets = 0;
    while (controlSockets === 0) {
      const ready = await fetch(`${upstream.url}/control/ready`);
      assert.equal(ready.status, 200);
      controlSockets = Number(await ready.text());
      assert(controlSockets === 0 || controlSockets === 1);
    }
    assert(!late.ended && late.buffer.length === 0, 'late upgrade must still be pending');
    let exited = false;
    stopping = main.harness.stop().then((result) => { exited = true; return result; });
    await Promise.all([ordinary.closed, durable.closed, hibernatable.closed, proxy.closed]);
    assert(!exited && !httpFinished, 'ordinary HTTP and the pending upgrade must still be in flight');
    assert(!late.ended && late.buffer.length === 0, 'TERM must not cancel the pending service request');
    const release = await fetch(`${upstream.url}/control/release`);
    assert.equal(release.status, 200);
    assert.equal(await release.text(), 'released');
    await late.upgrade();
    await late.closed;
    assert(!exited && !httpFinished, 'the partial ordinary HTTP body must not be canceled');
    http.end('-after');
    assert.deepEqual(await response, { status: 200, body: 'started:before-after' });
    assert.deepEqual(await stopping, [0, null]);
    // The process must exit even though this peer never drained its receive buffer.
    nonreading.socket.resume();
    await nonreading.closed;
    assert(
      nonreading.receivedBytes < 64 * (128 * 1024 + 10),
      'the nonreading peer must leave output pending at TERM (64 unmasked frames, 10-byte headers)'
    );
    const sameProgram = main.harness;
    main = undefined;
    stopping = undefined;

    // Restart the same harness: the exact staged config, worker and storage paths are reused.
    // Nothing is recopied or rewritten between the acknowledgment and the durability read.
    main = await launch(sameProgram);
    assert.equal(await (await fetch(`${main.url}/store/value`)).text(), 'acknowledged-before-term');
    assert.equal(await (await fetch(`${main.url}/hibernate/value`)).text(), 'acknowledged-after-hibernation');
    assert.deepEqual(await main.harness.stop(), [0, null]);
    main = undefined;
  } finally {
    for (const peer of sockets) peer.socket.destroy();
    http?.destroy();
    if (stopping) await stopping;
    else if (main) await main.harness.stop();
    if (upstream) await upstream.harness.stop();
    await rm(root, { recursive: true, force: true });
  }
});
