// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

function accept(flood = false) {
  const pair = new WebSocketPair();
  pair[1].accept();
  if (flood) {
    const message = 'x'.repeat(128 * 1024);
    for (let i = 0; i < 64; ++i) pair[1].send(message);
  }
  return new Response(null, { status: 101, webSocket: pair[0] });
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path.startsWith('/store/') || path.startsWith('/hibernate/') || path.startsWith('/control/')) {
      const name = path.split('/')[1];
      return env.STORE.get(env.STORE.idFromName(name)).fetch(request);
    }
    if (path === '/proxy') {
      return env.UPSTREAM.fetch(new Request('http://upstream/ws', request));
    }
    if (path === '/late') {
      const response = await env.UPSTREAM.fetch('http://upstream/control/ws', {
        headers: { Upgrade: 'websocket' },
      });
      if (response.status !== 101 || !response.webSocket) {
        throw new Error('Control WebSocket upgrade failed');
      }
      const control = response.webSocket;
      control.accept();
      // This promise and its native WebSocket read loop belong to this request. No promise
      // or request-owned I/O is passed to another request to release the gate.
      await new Promise((resolve, reject) => {
        function finish(error) {
          control.removeEventListener('message', onMessage);
          control.removeEventListener('error', onError);
          control.removeEventListener('close', onClose);
          if (error) reject(error);
          else resolve();
        }
        function onMessage(event) {
          finish(event.data === 'release' ? undefined : new Error('Unexpected control message'));
        }
        function onError() {
          finish(new Error('Control WebSocket failed'));
        }
        function onClose() {
          finish(new Error('Control WebSocket closed before release'));
        }
        control.addEventListener('message', onMessage);
        control.addEventListener('error', onError);
        control.addEventListener('close', onClose);
      });
      control.close(1000);
      return accept();
    }
    if (path === '/http') {
      return new Response(new ReadableStream({
        async start(controller) {
          const encoder = new TextEncoder();
          controller.enqueue(encoder.encode('started:'));
          controller.enqueue(encoder.encode(await request.text()));
          controller.close();
        },
      }));
    }
    return accept(path === '/flood');
  },
};

export class Store {
  constructor(ctx) {
    this.ctx = ctx;
    ctx.blockConcurrencyWhile(async () => {
      this.generation = (await ctx.storage.get('generation') ?? 0) + 1;
      await ctx.storage.put('generation', this.generation);
    });
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === '/control/ready') {
      return new Response(String(this.ctx.getWebSockets().length));
    }
    if (path === '/control/release') {
      const sockets = this.ctx.getWebSockets();
      if (sockets.length !== 1) throw new Error('Expected one pending late upgrade');
      sockets[0].send('release');
      return new Response('released');
    }
    if (path.endsWith('/value')) {
      return new Response(await this.ctx.storage.get('value'));
    }
    const pair = new WebSocketPair();
    if (path.startsWith('/hibernate/') || path.startsWith('/control/')) {
      this.ctx.acceptWebSocket(pair[1]);
    } else {
      pair[1].accept();
      pair[1].addEventListener('message', (event) => {
        this.ctx.waitUntil(this.webSocketMessage(pair[1], event.data));
      });
    }
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  webSocketClose(socket, code) {
    if (code === 1000) socket.close(1000);
  }

  webSocketError() {}

  async webSocketMessage(socket, message) {
    await this.ctx.storage.put('value', message);
    socket.send(JSON.stringify({ value: message, generation: this.generation }));
  }
}
