// Scoreboard traffic: game-like UDP round trips, a paced download and a
// connection prober. The responder runs on the runner's real uplink behind the
// TestISP targets, like tests/m6/traffic.mjs. Hosted runners only.
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { createServer, createConnection } from 'node:net';
import { once } from 'node:events';
import { existsSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const now = () => Number(process.hrtime.bigint()) / 1e6; // milliseconds
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// UDP echo for game packets, and a TCP server that sends a paced stream:
// "<bytes per second> <seconds>\n" in, that many bytes out, evenly spread;
// or takes an upload: "up <bytes>\n" in, "ok\n" out once every byte arrived.
export function serve(host) {
  const udp = dgram.createSocket('udp4');
  udp.on('message', (message, peer) => udp.send(message, peer.port, peer.address));
  udp.bind(0, host);
  const chunk = Buffer.alloc(16 * 1024, 7);
  const tcp = createServer(socket => {
    socket.setTimeout(120000, () => socket.destroy());
    socket.on('error', () => {});
    let pending = Buffer.alloc(0);
    socket.on('data', function read(data) {
      pending = Buffer.concat([pending, data]);
      const end = pending.indexOf(10);
      if (end < 0 && pending.length > 64) return socket.destroy();
      if (end < 0) return;
      if (end > 64) return socket.destroy();
      socket.removeListener('data', read);
      const header = pending.subarray(0, end + 1).toString('ascii');
      const upload = /^up (\d{1,10})\n$/.exec(header);
      if (upload) {
        const want = Number(upload[1]);
        let got = pending.length - end - 1;
        const done = () => { socket.removeAllListeners('data'); socket.end('ok\n'); };
        if (got >= want) return done();
        socket.on('data', data => { got += data.length; if (got >= want) done(); });
        return;
      }
      const match = /^(\d{1,10}) (\d{1,3})\n$/.exec(header);
      if (!match) return socket.destroy();
      const rate = Number(match[1]), seconds = Number(match[2]);
      const started = now();
      let sent = 0;
      const pump = () => {
        const elapsed = now() - started;
        if (elapsed >= seconds * 1000) return socket.end();
        const due = Math.min(rate * elapsed / 1000, rate * seconds);
        while (sent < due) {
          sent += chunk.length;
          if (!socket.write(chunk)) { socket.once('drain', pump); return; }
        }
        setTimeout(pump, 2);
      };
      pump();
    });
  });
  tcp.listen(0, host);
  return {udp, tcp};
}

function percentile(sorted, p) {
  return sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1)];
}

export function summarize(rtts, sent) {
  const got = rtts.filter(Number.isFinite);
  const sorted = [...got].sort((a, b) => a - b);
  let jitter = 0;
  for (let i = 1; i < got.length; i++) jitter += Math.abs(got[i] - got[i - 1]);
  return {
    sent, received: got.length, lost: sent - got.length,
    p50ms: percentile(sorted, 0.5), p95ms: percentile(sorted, 0.95), p99ms: percentile(sorted, 0.99),
    maxms: sorted[sorted.length - 1], jitterms: got.length > 1 ? jitter / (got.length - 1) : 0,
  };
}

// A game sends small packets on a fixed tick and needs each answer quickly.
// 100-byte datagrams on each timer tick; a reply after one second is lost.
export async function game(host, port, seconds, bind) {
  const socket = dgram.createSocket('udp4');
  if (bind) socket.bind({address: bind, port: 0});
  else socket.bind(0);
  await once(socket, 'listening');
  const sentAt = new Map();
  const rtts = [];
  socket.on('message', message => {
    if (message.length < 8) return;
    const seq = message.readUInt32LE(0);
    const at = sentAt.get(seq);
    if (at === undefined) return;
    sentAt.delete(seq);
    rtts[seq] = now() - at;
  });
  const payload = Buffer.alloc(100);
  const end = now() + seconds * 1000;
  let seq = 0;
  while (now() < end) {
    payload.writeUInt32LE(seq, 0);
    sentAt.set(seq, now());
    rtts[seq] = NaN;
    socket.send(payload, port, host);
    seq++;
    await sleep(7.8);
  }
  await sleep(1000);
  socket.close();
  return summarize(rtts.slice(0, seq), seq);
}

// Paced download on several streams, for "a download runs on the other line".
export async function bulk(host, port, streams, bytesPerSecond, seconds, bind) {
  const results = await Promise.all(Array.from({length: streams}, () => new Promise((resolve, reject) => {
    const socket = createConnection({host, port, ...(bind ? {localAddress: bind} : {})});
    let bytes = 0;
    socket.setTimeout(seconds * 1000 + 30000, () => socket.destroy(Error('bulk deadline')));
    socket.on('connect', () => socket.write(`${Math.round(bytesPerSecond / streams)} ${seconds}\n`));
    socket.on('data', data => { bytes += data.length; });
    socket.on('end', () => resolve(bytes));
    socket.on('error', reject);
  })));
  return {bytes: results.reduce((a, b) => a + b, 0), streams};
}

// Upload speed: each stream sends `bytes` and waits for the responder's "ok".
export async function upload(host, port, streams, bytes) {
  const chunk = Buffer.alloc(64 * 1024, 5);
  const start = now();
  await Promise.all(Array.from({length: streams}, () => new Promise((resolve, reject) => {
    const socket = createConnection({host, port});
    let reply = '';
    socket.setTimeout(60000, () => socket.destroy(Error('upload deadline')));
    socket.on('connect', () => {
      socket.write(`up ${bytes}\n`);
      let sent = 0;
      const pump = () => {
        while (sent < bytes) {
          const part = chunk.subarray(0, Math.min(chunk.length, bytes - sent));
          sent += part.length;
          if (!socket.write(part)) { socket.once('drain', pump); return; }
        }
      };
      pump();
    });
    socket.on('data', data => { reply += data.toString('ascii'); });
    socket.on('end', () => reply === 'ok\n' ? resolve() : reject(Error('upload not confirmed')));
    socket.on('error', reject);
  })));
  const seconds = (now() - start) / 1000;
  return {streams, bytes: bytes * streams, seconds, mbps: bytes * streams * 8 / seconds / 1e6};
}

// One fresh connection every interval, recorded as start and end times, so a
// gap in routing (failover, wake, update) shows as the time without success.
// Uses tests/m6/traffic.mjs's "ping" request on the same responder.
function pingOnce(host, port, timeoutMs) {
  return new Promise(resolve => {
    const start = now();
    const socket = createConnection({host, port});
    const marker = 'ffffffffffffffffffffffffffffffff\n';
    let got = '';
    const done = ok => { clearTimeout(timer); socket.destroy(); resolve({start, end: now(), ok}); };
    const timer = setTimeout(() => done(false), timeoutMs);
    socket.on('connect', () => socket.write('ping ' + marker));
    socket.on('data', data => { got += data.toString('ascii'); if (got === marker) done(true); });
    socket.on('error', () => done(false));
    socket.on('close', () => done(got === marker));
  });
}

export async function probe(host, port, stopFile, out, intervalMs = 50, timeoutMs = 1000) {
  const origin = Date.now() - now();
  const attempts = [];
  const pending = new Set();
  while (!existsSync(stopFile)) {
    const p = pingOnce(host, port, timeoutMs).then(r => { attempts.push(r); pending.delete(p); });
    pending.add(p);
    await sleep(intervalMs);
  }
  await Promise.all(pending);
  attempts.sort((a, b) => a.start - b.start);
  writeFileSync(out, JSON.stringify({origin, attempts}));
}

// Connections that stay open through an outage. With a burst size, one of them
// hands over that much every second, like apps that keep trying to upload. A
// closed one opens again half a second later. Records when each one closed.
export async function hold(host, port, count, burst, stopFile, out) {
  const origin = Date.now() - now();
  const closed = [], sockets = [];
  let stopping = false;
  const open = i => {
    let connected = false;
    const socket = sockets[i] = createConnection({host, port});
    socket.on('connect', () => { connected = true; socket.write('up 4000000000\n'); });
    socket.on('error', () => {});
    socket.on('close', () => {
      if (stopping) return;
      if (connected) closed.push(origin + now());
      setTimeout(() => { if (!stopping) open(i); }, 500);
    });
  };
  for (let i = 0; i < count; i++) open(i);
  const data = Buffer.alloc(burst, 9);
  for (let turn = 0; !existsSync(stopFile); turn++) {
    if (burst) sockets[turn % count].write(data);
    await sleep(1000);
  }
  stopping = true;
  for (const socket of sockets) socket.destroy();
  writeFileSync(out, JSON.stringify(closed));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  assert(process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_ENVIRONMENT === 'github-hosted');
  const [mode, ...args] = process.argv.slice(2);
  if (mode === 'serve') {
    const [host, portFile] = args;
    const {udp, tcp} = serve(host);
    await Promise.all([once(udp, 'listening'), once(tcp, 'listening')]);
    writeFileSync(portFile, JSON.stringify({udp: udp.address().port, tcp: tcp.address().port}), {flag: 'wx'});
  } else if (mode === 'game') {
    const [host, port, seconds, out, bind] = args;
    writeFileSync(out, JSON.stringify(await game(host, Number(port), Number(seconds), bind || undefined)));
  } else if (mode === 'bulk') {
    const [host, port, streams, rate, seconds, out, bind] = args;
    writeFileSync(out, JSON.stringify(await bulk(host, Number(port), Number(streams), Number(rate), Number(seconds), bind || undefined)));
  } else if (mode === 'upload') {
    const [host, port, out] = args;
    const results = [];
    for (let pass = 0; pass < 3; pass++) {
      for (const streams of pass % 2 ? [8, 1] : [1, 8]) results.push(await upload(host, Number(port), streams, streams === 1 ? 128 << 20 : 32 << 20));
    }
    writeFileSync(out, JSON.stringify(results));
  } else if (mode === 'probe') {
    const [host, port, stopFile, out] = args;
    await probe(host, Number(port), stopFile, out);
  } else if (mode === 'hold') {
    const [host, port, count, burst, stopFile, out] = args;
    await hold(host, Number(port), Number(count), Number(burst), stopFile, out);
  } else throw Error('unknown scoreboard traffic mode');
}
