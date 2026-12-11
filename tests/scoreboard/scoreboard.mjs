// Turns one scoreboard job's measurements into numbers, and several jobs'
// numbers into the scoreboard: floor (no Net Switch), base and candidate, and
// candidate/base for each measure. Lower is better except throughput.
//   node scoreboard.mjs report <dist/installer-logs-arch>
//   node scoreboard.mjs aggregate <folder with each job's summary.json> [out.md]
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { latencySummary } from '../m6/latency.mjs';

const read = p => JSON.parse(fs.readFileSync(p, 'utf8').replace(/^﻿/, ''));
const median = xs => { const s = xs.filter(Number.isFinite).sort((a, b) => a - b); return s.length ? (s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2) : null; };
const pct = (xs, p) => { const s = xs.filter(x => Number.isFinite(x) && x >= 0).sort((a, b) => a - b); return s.length ? s[Math.min(s.length - 1, Math.ceil(s.length * p) - 1)] : null; };

function trafficNumbers(traffic) {
  const out = {};
  for (const streams of [1, 8]) out['mbps' + streams] = median(traffic.samples.filter(s => s.streams === streams).map(s => s.mbps));
  const latency = latencySummary(traffic.connectBlocks);
  out.connectP95ms = latency.p95ms;
  out.connectP99ms = latency.p99ms;
  return out;
}

function productNumbers(report) {
  const out = trafficNumbers(report.traffic);
  for (const streams of [1, 8]) {
    const cpu = [], memory = [];
    for (const s of report.traffic.samples.filter(s => s.streams === streams)) {
      const w = report.accounting.windows.find(w => w.Streams === streams && w.Pass === s.pass && w.Bytes === s.bytes);
      if (w) cpu.push(w.cpuSeconds / (s.bytes / 1e9));
      const seen = report.memory.filter(m => Date.parse(m.utc) >= Date.parse(s.startUtc) && Date.parse(m.utc) <= Date.parse(s.endUtc));
      if (seen.length) memory.push(Math.max(...seen.map(m => m.workingSetBytes)));
    }
    out['cpuSecondsPerGB' + streams] = median(cpu);
    out['peakWorkingSetMB' + streams] = median(memory) / 1048576;
  }
  return out;
}

function uploadNumbers(upload, into) {
  if (!upload) return;
  for (const streams of [1, 8]) into['uploadMbps' + streams] = median(upload.filter(u => u.streams === streams).map(u => u.mbps));
}

// The slow line (installed.ps1 Measure-SlowLine): 20 s downloads over a
// 6 Mbit/s, 100 ms TestISP path, one and two at once.
function slowLineNumbers(slow, into) {
  if (!slow) return;
  for (const streams of [1, 2]) {
    const s = slow['streams' + streams];
    if (s) into['slowLineMbps' + streams] = s.bytes * 8 / 20 / 1e6;
  }
}

function gameNumbers(game, into) {
  if (!game) return;
  for (const kind of ['idle', 'loaded']) {
    const g = game[kind];
    for (const k of ['p50ms', 'p95ms', 'p99ms', 'maxms', 'jitterms']) into[`game${kind[0].toUpperCase() + kind.slice(1)}${k[0].toUpperCase() + k.slice(1)}`] = g[k];
    into[`game${kind[0].toUpperCase() + kind.slice(1)}Lost`] = g.lost;
  }
  if (game.download) into.downloadMbps = game.download.bytes * 8 / 46 / 1e6;
}

export function report(dir) {
  const sb = path.join(dir, 'scoreboard');
  const identity = read(path.join(sb, 'identity.json'));
  const result = {identity, floor: {}, base: {}, candidate: {}};
  const floor = read(path.join(sb, 'floor.json'));
  if (floor.dataTraffic) Object.assign(result.floor, trafficNumbers(read(path.join(dir, floor.dataTraffic))));
  gameNumbers(floor.game, result.floor);
  uploadNumbers(floor.upload, result.floor);
  slowLineNumbers(floor.slowline, result.floor);
  for (const name of ['base', 'candidate']) {
    const file = path.join(sb, name + '.json');
    if (!fs.existsSync(file)) continue;
    const m = read(file), out = result[name];
    if (m.dataReport) Object.assign(out, productNumbers(read(path.join(dir, m.dataReport))));
    gameNumbers(m.game, out);
    uploadNumbers(m.upload, out);
    slowLineNumbers(m.slowline, out);
    if (m.idleQuiet) { out.quietCpuSecondsPerMinute = m.idleQuiet.productCpuSecondsPerMinute; out.quietFirewallServiceCpuSecondsPerMinute = m.idleQuiet.bfeCpuSecondsPerMinute; }
    if (m.idle) { out.idleCpuSecondsPerMinute = m.idle.productCpuSecondsPerMinute; out.idleFirewallServiceCpuSecondsPerMinute = m.idle.bfeCpuSecondsPerMinute; }
    if (m.update) { out.updateGapMs = m.update.gapMs; out.updateFailedConnections = m.update.failed; }
    if (m.failover) {
      out.failoverMs = median(m.failover.map(r => r.toOtherLineMs));
      out.failoverMaxMs = Math.max(...m.failover.map(r => r.toOtherLineMs ?? Infinity));
      out.lineBackMs = median(m.failover.map(r => r.lineBackMs));
    }
    if (m.restore) {
      out.routeRestoreMs = median(m.restore.filter(x => x >= 0));
      out.routeRestoreMisses = m.restore.filter(x => x < 0).length;
    }
    if (m.wake) { out.wakeMs = m.wake.wakeToMainLineMs; out.wakeAnyLineMs = m.wake.wakeToAnyLineMs; }
    if (m.tray && !m.tray.error) {
      for (const load of ['idle', 'busy']) {
        const t = m.tray[load];
        out[`tray${load === 'idle' ? 'Idle' : 'Busy'}P50ms`] = pct(t, 0.5);
        out[`tray${load === 'idle' ? 'Idle' : 'Busy'}MaxMs`] = Math.max(...t.map(x => x < 0 ? Infinity : x));
        out[`tray${load === 'idle' ? 'Idle' : 'Busy'}Misses`] = t.filter(x => x < 0).length;
      }
    }
    // Delay Net Switch adds over the same traffic without it.
    for (const k of ['connectP95ms', 'connectP99ms', 'gameIdleP95ms', 'gameIdleP99ms', 'gameLoadedP95ms', 'gameLoadedP99ms']) {
      if (Number.isFinite(out[k]) && Number.isFinite(result.floor[k])) out[k.replace(/ms$/, 'AddedMs')] = out[k] - result.floor[k];
    }
  }
  fs.writeFileSync(path.join(sb, 'summary.json'), JSON.stringify(result, null, 2));
  print([result]);
  return result;
}

const higherIsBetter = k => k.startsWith('mbps') || k.startsWith('uploadMbps') || k.startsWith('slowLineMbps') || k === 'downloadMbps';
const fmt = x => x == null || !Number.isFinite(x) ? '-' : Math.abs(x) >= 100 ? x.toFixed(0) : Math.abs(x) >= 10 ? x.toFixed(1) : x.toFixed(2);

export function table(results) {
  const keys = [...new Set(results.flatMap(r => [...Object.keys(r.base), ...Object.keys(r.candidate)]))];
  const lines = ['| measure | floor | base | candidate | candidate/base | change |', '|---|---|---|---|---|---|'];
  for (const k of keys) {
    const floor = results.map(r => r.floor[k]), base = results.map(r => r.base[k]), cand = results.map(r => r.candidate[k]);
    const ratios = results.map(r => r.base[k] > 0 && Number.isFinite(r.candidate[k]) ? r.candidate[k] / r.base[k] : null).filter(x => x != null);
    const ratio = median(ratios);
    let change = '';
    if (ratio != null) {
      const better = higherIsBetter(k) ? ratio - 1 : 1 - ratio;
      change = `${better >= 0 ? 'better' : 'worse'} ${Math.abs(better * 100).toFixed(0)}%`;
    }
    lines.push(`| ${k} | ${floor.map(fmt).join(' / ')} | ${base.map(fmt).join(' / ')} | ${cand.map(fmt).join(' / ')} | ${ratios.map(x => x.toFixed(2)).join(' / ')} | ${change} |`);
  }
  return lines.join('\n');
}

function print(results) {
  const text = table(results);
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text + '\n');
}

export function aggregate(dir, out) {
  const files = [];
  if (!fs.existsSync(dir)) throw Error('No measurement job left results');
  const walk = d => { for (const e of fs.readdirSync(d, {withFileTypes: true})) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.name === 'summary.json') files.push(p); } };
  walk(dir);
  const results = files.map(read);
  const ids = results.map(r => `${r.identity.order} on ${r.identity.runner} (${r.identity.cores} cores), base ${String(r.identity.baseCommit).slice(0, 8)}, candidate ${String(r.identity.candidateCommit).slice(0, 8)}`);
  const text = `Jobs: ${ids.join('; ')}\n\n${table(results)}\n`;
  console.log(text);
  if (out) fs.writeFileSync(out, text);
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [mode, dir, out] = process.argv.slice(2);
  if (mode === 'report') report(dir);
  else if (mode === 'aggregate') aggregate(dir, out);
  else throw Error('usage: scoreboard.mjs report|aggregate <dir>');
}
