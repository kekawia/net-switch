// Compare whole-product measurements taken sequentially on the same runner.
// Every median keeps the values it was taken over in the saved artifact.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { blockSize, latencySummary } from './latency.mjs';

const read = p => JSON.parse(fs.readFileSync(p,'utf8').replace(/^\uFEFF/,''));
const median = xs => [...xs].sort((a,b)=>a-b)[Math.floor(xs.length/2)];
function initialState(report) {
  if (!report.precondition && !report.traffic.tableAtBlocks) return;
  assert.equal(report.precondition.verifiedConnections, 64);
  assert.equal(report.precondition.after.TargetRows, 0);
  assert.equal(report.traffic.tableAtBlocks.length, report.traffic.connectBlocks.length);
  const {before, after} = report.precondition;
  for (const row of [before, after, ...report.traffic.tableAtBlocks]) {
    assert(Number.isFinite(Date.parse(row.Utc)));
    assert([row.TotalRows,row.AllTimeWait,row.TargetRows,row.TargetTimeWait].every(n => Number.isSafeInteger(n) && n >= 0));
    assert(row.TargetRows <= row.TotalRows && row.AllTimeWait <= row.TotalRows);
    assert(row.TargetTimeWait <= row.TargetRows && row.TargetTimeWait <= row.AllTimeWait);
  }
  assert(Date.parse(before.Utc) <= Date.parse(after.Utc));
  return report.precondition;
}
function metrics(x) {
  if (x.accounting.inventoryReceipts != null) {
    assert(x.accounting.inventoryReceipts > 0 && x.accounting.observedMembers > 0);
    assert(x.accounting.observedMembers <= x.accounting.members);
    assert.equal(x.accounting.processCpu.length, x.accounting.members);
    assert.equal(x.accounting.processCpu.filter(p => p.observed).length, x.accounting.observedMembers);
    for (const p of x.accounting.processCpu) {
      assert.equal(p.seconds.length,x.accounting.windows.length);
      assert(p.seconds.every(n => Number.isFinite(n) && n >= 0));
    }
    for (const [i,window] of x.accounting.windows.entries()) {
      const seconds=x.accounting.processCpu.reduce((sum,p)=>sum+p.seconds[i],0);
      assert(Math.abs(seconds-window.cpuSeconds)<1e-6,'unattributed CPU in a measured window');
    }
    for (const s of x.memory) {
      assert.equal(new Set(s.processes.map(p=>p.pid)).size,s.processes.length);
      assert.equal(s.processes.reduce((sum,p)=>sum+p.workingSet,0),s.workingSetBytes);
    }
  }
  if (x.traffic.connectBlocks) {
    const latency = latencySummary(x.traffic.connectBlocks);
    assert.equal(x.traffic.connectCount, latency.count);
    assert.equal(x.traffic.p95ms, latency.p95ms);
    assert.equal(x.traffic.p99ms, latency.p99ms);
    const bulk = x.traffic.samples.reduce((n, sample) => n + sample.connections, 0);
    assert.equal(x.traffic.connections, 1 + bulk + latency.count);
  } else {
    assert.equal(x.traffic.connectCount, blockSize);
  }
  assert.equal(x.gatewayConnections,x.traffic.connections);
  assert(x.images.length>=2 && x.images.every(p=>/^[0-9a-f]{64}$/i.test(p.hash)));
  assert.equal(x.accounting.windows.length,6);
  assert.equal(x.traffic.samples.length,6);
  const out = {p95ms:x.traffic.p95ms,p99ms:x.traffic.p99ms};
  for (const streams of [1,8]) {
    const rows=x.traffic.samples.filter(s=>s.streams===streams);
    assert.deepEqual(rows.map(s=>s.pass).sort(),[0,1,2]);
    const cpu=[], memory=[];
    for (const s of rows) {
      const matches=x.accounting.windows.filter(w=>w.Streams===streams && w.Pass===s.pass && w.Bytes===s.bytes);
      assert.equal(matches.length,1);
      cpu.push(matches[0].cpuSeconds/(s.bytes/1e9));
      // The reader shares the processors with the downloads, and one of its
      // queries can take longer than a whole 4 s window (4.7 s on 2026-12-25).
      // Two of the three windows are enough to say what a product holds.
      const samples=x.memory.filter(m=>Date.parse(m.utc)>=Date.parse(s.startUtc) && Date.parse(m.utc)<=Date.parse(s.endUtc));
      if (samples.length>=2) memory.push(Math.max(...samples.map(m=>m.workingSetBytes)));
    }
    assert(memory.length>=2,'insufficient product memory observations');
    out['mbps'+streams]=median(rows.map(s=>s.mbps));
    out['cpuSecondsPerGB'+streams]=median(cpu);
    out['peakSampledWorkingSet'+streams]=median(memory);
  }
  assert(Object.values(out).every(n=>Number.isFinite(n) && n>0));
  return out;
}
// 0.3.2's peak working set swings from run to run with how far Windows has
// trimmed its processes before the test (ARM64 1-stream: 170 to 371 MB over
// 110 runs; ours stayed at 193 to 216). Ours is judged against the larger of
// this run's 0.3.2 and 0.3.2's median over the runs from 2026-11-25 to
// 2026-12-13 (110 ARM64, 37 x64), so a run where Windows had trimmed 0.3.2
// can't fail us on its own.
export const typicalWorkingSet = {x64:{1:230.5e6, 8:232.9e6}, arm64:{1:235.1e6, 8:228.5e6}};

const list = x => Array.isArray(x) ? x : [x];
const regression = (name, b, c) => 100*(name.startsWith('mbps') ? (b-c)/b : (c-b)/b);

// Each product is measured in rounds a few minutes apart and judged by its
// median round, so work the runner does for itself during one round (a
// virus-signature update, a scan) can't decide the comparison.
export function compare(oldRounds,candidateRounds) {
  const olds = list(oldRounds), candidates = list(candidateRounds);
  assert(olds.length >= 1 && olds.length === candidates.length, 'both products need the same number of rounds');
  const old = olds[0], all = [...olds, ...candidates];
  assert(old.runner && old.commit);
  for (const r of all) {
    assert.equal(r.commit, old.commit);
    assert.equal(r.runner, old.runner);
    assert.equal(r.arch, old.arch);
    assert.equal(Boolean(r.traffic.connectBlocks), Boolean(old.traffic.connectBlocks));
  }
  const oldStates = olds.map(initialState), newStates = candidates.map(initialState);
  for (const state of [...oldStates, ...newStates]) assert.equal(Boolean(state), Boolean(oldStates[0]));
  if (all.some(r => r.gatewayHash)) {
    assert(/^[a-f0-9]{64}$/.test(old.gatewayHash));
    for (const r of all) assert.equal(r.gatewayHash, old.gatewayHash);
  }
  const pinned = {x64:'0193582d10fcede15f3119b3ec72a20dfad7ad94b87f8465b5e90e835865791b',arm64:'32ee2fb156e76392cca550a9078684f1b2ee1440c15487a41967c96da92d7b11'}[old.arch];
  assert(pinned);
  for (const r of olds) assert(r.release === '0.3.2' && r.installerHash === pinned);
  for (const r of candidates) {
    assert(/^[0-9a-f]{64}$/i.test(r.installerHash) && r.installerHash !== pinned);
    assert.equal(r.installerHash, candidates[0].installerHash);
  }
  const baseline = olds.map(metrics), current = candidates.map(metrics);
  const results = Object.keys(baseline[0]).map(name => {
    const rounds = {baseline:baseline.map(m => m[name]), candidate:current.map(m => m[name])};
    const measured = median(rounds.baseline), c = median(rounds.candidate);
    const typical = name.startsWith('peakSampledWorkingSet') ? typicalWorkingSet[old.arch][name.slice(-1)] : 0;
    const b = Math.max(measured, typical);
    return {metric:name, baseline:b, candidate:c, regressionPercent:regression(name, b, c),
      ...(b !== measured && {measuredBaseline:measured}), rounds};
  });
  const failures = results.filter(r => r.regressionPercent > 10);
  let latency;
  if (old.traffic.connectBlocks) {
    const baseline = olds.map(r => latencySummary(r.traffic.connectBlocks));
    const current = candidates.map(r => latencySummary(r.traffic.connectBlocks));
    for (const l of [...baseline, ...current]) assert.equal(l.count, current[0].count);
    const first400 = ['p95ms','p99ms'].map(metric => {
      const rounds = {baseline:baseline.map(l => l.blocks[0][metric]), candidate:current.map(l => l.blocks[0][metric])};
      const b = median(rounds.baseline), c = median(rounds.candidate);
      return {metric:metric+'First400', baseline:b, candidate:c, regressionPercent:regression(metric, b, c), rounds};
    });
    // The first-400 gate stays binding alongside the larger sample.
    failures.push(...first400.filter(r => r.regressionPercent > 10));
    latency = {count:current[0].count, baselineBlocks:baseline.map(l => l.blocks), candidateBlocks:current.map(l => l.blocks), first400};
  }
  const initialTables = oldStates[0] && {baseline:oldStates, candidate:newStates};
  const cpuCoverage = {baseline:Math.min(...olds.map(r => r.accounting.observedMembers)), candidate:Math.min(...candidates.map(r => r.accounting.observedMembers))};
  return {arch:old.arch, runner:old.runner, commit:old.commit, rounds:{baseline:olds.length, candidate:candidates.length},
    results, failures, latency, initialTables, cpuCoverage, gatewayHash:old.gatewayHash};
}

// Reads the rounds installed.ps1 left in its output folder: m6-baseline-1,
// m6-baseline-2, ... and m6-candidate-1, ...
export function readRounds(dir, label) {
  return fs.readdirSync(dir).map(name => /^m6-(baseline|candidate)-(\d+)$/.exec(name))
    .filter(m => m && m[1] === label).sort((a,b) => a[2]-b[2])
    .map(m => read(path.join(dir, m[0], 'report.json')));
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [dir,output]=process.argv.slice(2);
  const result=compare(readRounds(dir,'baseline'),readRounds(dir,'candidate'));
  fs.writeFileSync(output,JSON.stringify(result,null,2));
  console.table(result.results.map(({rounds, ...r}) => r));
  if (result.latency) console.table(result.latency.first400.map(({rounds, ...r}) => r));
  if (result.failures.length) throw Error('Whole-product performance exceeded the 10% regression limit');
}
