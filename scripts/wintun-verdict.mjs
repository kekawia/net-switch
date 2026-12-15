// The verdict over every TCP integrity job of one run
// (internal/wintun/README.md, "The integrity check").
//
// A run fails only on a finding in our own engine, on x64 or ARM64: a
// delivered byte that differs from what was sent, a ring rejection that did
// not recover, or more rejections than rejectionLimit. What a run could not
// show (a job missing or repeated, a test that failed or did not finish,
// instrumentation too slow to qualify) is a warning: printed, never the
// verdict. The signed DLL is a reference: its totals are printed and never
// change the verdict.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { minimumOverheadRatio } from './wintun-integrity-summary.mjs';

export const expectedJobs = 72; // 18 shards, 2 scenarios, 2 runners
// Ten times the usual: the 35 recorded runs up to 2026-12-15 had 11 to 118
// rejections in our own session, median 39.
export const rejectionLimit = 400;

const median = values => {
  const sorted = [...values].sort((a, b) => a - b), middle = sorted.length >> 1;
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
};

const jobName = r => `${r.arch}/${r.scenario}/${r.shard}`;
const jobOrder = (a, b) => String(a.arch).localeCompare(String(b.arch)) || String(a.scenario).localeCompare(String(b.scenario))
  || (Number(a.shard) - Number(b.shard)) || String(a.shard).localeCompare(String(b.shard));

// judge reads the run's job records (jobRecord in wintun-integrity-summary.mjs).
export function judge(reported, expected = expectedJobs) {
  const findings = [], warnings = [];
  const jobs = (records, what) => `${records.length} ${records.length === 1 ? 'job' : 'jobs'}: ${what} (${records.map(jobName).join(', ')})`;
  const records = [...reported].sort(jobOrder);
  const wrong = records.filter(r => r.verdict === 'integrity_failure' || Number(r.own_payload_mismatches) > 0);
  if (wrong.length) findings.push(jobs(wrong, 'our own session delivered bytes that differ from what was sent'));
  const unrecovered = records.filter(r => r.verdict === 'recovery_failure' || Number(r.recovery_failures) > 0);
  if (unrecovered.length) findings.push(jobs(unrecovered, 'a ring rejection in our own session did not recover'));
  if (new Set(reported.map(jobName)).size !== reported.length) warnings.push('two records name the same job');
  if (reported.length !== expected) warnings.push(`${reported.length} of ${expected} jobs reported a verdict`);
  const failed = new Map();
  const failedRecords = records.filter(r => !r.passed && !wrong.includes(r) && !unrecovered.includes(r));
  for (const r of failedRecords) failed.set(r.verdict, [...(failed.get(r.verdict) ?? []), r]);
  for (const [verdict, list] of failed) warnings.push(jobs(list, verdict));
  const failedJobs = records.filter(r => !r.passed).map(r => ({job: jobName(r), verdict: r.verdict, ...(r.detail?.length ? {detail: r.detail} : {})}));
  // Overhead is reported, not judged: pooled per runner, scenario, boundary
  // and mode. A job under the bound already earned no clean credit.
  const pooled = new Map();
  for (const r of records) for (const [boundaryMode, ratios] of Object.entries(r.overhead_ratios ?? {})) {
    const key = `${r.arch}/${r.scenario}/${boundaryMode}`;
    pooled.set(key, [...(pooled.get(key) ?? []), ...ratios]);
  }
  const overhead = Object.fromEntries([...pooled].sort(([a], [b]) => a.localeCompare(b)).map(([key, ratios]) => [key, {pairs: ratios.length, median: ratios.length ? median(ratios) : null}]));
  const sum = pick => records.reduce((n, r) => n + (Number(pick(r)) || 0), 0);
  const totals = {
    own_rejections: sum(r => r.own_rejections), recovery_failures: sum(r => r.recovery_failures), own_payload_mismatches: sum(r => r.own_payload_mismatches),
    ignored_heads: sum(r => r.guard?.ignored_heads), shifted_entries: sum(r => r.guard?.shifted_entries), head_probes: sum(r => r.guard?.head_probes),
    reference_payload_mismatches: sum(r => r.reference_evidence?.payload_mismatch_incidents), reference_ring_rejections: sum(r => r.reference_evidence?.ring_rejection_incidents),
    reference_missing_transfers: sum(r => r.reference_evidence?.missing_transfers), clean_exposure_connections: sum(r => r.clean_exposure_connections),
  };
  if (totals.own_rejections > rejectionLimit) findings.push(`${totals.own_rejections} ring rejections in our own session, more than the limit of ${rejectionLimit}`);
  // A run without one clean transfer showed nothing about our engine, so it
  // cannot pass either.
  if (!findings.length && !totals.clean_exposure_connections) warnings.push('no clean transfers: this run shows nothing about our own engine');
  return {passed: findings.length === 0 && totals.clean_exposure_connections > 0, findings, warnings, failed_jobs: failedJobs, jobs: records.length, expected_jobs: expected, totals, overhead};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') throw Error('Hosted CI only');
  const [results] = process.argv.slice(2);
  const records = existsSync(results) ? readdirSync(results, {recursive: true}).filter(name => String(name).endsWith('.json')).map(name => JSON.parse(readFileSync(join(results, String(name)), 'utf8'))) : [];
  const result = {run: process.env.GITHUB_RUN_ID, sha: process.env.GITHUB_SHA, event: process.env.GITHUB_EVENT_NAME, ...judge(records)};
  console.log(`VERDICT_SUMMARY ${JSON.stringify(result)}`);
  const t = result.totals;
  const details = result.failed_jobs.filter(j => j.detail?.length).map(j =>
    `\nJob \`${j.job}\` (${j.verdict}):\n${j.detail.map(line => `- ${String(line).replaceAll('<', '&lt;')}`).join('\n')}`).join('\n');
  const list = items => items.map(item => `- ${item}`).join('\n');
  const lines = [
    `### Wintun integrity: ${result.findings.length ? 'a finding in our own engine' : result.passed ? 'nothing found in our own engine' : 'no evidence'}`,
    '',
    result.findings.length ? `Findings:\n${list(result.findings)}` : '',
    result.warnings.length ? `Warnings (this run could not show these; they never fail it):\n${list(result.warnings)}` : '',
    details,
    '',
    `Our own session, ${result.jobs} of ${result.expected_jobs} jobs: ${t.own_payload_mismatches} delivered mismatches, ${t.own_rejections} ring rejections (limit ${rejectionLimit}), ${t.recovery_failures} recovery failures, ${t.clean_exposure_connections} clean transfers.`,
    `Writer guard: ${t.ignored_heads} Heads refused, ${t.shifted_entries} entries shifted, ${t.head_probes} stall probes.`,
    `Instrumentation overhead, pooled median per runner, scenario, boundary and mode (a job under ${minimumOverheadRatio} earns no clean transfers):${Object.entries(result.overhead).map(([key, o]) => `${key} ${o.median?.toFixed(3) ?? 'none'} over ${o.pairs} pairs`).join('; ')}.`,
    '',
    `Signed DLL, reference only: ${t.reference_payload_mismatches} delivered mismatches, ${t.reference_ring_rejections} ring rejections, ${t.reference_missing_transfers} transfers not finished.`,
    '',
  ];
  if (process.env.GITHUB_STEP_SUMMARY) writeFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n'));
  process.exitCode = result.passed ? 0 : 1;
}
