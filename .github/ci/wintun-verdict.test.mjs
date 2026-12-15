import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFileSync} from 'node:fs';
import {judge, expectedJobs, rejectionLimit} from '../../scripts/wintun-verdict.mjs';

// The boundary each shard measures (scripts/test-wintun-integrity.ps1, rotate).
const boundary = index => ['receive', 'ingress', 'echo', 'output', 'send', 'host'][(index >> 2) % 6];
const ratios = (index, ours, inprocess = [.93, .96, .91]) => index % 4 < 2 ? {[`${boundary(index)}/ours`]: ours} : {[`${boundary(index)}/ours`]: ours, [`${boundary(index)}/inprocess`]: inprocess};
const job = (index, change = {}) => ({
  arch: index % 2 ? 'ARM64' : 'X64', scenario: index % 4 < 2 ? 'isolated' : 'full', shard: String(1 + (index >> 2)),
  verdict: 'no_corruption_observed', passed: true, own_rejections: 0, recovery_failures: 0, own_payload_mismatches: 0,
  guard: {ignored_heads: 1, shifted_entries: 20, head_probes: 0}, reference_evidence: {payload_mismatch_incidents: 0, ring_rejection_incidents: 0, missing_transfers: 0},
  clean_exposure_connections: 240, overhead_ratios: ratios(index, [.92, .95, .9]), ...change,
});
const jobs = (change = () => ({})) => Array.from({length: expectedJobs}, (_, index) => job(index, change(index)));

test('the matrix this file counts is the one the workflow runs', () => {
  const workflow = readFileSync(new URL('../workflows/wintun-integrity.yml', import.meta.url), 'utf8');
  const shards = JSON.parse(/shard: .*'\[1,2\]' \|\| '(\[[\d,]+\])'/.exec(workflow)[1]).length;
  const scenarios = JSON.parse(/scenario: .*\|\| '(\[[^']+\])'/.exec(workflow)[1]).length;
  const runners = JSON.parse(/runner: .*\|\| '(\[[^']+\])'/.exec(workflow)[1]).length;
  assert.equal(shards * scenarios * runners, expectedJobs);
});

test('a run with nothing found in our own engine passes, and recovered rejections are counted', () => {
  const r = judge(jobs(index => index % 9 === 1 ? {verdict: 'recovered_rejections', own_rejections: 2} : {}));
  assert.equal(r.passed, true);
  assert.deepEqual([r.findings, r.warnings], [[], []]);
  assert.equal(r.totals.own_rejections, 16);
  assert.equal(r.totals.ignored_heads, 72);
  assert.equal(r.totals.clean_exposure_connections, 72 * 240);
});

test('what the signed DLL did never changes the verdict', () => {
  const r = judge(jobs(() => ({reference_evidence: {payload_mismatch_incidents: 1, ring_rejection_incidents: 3, missing_transfers: 12}})));
  assert.equal(r.passed, true);
  assert.deepEqual([r.totals.reference_payload_mismatches, r.totals.reference_ring_rejections, r.totals.reference_missing_transfers], [72, 216, 864]);
});

test('wrong bytes or an unrecovered rejection in our own session fail the run and name the shards', () => {
  const wrong = judge(jobs(index => index === 5 ? {verdict: 'integrity_failure', passed: false, own_payload_mismatches: 1, detail: ['--- FAIL: TestWintunPerformance']} : {}));
  assert.equal(wrong.passed, false);
  assert.deepEqual(wrong.findings, ['1 job: our own session delivered bytes that differ from what was sent (ARM64/isolated/2)']);
  assert.deepEqual(wrong.warnings, []);
  assert.deepEqual(wrong.failed_jobs, [{job: 'ARM64/isolated/2', verdict: 'integrity_failure', detail: ['--- FAIL: TestWintunPerformance']}]);
  // A count is a finding even when the job's verdict was something else.
  const counted = judge(jobs(index => index === 9 ? {verdict: 'diagnostic_incomplete', passed: false, recovery_failures: 1} : {}));
  assert.deepEqual(counted.findings, ['1 job: a ring rejection in our own session did not recover (ARM64/isolated/3)']);
  assert.deepEqual(counted.warnings, [], 'a job is named once, under its finding');
});

// The runs of 2026-11-11 to 11-27 failed 9 times, every time on the tests
// themselves, never on our engine.
test('what a run could not show is a warning and never fails it', () => {
  // Shards are ordered by arch, scenario and number, whatever the input order.
  const several = judge(jobs(index => index < 3 ? {verdict: 'diagnostic_incomplete', passed: false} : index === 9 ? {verdict: 'test_failed', passed: false} : {}).reverse());
  assert.equal(several.passed, true);
  assert.deepEqual(several.findings, []);
  assert.deepEqual(several.warnings, [
    '3 jobs: diagnostic_incomplete (ARM64/isolated/1, X64/full/1, X64/isolated/1)',
    '1 job: test_failed (ARM64/isolated/3)',
  ]);
  assert.deepEqual(several.failed_jobs.map(j => `${j.job}:${j.verdict}`), [
    'ARM64/isolated/1:diagnostic_incomplete',
    'ARM64/isolated/3:test_failed',
    'X64/full/1:diagnostic_incomplete',
    'X64/isolated/1:diagnostic_incomplete',
  ]);
  const missing = judge(jobs().slice(1));
  assert.deepEqual(missing.warnings, ['71 of 72 jobs reported a verdict']);
  assert.equal(missing.passed, true);
  const repeated = judge([...jobs().slice(1), job(1)]);
  assert.deepEqual(repeated.warnings, ['two records name the same job']);
  // Without one clean transfer the run showed nothing, and does not pass.
  const empty = judge([]);
  assert.equal(empty.passed, false);
  assert.deepEqual(empty.findings, []);
  assert.deepEqual(empty.warnings, ['0 of 72 jobs reported a verdict', 'no clean transfers: this run shows nothing about our own engine']);
});

test('slow instrumentation is reported pooled per boundary, and is only a warning', () => {
  // Index 53 is ARM64/isolated/14, an ingress shard, as on 2026-11-23 and 11-26.
  const r = judge(jobs(index => index % 4 === 1 && boundary(index) === 'ingress' ? {verdict: 'diagnostic_invalid', passed: false, clean_exposure_connections: 0, overhead_ratios: ratios(index, [.78, .79, .81])} : {}));
  assert.equal(r.passed, true);
  assert.deepEqual(r.warnings, ['3 jobs: diagnostic_invalid (ARM64/isolated/2, ARM64/isolated/8, ARM64/isolated/14)']);
  assert.equal(r.overhead['ARM64/isolated/ingress/ours'].median, .79);
  assert.equal(r.overhead['ARM64/isolated/receive/ours'].median, .92, 'boundaries are never pooled together');
  assert.equal(r.totals.clean_exposure_connections, 69 * 240, 'an invalid job earns no clean transfers');
});

test('more rejections than the limit, over all jobs together, fail the run', () => {
  const rejections = count => jobs(index => index < 2 ? {verdict: 'recovered_rejections', own_rejections: count / 2} : {});
  assert.equal(judge(rejections(rejectionLimit)).passed, true);
  const over = judge(rejections(rejectionLimit + 2));
  assert.equal(over.passed, false);
  assert.deepEqual(over.findings, ['402 ring rejections in our own session, more than the limit of 400']);
});
