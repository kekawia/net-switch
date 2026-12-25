import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { groups } from './changes.mjs';
import { evaluate, expandMatrix, jobRuns, readWorkflow, runnerOS, truthy } from './workflows.mjs';

const workflow = name => readWorkflow(readFileSync(new URL(`../workflows/${name}.yml`, import.meta.url), 'utf8'));

test('Control matrix runs the native Go control service on both architectures', () => {
  const entries = workflow('control').jobs.get('windows').matrix;
  assert.deepEqual(entries.map(({runner, control}) => `${runner}/${control}`).sort(), [
    'windows-11-arm/go', 'windows-latest/go',
  ]);
});

// Which group each job belongs to, written out independently of the files, so
// a moved or new job fails here until someone decides what it depends on.
// investigation: manual-only jobs that existed before gating. oracle: the go
// list check of the drift guard and the guard's self-tests, which must not
// depend on the classifier.
// manual: jobs a workflow_dispatch input selects and nothing else starts, so
// they depend on no changed file and wait for no classifier.
// nightly: jobs that pull requests and merges to main leave to the nightly and
// manual runs, so they wait for no classifier: the ARM64 jobs (pull requests
// and merges test x64) and the Wintun session suite.
const expected = {
  ci: {
    'windows-acceptance': 'legacy_windows', testisp: 'testisp',
    'go1-windows': 'go_windows', 'go1-linux': 'go_linux', wintun: 'nightly', linux: 'node',
    'linux-helper': 'helper', 'test-node-22': 'node', 'test-node-24': 'node', 'installer-cases': 'installer', installer: 'installer', 'installer-arm64': 'nightly', arm64: 'nightly',
    'control-security': 'investigation', 'testisp-reproduction': 'investigation', 'golist-oracle': 'oracle', 'drift-self-tests': 'oracle',
    'wintun-integrity': 'investigation', 'wintun-payload-pilot': 'investigation', 'wintun-boundaries': 'investigation',
  },
  control: { windows: 'control' },
  'linux-acceptance': { linux: 'acceptance', 'release-gate': 'manual', 'trace-analysis': 'manual' },
};

// A job that only reports another job's result under a name the ruleset
// requires: it waits for that job too, and runs exactly when that job does.
const reports = { ci: { installer: 'installer-cases' } };

// A manual Acceptance run is a release-gate check, a saved-trace analysis, or
// the regular engine run, chosen by these two inputs.
const acceptanceInputs = [
  { run: '', release_gate: false, trace_artifact: '' },
  { run: '', release_gate: true, trace_artifact: '' },
  { run: '', release_gate: false, trace_artifact: '123' },
  { run: '', release_gate: true, trace_artifact: '123' },
];

// What each job should do, from the PRs' descriptions rather than the files:
// the nightly runs everything; a manual CI run starts only the investigation
// unless regular_jobs is set (Control and Acceptance have no other purpose
// for a manual run); a job of a pull request or a merge to main runs unless
// the classifier succeeded and said false for its group, and never if it is
// an ARM64-only job; nothing starts in a cancelled run.
function shouldRun(file, group, s) {
  if (s.cancelled) return false;
  // Every push, pull request and night, whatever the classifier did; manual
  // runs only with the regular jobs.
  if (group === 'oracle') return s.event !== 'workflow_dispatch' || s.inputs.regular_jobs;
  if (group === 'nightly') return s.event === 'schedule' || (s.event === 'workflow_dispatch' && s.inputs.regular_jobs);
  if (group === 'investigation') {
    // Either option replaces the default TestISP investigation.
    if (s.event !== 'workflow_dispatch') return false;
    if (s.job === 'wintun-integrity') return Boolean(s.inputs.wintun_integrity) && !['payload','boundaries','boundaries-hunt'].includes(s.inputs.wintun_integrity_scenario);
    if (s.job === 'wintun-boundaries') return Boolean(s.inputs.wintun_integrity) && ['boundaries','boundaries-hunt'].includes(s.inputs.wintun_integrity_scenario);
    if (s.job === 'wintun-payload-pilot') return Boolean(s.inputs.wintun_integrity) && s.inputs.wintun_integrity_scenario === 'payload';
    if (s.inputs.wintun_integrity) return false;
    return s.job === 'control-security' ? s.inputs.control_security : !s.inputs.control_security && !s.inputs.regular_jobs;
  }
  if (group === 'manual') {
    if (s.event !== 'workflow_dispatch') return false;
    return s.job === 'release-gate' ? Boolean(s.inputs.release_gate) : !s.inputs.release_gate && s.inputs.trace_artifact !== '';
  }
  if (s.event === 'workflow_dispatch' && file === 'ci' && !s.inputs.regular_jobs) return false;
  // The engine run steps aside for the two manual-only jobs.
  if (s.event === 'workflow_dispatch' && file === 'linux-acceptance' && (s.inputs.release_gate || s.inputs.trace_artifact)) return false;
  if (s.event !== 'pull_request' && s.event !== 'push') return true;
  return s.changesResult !== 'success' || s.outputs[group] !== 'false';
}

function context(job, s) {
  const needs = Object.fromEntries(job.needs.map(id => [id, { result: s.changesResult, outputs: s.outputs }]));
  const results = Object.values(needs).map(need => need.result);
  return {
    github: { event_name: s.event },
    inputs: s.event === 'workflow_dispatch' ? s.inputs : {},
    needs,
    functions: {
      always: () => true,
      cancelled: () => s.cancelled,
      success: () => !s.cancelled && results.every(result => result === 'success'),
      failure: () => results.includes('failure'),
    },
  };
}

function* scenarios(file, changes) {
  const inputSets = file === 'ci'
    ? [false, true].flatMap(regular_jobs => [false, true].flatMap(control_security => [false, true].flatMap(wintun_integrity => ['x64', 'arm64', 'both'].map(wintun_integrity_arch => ({ regular_jobs, control_security, wintun_integrity, wintun_integrity_arch, packet_capture: false })))))
    : file === 'linux-acceptance' ? acceptanceInputs : [{ run: '' }];
  if (file === 'ci') inputSets.push({ regular_jobs: false, control_security: false, wintun_integrity: true, wintun_integrity_scenario: 'payload' });
  if (file === 'ci') for (const scenario of ['boundaries','boundaries-hunt']) inputSets.push({ regular_jobs:false,control_security:false,wintun_integrity:true,wintun_integrity_scenario:scenario });
  // Every group alone true or alone false, plus all true and all false, so a
  // gate reading another group's output is caught as well as a wrong value.
  // Job outputs are strings; boolean false must not count as 'false', so a
  // gate comparing with a boolean would skip on output it never gets.
  const outputSets = [
    Object.fromEntries(groups.map(group => [group, 'true'])),
    Object.fromEntries(groups.map(group => [group, 'false'])),
    Object.fromEntries(groups.map(group => [group, false])),
    ...groups.flatMap(only => [
      Object.fromEntries(groups.map(group => [group, String(group === only)])),
      Object.fromEntries(groups.map(group => [group, String(group !== only)])),
      Object.fromEntries(groups.map(group => [group, group !== only])),
    ]),
    {},
  ];
  for (const event of ['push', 'pull_request', 'schedule', 'workflow_dispatch']) {
    for (const inputs of event === 'workflow_dispatch' ? inputSets : [{}]) {
      for (const cancelled of [false, true]) {
        const base = { event, inputs, cancelled, outputs: {} };
        // The classifier job's own condition decides whether it ran at all.
        if (!jobRuns(changes, context({ needs: [] }, { ...base, changesResult: 'success' }))) {
          yield { ...base, changesResult: 'skipped' };
          continue;
        }
        // A job that fails after its filter step wrote outputs still exposes
        // them, so failed and cancelled results get every output set too.
        for (const changesResult of ['success', 'failure', 'cancelled']) {
          for (const outputs of outputSets) yield { ...base, changesResult, outputs };
        }
        // Skipped although its condition holds (a re-run of only some jobs,
        // or a future condition): no outputs, and every gated job must run.
        yield { ...base, changesResult: 'skipped', outputs: {} };
      }
    }
  }
}

function checkGates(file, { jobs }) {
  let count = 0;
  const changes = jobs.get('changes');
  assert.ok(changes, 'classifier job');
  assert.deepEqual([...jobs.keys()].filter(id => id !== 'changes').sort(), Object.keys(expected[file]).sort());
  for (const [id, group] of Object.entries(expected[file])) {
    const job = jobs.get(id);
    if (group === 'oracle' || group === 'nightly') {
      assert.deepEqual(job.needs, [], id);
      assert.doesNotMatch(job.if ?? '', /needs\./, id);
    } else if (group === 'manual') {
      assert.deepEqual(job.needs, [], id);
      assert.match(job.if ?? '', /github\.event_name == 'workflow_dispatch'/, id);
      assert.doesNotMatch(job.if, /needs\./, id);
    } else if (group !== 'investigation') {
      const reported = reports[file]?.[id];
      assert.deepEqual(job.needs, reported ? ['changes', reported] : ['changes'], id);
      if (reported) assert.equal(job.if, jobs.get(reported).if, id);
      // The job must read its own group's output and no other.
      assert.deepEqual([...job.if.matchAll(/needs\.changes\.outputs\.(\w+)/g)].map(match => match[1]), [group], id);
    }
    for (const s of scenarios(file, changes)) {
      assert.equal(jobRuns(job, context(job, { ...s, job: id })), shouldRun(file, group, { ...s, job: id }), `${id} in ${JSON.stringify(s)}`);
      count += 1;
    }
  }
  return count;
}

let checked = 0;
for (const file of Object.keys(expected)) {
  test(`${file}.yml: every job runs exactly when its dependency group needs it`, () => {
    checked += checkGates(file, workflow(file));
  });

  test(`${file}.yml: the classifier job exposes every group and runs the CI tests`, () => {
    const changes = workflow(file).jobs.get('changes');
    assert.deepEqual(changes.outputs, Object.fromEntries(groups.map(group => [group, `\${{ steps.filter.outputs.${group} }}`])));
    assert.deepEqual(changes.needs, []);
    const runs = changes.steps.map(step => step.keys.run?.inline);
    assert.ok(runs.includes('node --test .github/ci/*.test.mjs'), 'runs the classifier, drift and gate tests');
    assert.ok(changes.steps.some(step => step.keys.id?.inline === 'filter' && step.keys.run?.inline === 'node .github/ci/changes.mjs'));
    assert.match(changes.steps[0].text, /fetch-depth: 0/);
    // A default manual CI run stays as cheap as before gating: no classifier.
    const dispatch = regular_jobs => jobRuns(changes, context(changes, { event: 'workflow_dispatch', inputs: { regular_jobs }, cancelled: false }));
    assert.equal(dispatch(false), file !== 'ci');
    assert.equal(dispatch(true), true);
  });

  test(`${file}.yml: label changes start no run`, () => {
    // A label event would share the PR's concurrency group and cancel the
    // PR's own run, or post newer skipped checks over a failure.
    const { header } = workflow(file);
    const trigger = /^ {2}pull_request:(.*)\n((?: {4}.*\n)*)/m.exec(`${header}\n`);
    assert.ok(trigger, 'pull_request trigger');
    assert.doesNotMatch(trigger[1] + trigger[2], /labeled|types/);
  });
}

test('required checks keep their exact names on plain jobs', () => {
  const { jobs } = workflow('ci');
  // Ruleset "Protect main" requires these names. A matrix job skipped by its
  // condition reports a different name, so none of them may use a matrix.
  for (const [id, name] of [['test-node-22', 'Windows / Node 22'], ['test-node-24', 'Windows / Node 24'], ['installer', 'Installer smoke test']]) {
    assert.equal(jobs.get(id).name, name);
    assert.equal(jobs.get(id).hasStrategy, false, id);
  }
  // The two Node jobs differ only in the Node version they set up.
  const steps = id => jobs.get(id).steps.map(step => step.text.replace(/node-version: '2[24]'/, 'node-version: N'));
  assert.deepEqual(steps('test-node-22'), steps('test-node-24'));
  assert.match(jobs.get('test-node-22').steps[1].text, /node-version: '22'/);
  assert.match(jobs.get('test-node-24').steps[1].text, /node-version: '24'/);
});

test('Installer smoke test passes only when every installer job passed', () => {
  const report = workflow('ci').jobs.get('installer');
  assert.equal(report.steps.length, 1);
  assert.match(report.steps[0].text, /CASES: \$\{\{ needs\.installer-cases\.result \}\}/);
  assert.match(report.steps[0].text, /run: test "\$CASES" = success$/m);
});

// A pull request's installer jobs share out the whole suite's cases; each job
// counts its own cases and fails on a different number (6 migration, install
// and folder cases, 11 signed-update outcomes, 7 updater deaths: 24, as in one
// whole run).
test('the installer jobs of a pull request run every installer case', () => {
  const read = path => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const cases = event => matrixFor('ci', 'installer-cases', event).map(entry => entry.cases);
  assert.deepEqual(cases('schedule'), ['all']);
  assert.deepEqual(cases('pull_request').sort(), ['migration', 'signed-updates', 'updater-deaths']);
  assert.deepEqual(cases('push').sort(), cases('pull_request').sort(), 'a merge to main runs the same jobs');
  assert.match(jobText('ci', 'installer-cases'), /test-windows-installer\.ps1 -Arch x64 -Cases \$\{\{ matrix\.cases \}\}$/m);
  assert.match(read('scripts/test-windows-installer.ps1'), /\[ValidateSet\('all', 'migration', 'signed-updates', 'updater-deaths'\)\] \[string\] \$Cases = 'all'$/m);
  assert.match(read('scripts/test-windows-installer.ps1'), /if \(\$passedCases -ne 7\) \{/);
  assert.match(read('scripts/test-signed-updates.ps1'), /^\$signedExpected = switch \(\$Cases\) \{ 'signed-updates' \{ 11 \} 'updater-deaths' \{ 7 \} default \{ 18 \} \}$/m);
});

// Suites that pull requests run only when they change the suite itself run
// the same way on merges to main, and on every runner every night.
test('suites left to the nightly run on a merge exactly when they would on a pull request', () => {
  const paths = (text, event) => {
    const match = new RegExp(`^  ${event}:\\n(?: +#.*\\n| +branches: .*\\n)* +paths: \\[(.*)\\]$`, 'm').exec(text);
    assert.ok(match, event);
    return match[1].split(',').map(path => path.trim().replace(/^'|'$/g, '')).sort();
  };
  for (const file of ['lifecycle', 'native-service-contracts', 'linux-packages']) {
    const text = readFileSync(new URL(`../workflows/${file}.yml`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
    const push = paths(text, 'push'), pr = paths(text, 'pull_request');
    assert.deepEqual(push, pr, `${file}: a merge to main runs it for the same files as a pull request`);
    for (const path of ['internal/**', 'cmd/**', 'go.mod', 'vendor/**']) assert.ok(!pr.includes(path), `${file}: a change to ${path}`);
    assert.match(text, /^ {2}push:\n(?: {4}#.*\n)* {4}branches: \[main\]$/m, file);
  }
});

// Each suite reads the calling run's event, so a night's schedule gives it the
// full set the tests above expect of a 'schedule'.
test('the nightly runs every suite, unless this commit already passed one', () => {
  const read = file => readFileSync(new URL(`../workflows/${file}.yml`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const text = read('nightly'), [unchanged, ...calls] = text.split('\njobs:\n')[1].split(/\n(?= {2}[\w-]+:\n)/);
  assert.match(text, /^on:\n {2}schedule:\n {4}- cron: '41 22 \* \* \*'\n(?: {2}#.*\n)* {2}workflow_dispatch:$/m);
  const suites = ['ci', 'control', 'lifecycle', 'linux-acceptance', 'linux-packages', 'native-service-contracts'];
  assert.deepEqual(calls.map(job => /^ {4}uses: \.\/\.github\/workflows\/([\w-]+)\.yml$/m.exec(job)?.[1]).sort(), suites);
  for (const file of suites) {
    assert.match(read(file), /^ {2}workflow_call:$/m, `${file} can be called`);
    assert.doesNotMatch(read(file), /^ {2}schedule:$/m, `${file}: one schedule, in nightly.yml`);
  }
  assert.match(calls.find(job => job.includes('/ci.yml')), /^ {4}with:\n {6}regular_jobs: true$/m, 'a manual CI run needs it');
  // Only a lookup that worked and found a green run skips the suites: not a
  // failed lookup, nor a manual run, which doesn't look.
  assert.match(unchanged, /^ {2}unchanged:\n(?:.*\n)* {4}if: github\.event_name == 'schedule'$/m);
  for (const job of calls) {
    assert.match(job, /^ {4}needs: unchanged$/m);
    const gate = /^ {4}if: \$\{\{ (.*) \}\}$/m.exec(job)[1];
    const runs = (passed, cancelled = false) => truthy(evaluate(gate, { needs: { unchanged: { outputs: { passed } } }, functions: { cancelled: () => cancelled } }));
    assert.deepEqual([runs('false'), runs(''), runs('true'), runs('false', true)], [true, true, false, false], gate);
  }
});

// A job's own text: readWorkflow refuses native-service-contracts.yml's
// reusable-workflow job, and each matrix list is one line either way.
function jobText(file, id) {
  const text = readFileSync(new URL(`../workflows/${file}.yml`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const start = text.indexOf(`\n  ${id}:\n`);
  assert.ok(start >= 0, `${file} has no job ${id}`);
  const end = text.slice(start + 1).search(/\n {2}[\w-]+:\n/);
  return end < 0 ? text.slice(start) : text.slice(start, start + 1 + end);
}

// The jobs GitHub makes from a job's matrix for one event: axes and include
// lists, literal or chosen by an expression, expanded by GitHub's own rule.
function matrixFor(file, id, event) {
  const functions = { fromJSON: text => JSON.parse(text), format: (text, ...args) => text.replace(/\{(\d+)\}/g, (_, index) => args[Number(index)]) };
  const text = jobText(file, id);
  assert.doesNotMatch(text, /^ {8}exclude:/m, `${file} ${id}: exclude is not modelled here`);
  const lists = [...text.matchAll(/^ {8}([\w-]+): \$\{\{\s*(fromJSON\(.*\))\s*\}\}$/gm)]
    .map(([, axis, expression]) => [axis, evaluate(expression, { github: { event_name: event }, inputs: {}, functions })]);
  for (const [, axis, values] of text.matchAll(/^ {8}([\w-]+): \[(.*)\]$/gm)) lists.push([axis, values.split(',').map(value => value.trim().replace(/^'(.*)'$/, '$1'))]);
  const include = lists.find(([axis]) => axis === 'include')?.[1] ?? [];
  const block = /^ {8}include:\n((?: {10}.*\n?)+)/m.exec(text);
  if (block) for (const line of block[1].split('\n')) {
    const item = /^ {10}- ([\w-]+): (.+)$/.exec(line), field = /^ {12}([\w-]+): (.+)$/.exec(line);
    if (item) include.push({ [item[1]]: item[2] });
    else if (field) include.at(-1)[field[1]] = field[2];
  }
  const rows = expandMatrix(lists.filter(([axis]) => axis !== 'include'), include);
  assert.ok(rows.length && rows.every(row => row.runner), `${file} ${id} on ${event}: a job without a runner: ${JSON.stringify(rows)}`);
  return rows;
}

test('the matrix reader expands include entries as GitHub does', () => {
  // GitHub's documented example, its six jobs in its order.
  assert.deepEqual(expandMatrix([['fruit', ['apple', 'pear']], ['animal', ['cat', 'dog']]], [
    { color: 'green' }, { color: 'pink', animal: 'cat' }, { fruit: 'apple', shape: 'circle' }, { fruit: 'banana' }, { fruit: 'banana', animal: 'cat' },
  ]), [
    { fruit: 'apple', animal: 'cat', color: 'pink', shape: 'circle' },
    { fruit: 'apple', animal: 'dog', color: 'green', shape: 'circle' },
    { fruit: 'pear', animal: 'cat', color: 'pink' },
    { fruit: 'pear', animal: 'dog', color: 'green' },
    { fruit: 'banana' },
    { fruit: 'banana', animal: 'cat' },
  ]);
  // An axis beside two runners in include: the second overwrites the first.
  assert.deepEqual(expandMatrix([['part', ['all']]], [{ runner: 'a' }, { runner: 'b' }]), [{ part: 'all', runner: 'b' }]);
  assert.deepEqual(expandMatrix([], [{ runner: 'a' }, { runner: 'b' }]), [{ runner: 'a' }, { runner: 'b' }]);
});

test('pull requests and merges test x64; the nightly and manual runs add ARM64', () => {
  const arm = runner => /arm/.test(runner);
  const runners = (file, id, event) => matrixFor(file, id, event).map(entry => entry.runner);
  // Lifecycle and native services run on a pull request or merge only when
  // it changes the suite itself; there too, x64 only.
  const jobs = [['ci', 'windows-acceptance'], ['ci', 'testisp'], ['ci', 'go1-windows'], ['ci', 'go1-linux'], ['control', 'windows'],
    ['linux-acceptance', 'linux'], ['lifecycle', 'services'], ['native-service-contracts', 'services']];
  for (const [file, id] of jobs) {
    const pr = runners(file, id, 'pull_request');
    assert.ok(pr.length > 0 && !pr.some(arm), `${file} ${id} on a pull request: ${pr}`);
    assert.deepEqual(matrixFor(file, id, 'push'), matrixFor(file, id, 'pull_request'), `${file} ${id}: a merge to main runs the pull request's jobs`);
    for (const event of ['schedule', 'workflow_dispatch']) {
      const all = runners(file, id, event);
      assert.ok(all.some(arm) && pr.every(runner => all.includes(runner)), `${file} ${id} on ${event}: ${all}`);
    }
  }
});

// With no ARM64 runner on a pull request, the x64 Go jobs' checks part
// compiles and vets every tree for arm64, on Windows and on Linux.
test('a pull request still vets and builds the Go trees for arm64', () => {
  const steps = new Proxy({}, { get: () => ({ outcome: 'success', conclusion: 'success' }) });
  for (const id of ['go1-windows', 'go1-linux']) {
    const job = workflow('ci').jobs.get(id);
    const step = job.steps.find(candidate => candidate.keys.name?.inline === 'Vet and build the 1.0 trees for arm64');
    assert.ok(step, id);
    assert.match(step.text, /^ {10}GOARCH: arm64$/m, id);
    assert.equal(step.keys.shell?.inline, 'bash', `${id}: bash stops at the first failing command`);
    assert.deepEqual(step.run.trim().split('\n').map(line => line.trim()), ['go vet ./internal/... ./cmd/... ./tests/...', 'go build ./internal/... ./cmd/... ./tests/...'], id);
    const parts = matrixFor('ci', id, 'pull_request').filter(entry => truthy(evaluate(step.if, {
      matrix: entry, runner: { os: runnerOS(entry.runner) }, github: { event_name: 'pull_request' }, inputs: {}, steps, strategy: {}, env: {},
      functions: { always: () => true, success: () => true, failure: () => false, cancelled: () => false },
    })));
    assert.equal(parts.length, 1, `${id}: runs in exactly one pull request part`);
  }
});

// A pull request or merge splits these jobs into parts that run beside each
// other. Every step the nightly's whole job runs on a runner must run in at
// least one of that runner's parts, and every part must run a step of its
// own: a misspelt part name or a step left out of every part would otherwise
// drop a check from pull requests without failing anything.
test('a job split into parts on a pull request still runs every step there', () => {
  const split = [['ci', 'windows-acceptance'], ['ci', 'go1-windows'], ['ci', 'go1-linux'], ['linux-acceptance', 'linux']];
  const steps = new Proxy({}, { get: () => ({ outcome: 'success', conclusion: 'success' }) });
  const runs = (step, entry, event) => !step.if || truthy(evaluate(step.if, {
    matrix: entry, runner: { os: runnerOS(entry.runner) }, github: { event_name: event }, inputs: {}, steps, strategy: {}, env: {},
    functions: { always: () => true, success: () => true, failure: () => false, cancelled: () => false },
  }));
  const name = (step, index) => step.keys.name?.inline ?? step.keys.uses?.inline ?? `step ${index + 1}`;
  for (const [file, id] of split) {
    const job = workflow(file).jobs.get(id);
    let checked = 0;
    for (const whole of matrixFor(file, id, 'schedule')) {
      assert.equal(whole.part, 'all', `${file} ${id}: the nightly runs one whole job per runner`);
      const parts = matrixFor(file, id, 'pull_request').filter(entry => entry.runner === whole.runner);
      if (!parts.length) continue; // an ARM64 runner pull requests leave to the nightly
      assert.ok(parts.length > 1 && parts.every(part => part.part !== 'all'), `${file} ${id} ${whole.runner}: ${JSON.stringify(parts)}`);
      job.steps.forEach((step, index) => {
        if (!runs(step, whole, 'schedule')) return;
        assert.ok(parts.some(part => runs(step, part, 'pull_request')), `${file} ${id} ${whole.runner}: "${name(step, index)}" runs in no pull request part`);
        checked += 1;
      });
      for (const part of parts) {
        // Its own: a step that reads the part, in its condition or (as
        // nsaccept --part does) in what it runs.
        assert.ok(job.steps.some(step => /matrix\.part/.test(step.text) && runs(step, part, 'pull_request')), `${file} ${id} ${whole.runner}: part ${part.part} runs no step of its own`);
      }
    }
    assert.ok(checked > 5, `${file} ${id}: only ${checked} steps checked`);
  }
});

test('the gate scenarios actually ran', () => {
  // Guards against the loops above silently checking nothing.
  assert.ok(checked > 3000, `only ${checked} gate checks ran`);
  console.log(`# ${checked} gate checks`);
});

test('a broken gate fails the gate check', () => {
  const text = readFileSync(new URL('../workflows/ci.yml', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const gate = "if: ${{ !cancelled() && (github.event_name != 'workflow_dispatch' || inputs.regular_jobs) && ((github.event_name != 'pull_request' && github.event_name != 'push') || needs.changes.result != 'success' || needs.changes.outputs.installer != 'false') }}";
  assert.ok(text.includes(gate), 'installer gate as written today');
  const mutations = {
    'no cancelled check': gate.replace('!cancelled() && ', ''),
    'skips when the classifier fails': gate.replace("needs.changes.result != 'success' || ", ''),
    'runs every merge in full': gate.replace(" && github.event_name != 'push')", ')'),
    'filters pull requests only': gate.replace("(github.event_name != 'pull_request' && github.event_name != 'push')", "github.event_name != 'pull_request'"),
    'lets the classifier filter the nightly': gate.replace("(github.event_name != 'pull_request' && github.event_name != 'push') || ", ''),
    'skips the nightly': gate.replace('!cancelled() && ', "!cancelled() && github.event_name != 'schedule' && "),
    'runs on every manual run': gate.replace("(github.event_name != 'workflow_dispatch' || inputs.regular_jobs) && ", ''),
    'never runs on manual runs': gate.replace('|| inputs.regular_jobs', ''),
    'another group': gate.replace('outputs.installer', 'outputs.node'),
    'two groups': gate.replace("needs.changes.outputs.installer != 'false'", "needs.changes.outputs.installer != 'false' || needs.changes.outputs.node != 'false'"),
    'implicit success()': gate.replace('!cancelled() && ', 'true && '),
    'compares with true': gate.replace("outputs.installer != 'false'", "outputs.installer == 'true'"),
    'compares with boolean false': gate.replace("outputs.installer != 'false'", 'outputs.installer != false'),
    // Differs from the real gate only when the classifier is skipped on a PR.
    'skips when the classifier is skipped': gate.replace('!cancelled() && ', "!cancelled() && needs.changes.result != 'skipped' && "),
  };
  for (const [name, broken] of Object.entries(mutations)) {
    assert.notEqual(broken, gate, name);
    assert.throws(() => checkGates('ci', readWorkflow(text.replace(gate, broken))), assert.AssertionError, name);
  }
  assert.throws(() => checkGates('ci', readWorkflow(text.replace('  installer-cases:\n    needs: changes\n', '  installer-cases:\n'))), assert.AssertionError, 'no needs');
  assert.throws(() => checkGates('ci', readWorkflow(text.replace('needs: [changes, installer-cases]', 'needs: changes'))), assert.AssertionError, 'reports before the installer jobs end');
  // The report's condition differs from the installer jobs' in one place.
  const last = text.lastIndexOf(gate);
  assert.ok(last > text.indexOf(gate), 'the report carries the same condition');
  const report = text.slice(0, last) + gate.replace('!cancelled() && ', '') + text.slice(last + gate.length);
  assert.throws(() => checkGates('ci', readWorkflow(report)), assert.AssertionError, 'report skipped when an installer job failed');
});

test('a broken Acceptance gate fails the gate check', () => {
  const text = readFileSync(new URL('../workflows/linux-acceptance.yml', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const check = broken => checkGates('linux-acceptance', readWorkflow(broken));
  const engine = "!cancelled() && !inputs.release_gate && !inputs.trace_artifact && ((github.event_name";
  const gate = "if: ${{ github.event_name == 'workflow_dispatch' && inputs.release_gate }}";
  assert.ok(text.includes(engine) && text.includes(gate), 'gates as written today');
  assert.doesNotThrow(() => check(text));
  assert.throws(() => check(text.replace(engine, "!cancelled() && !inputs.trace_artifact && ((github.event_name")), assert.AssertionError, 'engine run beside the release gate');
  assert.throws(() => check(text.replace(engine, "!cancelled() && !inputs.release_gate && ((github.event_name")), assert.AssertionError, 'engine run beside a trace analysis');
  assert.throws(() => check(text.replace(gate, "if: ${{ inputs.release_gate }}")), assert.AssertionError, 'release gate on pushes');
  assert.throws(() => check(text.replace(gate, "if: ${{ github.event_name == 'workflow_dispatch' }}")), assert.AssertionError, 'release gate on every manual run');
});
