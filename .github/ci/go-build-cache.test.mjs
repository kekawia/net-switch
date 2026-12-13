import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { readWorkflow } from './workflows.mjs';

// .github/actions/go-build-cache keeps Go's compile cache from main for pull
// requests. The same folder holds test results, and go test reuses a passed
// result for an unchanged package unless -count is set, which would leave a
// test unrun. So in a job that keeps the cache, every go test names its
// -count or only compiles (-c), or runs where GOFLAGS carries -count=1.
const action = './.github/actions/go-build-cache';
const read = path => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

function cacheJobs() {
  const found = [];
  for (const file of readdirSync(new URL('../workflows/', import.meta.url)).filter(name => name.endsWith('.yml'))) {
    const text = read(`../workflows/${file}`);
    if (!text.includes(action)) continue;
    for (const job of readWorkflow(text).jobs.values()) {
      if (job.steps.some(step => step.keys.uses?.inline === action)) found.push({ file, job });
    }
  }
  return found;
}

test('jobs that keep the Go compile cache never take a test result from it', () => {
  const jobs = cacheJobs();
  let lines = 0;
  for (const { file, job } of jobs) {
    const where = `${file} ${job.id}`;
    const jobFlags = job.env.GOFLAGS;
    if (jobFlags !== undefined) assert.match(jobFlags, /(^|\s)-count=1(\s|$)/, `${where}: job GOFLAGS`);
    for (const step of job.steps) {
      if (!step.run) continue;
      const stepFlags = /^ {10}GOFLAGS: (.*)$/m.exec(step.text)?.[1];
      for (const line of step.run.split('\n')) {
        if (!/(^|[\s;&|(])go(\s+-C\s+\S+)?\s+test\b/.test(line)) continue;
        lines += 1;
        if (/\s-count[= ]\S/.test(line) || /\s-c(\s|$)/.test(line)) continue;
        const flags = stepFlags ?? jobFlags ?? '';
        assert.match(flags, /(^|\s)-count=1(\s|$)/, `${where}: "${line.trim()}" could reuse a cached result (GOFLAGS: ${flags || 'unset'})`);
      }
    }
  }
  assert.ok(jobs.length >= 7, `only ${jobs.length} jobs keep the cache`);
  assert.ok(lines >= 20, `only ${lines} go test lines checked`);
});

test('a job restores the cache before its steps and saves it as its last step', () => {
  for (const { file, job } of cacheJobs()) {
    const where = `${file} ${job.id}`;
    const uses = job.steps.map((step, index) => [step, index]).filter(([step]) => step.keys.uses?.inline === action);
    assert.equal(uses.length, 2, where);
    const [[restore, first], [save, last]] = uses;
    const withText = step => step.keys.with?.lines.map(line => line.trim()).filter(line => !line.startsWith('save:')) ?? [];
    assert.doesNotMatch(restore.text, /save:/, where);
    assert.match(save.text, /save: 'true'/, where);
    assert.equal(last, job.steps.length - 1, `${where}: saving is the last step`);
    assert.deepEqual(withText(save), withText(restore), `${where}: restore and save name the same cache`);
    // No step before the restore runs Go itself.
    for (const step of job.steps.slice(0, first)) assert.ok(!step.run || !/(^|[\s;&|(])go\s/.test(step.run), `${where}: "${step.keys.name?.inline}" runs Go before the cache is restored`);
  }
});

test('only main saves the cache', () => {
  const text = read('../actions/go-build-cache/action.yml');
  const saves = [...text.matchAll(/^ {6}if: (inputs\.save == 'true'.*)$/gm)].map(match => match[1]);
  assert.equal(saves.length, 2);
  for (const condition of saves) assert.match(condition, /&& github\.ref == 'refs\/heads\/main' &&/);
  // Fuzzing keeps the inputs it finds in the cache folder: never kept.
  assert.match(text, /rm -rf "\$RUNNER_TEMP\/go-build\/fuzz"/);
});

// The bash of one of the action's steps, as Actions runs it.
function runStep(name, runnerTemp) {
  const lines = read('../actions/go-build-cache/action.yml').split('\n');
  const first = lines.indexOf(`    - name: ${name}`);
  assert.ok(first >= 0, name);
  const run = lines.indexOf('      run: |', first);
  const body = [];
  for (const line of lines.slice(run + 1)) {
    if (line.trim() !== '' && !line.startsWith('        ')) break;
    body.push(line.slice(8));
  }
  const result = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', body.join('\n')],
    { env: { ...process.env, RUNNER_TEMP: runnerTemp, EXTRA: '' }, encoding: 'utf8' });
  assert.equal(result.status, 0, `${name}: ${result.stderr}`);
  return result.stdout;
}

// A Go cache: index entries (<id>-a, one line naming an output and its size)
// and the outputs they name (<id>-d, or a folder holding one executable).
function goCache(runnerTemp) {
  const root = join(runnerTemp, 'go-build');
  const hours = n => Date.now() / 1000 - n * 3600;
  const at = (file, time) => { utimesSync(file, time, time); return file; };
  const put = (file, text, time) => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text); return at(file, time); };
  const id = c => c.repeat(64);
  const entry = (action, output, size, time) =>
    put(join(root, action.slice(0, 2), `${action}-a`), `v1 ${action} ${output} ${String(size).padStart(20)} ${String(1).padStart(20)}\n`, time);
  const data = (output, text, time) => put(join(root, output.slice(0, 2), `${output}-d`), text, time);
  put(join(runnerTemp, 'go-build-cache-start'), '', hours(1));
  return { root, hours, id, entry, data, put };
}

test('the saved cache keeps every output a kept entry names', () => {
  const temp = mkdtempSync(join(tmpdir(), 'go-build-cache-'));
  try {
    const { root, hours, id, entry, data, put } = goCache(temp);
    // Yesterday's run, restored and backdated: a package and its compiler
    // messages, and an entry no one used today.
    const yesterday = [entry(id('1'), id('a'), 4, hours(3)), entry(id('2'), id('b'), 8, hours(3)), entry(id('3'), id('c'), 4, hours(3)),
      data(id('a'), 'pkg1', hours(3)), data(id('c'), 'gone', hours(3))];
    const messages = data(id('b'), 'moved to', hours(3));
    // Today the package was recompiled after something it builds on changed:
    // a new archive, and the same messages, so Go left that file unmarked.
    const today = [entry(id('4'), id('d'), 4, hours(0)), entry(id('5'), id('b'), 8, hours(0)), data(id('d'), 'pkg2', hours(0)),
      entry(id('6'), id('e'), 4, hours(0))];
    const program = put(join(root, 'ee', `${id('e')}-d`, 'prog.exe'), 'prog', hours(3));
    runStep('Drop what this run did not use', temp);
    for (const file of yesterday) assert.ok(!existsSync(file), `${file} was not used today`);
    for (const file of [...today, messages, program]) assert.ok(existsSync(file), `${file} is named by a kept entry`);
    assert.equal(runStep('Start cold if the restored cache lost outputs its entries name', temp), '');
    assert.ok(existsSync(messages), 'a whole cache stays');
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test('a restored cache that lost an output its entries name starts cold', () => {
  const temp = mkdtempSync(join(tmpdir(), 'go-build-cache-'));
  try {
    const { root, hours, id, entry, data } = goCache(temp);
    // Saved by the old step: the messages' entry stayed, their file did not.
    entry(id('4'), id('d'), 4, hours(0));
    entry(id('5'), id('b'), 8, hours(0));
    data(id('d'), 'pkg2', hours(0));
    assert.match(runStep('Start cold if the restored cache lost outputs its entries name', temp), /1 saved outputs .* missing; starting cold/);
    assert.ok(!existsSync(root));
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
