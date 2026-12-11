import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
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
