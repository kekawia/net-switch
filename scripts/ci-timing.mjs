#!/usr/bin/env node
// How long a push waited for its checks, read from GitHub's run data.
//
//   node scripts/ci-timing.mjs <pull request number | full commit SHA>... [--steps N] [--event E]
//
// For each commit: push to last finished check, runner-minutes, time spent
// queued, the slowest jobs, and with --steps the slow steps of the N slowest
// jobs. A pull request number reads its head commit and its pull_request runs;
// a SHA reads push and pull_request runs unless --event says otherwise.
// Needs an authenticated gh. About one API request per workflow run.
import { execFileSync } from 'node:child_process';

const args = process.argv.slice(2);
const targets = [];
let steps = 0;
let event = null;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--steps') steps = Number(args[++i]);
  else if (args[i] === '--event') event = args[++i];
  else targets.push(args[i]);
}
if (!targets.length || !Number.isInteger(steps) || steps < 0) {
  console.error('usage: node scripts/ci-timing.mjs <pr number | full sha>... [--steps N] [--event pull_request|push|schedule]');
  process.exit(2);
}

function gh(...ghArgs) {
  return execFileSync('gh', ghArgs, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
}
function lines(text) {
  return text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
}
const minutes = (ms) => (ms / 60000).toFixed(1).padStart(5);
const time = (value) => (value ? Date.parse(value) : null);

for (const target of targets) {
  let sha = target;
  let wanted = event ? [event] : ['push', 'pull_request'];
  if (/^\d{1,7}$/.test(target)) {
    sha = gh('pr', 'view', target, '--json', 'headRefOid', '--jq', '.headRefOid').trim();
    if (!event) wanted = ['pull_request'];
  } else if (!/^[0-9a-f]{40}$/.test(target)) {
    // gh's head_sha filter silently matches nothing for a short SHA.
    console.error(`${target}: give a pull request number or a full 40-character SHA`);
    process.exitCode = 2;
    continue;
  }
  const runs = lines(gh('api', '--paginate', `repos/{owner}/{repo}/actions/runs?head_sha=${sha}&per_page=100`,
    '--jq', '.workflow_runs[] | @json')).filter((run) => wanted.includes(run.event));
  if (!runs.length) {
    console.log(`${sha.slice(0, 10)}: no ${wanted.join(' or ')} runs`);
    continue;
  }
  const now = Date.now();
  const jobs = [];
  for (const run of runs) {
    const runJobs = lines(gh('api', '--paginate', `repos/{owner}/{repo}/actions/runs/${run.id}/jobs?per_page=100`,
      '--jq', '.jobs[] | @json'));
    for (const job of runJobs) {
      if (job.conclusion === 'skipped' || !job.started_at) continue;
      const started = time(job.started_at);
      const completed = time(job.completed_at);
      jobs.push({
        name: `${run.name} / ${job.name}`,
        workflow: run.name,
        conclusion: job.conclusion ?? job.status,
        created: time(job.created_at) ?? time(run.created_at),
        started,
        completed: completed ?? now,
        running: !completed,
        steps: job.steps ?? [],
      });
    }
  }
  const pushed = Math.min(...runs.map((run) => time(run.created_at)));
  const finished = Math.max(...jobs.map((job) => job.completed));
  for (const job of jobs) {
    job.run = job.completed - job.started;
    job.queue = Math.max(0, job.started - job.created);
  }
  const runner = jobs.reduce((sum, job) => sum + job.run, 0);
  const queued = jobs.reduce((sum, job) => sum + job.queue, 0);
  const failed = jobs.filter((job) => !job.running && job.conclusion !== 'success');
  const running = jobs.filter((job) => job.running);
  const state = running.length ? `${running.length} still running` : failed.length ? `${failed.length} not green: ${failed.map((job) => `${job.name} (${job.conclusion})`).join(', ')}` : 'all green';
  const longestWait = jobs.reduce((worst, job) => (job.queue > worst.queue ? job : worst), jobs[0]);

  console.log(`\n${sha.slice(0, 10)} (${[...new Set(runs.map((run) => run.event))].join(', ')}): ${runs.length} workflows, ${jobs.length} jobs ran`);
  console.log(`  push to last check: ${minutes(finished - pushed).trim()} min, ${state}`);
  console.log(`  runner time:        ${minutes(runner).trim()} min`);
  console.log(`  queued:             ${minutes(queued).trim()} min in all, longest ${minutes(longestWait.queue).trim()} min (${longestWait.name})`);
  console.log('  per workflow (finished after push, runner-minutes):');
  for (const workflow of [...new Set(jobs.map((job) => job.workflow))]) {
    const own = jobs.filter((job) => job.workflow === workflow);
    console.log(`    ${minutes(Math.max(...own.map((job) => job.completed)) - pushed)} ${minutes(own.reduce((sum, job) => sum + job.run, 0))}  ${workflow}`);
  }
  console.log('  slowest jobs (finished after push, ran, queued):');
  const slowest = [...jobs].sort((a, b) => b.completed - a.completed).slice(0, Math.max(5, steps));
  for (const job of slowest.slice(0, 5)) {
    console.log(`    ${minutes(job.completed - pushed)} ${minutes(job.run)} ${minutes(job.queue)}  ${job.name}${job.running ? ' (running)' : ''}`);
  }
  for (const job of [...jobs].sort((a, b) => b.run - a.run).slice(0, steps)) {
    console.log(`  steps of ${job.name} (${minutes(job.run).trim()} min):`);
    for (const step of job.steps) {
      const took = (time(step.completed_at) ?? now) - (time(step.started_at) ?? now);
      if (took >= 15000) console.log(`    ${minutes(took)}  ${step.name}`);
    }
  }
}
