import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { evaluate, readWorkflow } from './workflows.mjs';

const workflowText = readFileSync(new URL('../workflows/ci.yml', import.meta.url), 'utf8');
const normal = readWorkflow(workflowText).jobs.get('wintun');
const manifest = JSON.parse(readFileSync(new URL('../../scripts/wintun-integrity-sequence.json', import.meta.url), 'utf8'));
const phases = manifest.filter(phase => !['capture-proof','proof'].includes(phase.name));
const runner = fileURLToPath(new URL('../../scripts/test-wintun-integrity.ps1', import.meta.url));
const pwsh = process.platform === 'win32' ? 'pwsh.exe' : 'pwsh';
const pwshTimeoutMs = 60000;

test('the integrity check and manual investigations share a noncancelling queue; PR runs keep their own policy', () => {
  const integrity=readFileSync(new URL('../workflows/wintun-integrity.yml', import.meta.url),'utf8');
  const block=workflowText.split('\nconcurrency:\n')[1].split('\njobs:')[0];
  const expr=key=>new RegExp(`  ${key}: \\$\\{\\{ (.*) \\}\\}`).exec(block)[1];
  const ctx={github:{event_name:'workflow_dispatch',ref:'refs/heads/proof',run_id:123},inputs:{wintun_integrity:true},functions:{format:(s,...args)=>s.replace(/\{(\d+)\}/g,(_,i)=>args[Number(i)])}};
  assert.equal(evaluate(expr('group'),ctx),'wintun-integrity-hunts');
  assert.equal(evaluate(expr('queue'),ctx),'max');
  assert.equal(evaluate(expr('cancel-in-progress'),ctx),false);
  assert.match(integrity,/group: wintun-integrity-hunts\s+queue: max\s+cancel-in-progress: false/);
  ctx.github.event_name='pull_request';
  assert.equal(evaluate(expr('queue'),ctx),'single');
  assert.equal(evaluate(expr('cancel-in-progress'),ctx),true);
  assert.equal(evaluate(expr('group'),ctx),'ci-pr-refs/heads/proof');
  ctx.github.event_name='workflow_dispatch';ctx.inputs.wintun_integrity=false;
  assert.equal(evaluate(expr('group'),ctx),'ci-run-123');
  assert.equal(evaluate(expr('queue'),ctx),'single');
  // Merges to main wait for each other instead of running side by side; none
  // is replaced or cancelled, so every main commit is tested.
  ctx.github.event_name='push';ctx.inputs={};
  assert.equal(evaluate(expr('group'),ctx),'ci-main');
  assert.equal(evaluate(expr('queue'),ctx),'max');
  assert.equal(evaluate(expr('cancel-in-progress'),ctx),false);
  ctx.github.event_name='schedule';
  assert.equal(evaluate(expr('group'),ctx),'ci-run-123');
  assert.equal(evaluate(expr('queue'),ctx),'single');
  assert.match(integrity,/if: github\.repository_id == '1418987447'/);
  assert.doesNotMatch(integrity,/github\.repository ==/);
});

test('investigations leave time to report incomplete and scripts run in normal PR CI',()=>{
  const job=readWorkflow(workflowText).jobs.get('wintun-integrity');
  assert.match(workflowText.split('  wintun-integrity:\n')[1].split('\n  wintun:')[0],/timeout-minutes: 75/);
  assert.match(job.steps[0].run,/AddMinutes\(65\)/);
  const changes=readWorkflow(workflowText).jobs.get('changes');
  assert.ok(changes.steps.some(s=>s.run?.includes('node --test .github/ci/*.test.mjs')));
  // No platform skip: Ubuntu's pwsh actually runs the read-only plan cases.
  assert.equal(pwsh,process.platform==='win32'?'pwsh.exe':'pwsh');
});

test('the integrity check uses the qualified sequence with one shared cap and no ordinary CI jobs', () => {
  const text = readFileSync(new URL('../workflows/wintun-integrity.yml', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const integrity = readWorkflow(text);
  // The matrix, and the one job that reads its verdicts.
  assert.deepEqual([...integrity.jobs.keys()], ['wintun-integrity', 'verdict']);
  assert.match(text, /  verdict:\n(?:    #.*\n)*    needs: wintun-integrity\n    if: \$\{\{ always\(\) && !inputs\.rejection_capture /);
  // Only a merge that changes what it tests starts it, or a person.
  const triggers = text.split('\non:\n')[1].split('\npermissions:')[0];
  assert.deepEqual([...triggers.matchAll(/^ {2}(\w+):/gm)].map(match => match[1]), ['push', 'workflow_dispatch']);
  assert.match(triggers, /^ {2}push:\n {4}branches: \[main\]\n {4}paths:\n/);
  assert.deepEqual([...triggers.matchAll(/^ {6}- '(.*)'$/gm)].map(match => match[1]),
    ['internal/wintun/**', '!internal/wintun/README.md', 'scripts/*wintun*', 'packaging/versions.json', '.github/workflows/wintun-integrity.yml']);
  assert.match(text, /max-parallel: \$\{\{ inputs.rejection_capture && 2 \|\| 10 \}\}/);
  const matrix={};
  for (const field of ['scenario','runner','shard']) {
    const expression=new RegExp(`        ${field}: \\$\\{\\{ (.*) \\}\\}`).exec(text)[1];
    matrix[field]=[false,true].map(rejection_capture=>evaluate(expression,{inputs:{rejection_capture},functions:{fromJSON:JSON.parse}}));
  }
  assert.deepEqual(matrix.scenario,[['isolated','full'],['full']]);
  assert.deepEqual(matrix.runner,[['windows-latest','windows-11-arm'],['windows-11-arm']]);
  assert.deepEqual(matrix.shard,[Array.from({length:18},(_,i)=>i+1),[1,2]]);
  assert.match(text,/go test -tags=wintun_integrity -c/);
  assert.match(text, /INTEGRITY_REPEATS: '2'/);
  assert.match(text, /NETSWITCH_WINTUN_INTEGRITY_BOUNDARY: rotate/);
  assert.deepEqual(integrity.jobs.get('wintun-integrity').steps, readWorkflow(workflowText).jobs.get('wintun-integrity').steps);
  for (const job of integrity.jobs.values()) assertOneUploadRetry(job);
  assert.equal(text.match(/continue-on-error/g).length, 1, "a job's verdict, nothing else");
});

// The artifact client gives up at once on a network error such as ETIMEDOUT
// (actions/upload-artifact#569), so an upload may be tried twice. Nothing else
// continues on error and the second try never does: a failure that lasts stays
// visible, never becomes fake green.
function assertOneUploadRetry(job) {
  const withKeys = step => Object.fromEntries((step.keys.with?.lines ?? []).map(line => {
    const [, key, value] = /^\s+([\w-]+):\s*(.*)$/.exec(line);
    return [key, value.replace(/\s+#.*$/, '')];
  }));
  for (const [index, step] of job.steps.entries()) {
    if (!step.keys['continue-on-error']) continue;
    const name = `${job.id}: ${step.keys.name?.inline}`;
    assert.match(step.keys.uses?.inline ?? '', /^actions\/upload-artifact@[0-9a-f]{40}$/, `${name} is not an artifact upload, so it may not continue on error`);
    assert.equal(step.if, 'always()', name);
    const retry = job.steps.slice(index + 1).find(later => later.keys.uses && later.if === `always() && steps.${step.keys.id?.inline}.outcome == 'failure'`);
    assert.ok(retry, `${name} has a second try`);
    assert.equal(retry.keys['continue-on-error'], undefined, `${name}: the second try's failure fails the job`);
    assert.equal(retry.keys.uses.inline, step.keys.uses.inline);
    const {overwrite, ...same} = withKeys(retry);
    assert.equal(overwrite, 'true', `${name}: the second try replaces a half-made artifact`);
    assert.deepEqual(same, withKeys(step), `${name}: the second try uploads the same thing`);
  }
}

function assertParity(plan) {
  for (const phase of plan) {
    // Start-Process's argument joining is safe only while these manifest
    // arguments have no whitespace. Fail before dispatch if that changes.
    assert.ok(phase.args.every(arg => !/\s/.test(arg)), phase.name);
    assert.ok(phase.timeoutSeconds > 0 && phase.timeoutSeconds <= 1200);
  }
  const expected = normal.steps.flatMap(step => {
    const selectors = [...(step.run ?? '').matchAll(/'-test.run=([^']+)'/g)].map(match => match[1]);
    // The normal profile step invokes this selector twice in its mode loop.
    return step.run?.includes("foreach ($mode in @('dll', 'ours'))") ? selectors.concat(selectors) : selectors;
  });
  const actual = plan.filter(phase => phase.kind === 'test').map(phase => {
    assert.equal(phase.args.filter(arg => arg.startsWith('-test.run=')).length, 1);
    return phase.args.find(arg => arg.startsWith('-test.run=')).slice(10);
  });
  assert.deepEqual(actual, expected, 'all normal native test invocations stay in their original order');
  assert.deepEqual(plan.filter(phase => phase.diagnostic).map(phase => phase.name), ['performance-dll', 'performance-inprocess']);
  const fuzz = plan.find(phase => phase.name === 'fuzz');
  assert.equal(fuzz.ci, '0');
  assert.ok(normal.steps.some(step => step.run?.replaceAll("'", '').includes(`go ${fuzz.args.join(' ')}`)));
  for (const mode of ['dll', 'ours']) {
    const pprof = plan.find(phase => phase.name === `pprof-${mode}`);
    assert.ok(normal.steps.some(step => step.run?.replaceAll('$mode', mode).replaceAll('"', '').includes(`go ${pprof.args.join(' ')}`)));
    assert.equal(pprof.requiresSuccess, `profile-${mode}`);
    assert.equal(plan.find(phase => phase.name === `profile-${mode}`).diagnostic, undefined, 'profiling retains its original payload and 24 transfers');
  }
  assert.equal(plan.find(phase => phase.name === 'race-recovery').arch, 'x64');
  assert.equal(plan.find(phase => phase.name === 'profile-ours').requiresSuccess, 'pprof-dll');
  assert.deepEqual(plan.filter(phase => !phase.runAfterFailure).map(phase => phase.name), ['ring-recovery', 'registrar', 'supervisor-containment']);
}

test('full diagnostic preserves the normal Wintun sequence, including its post-performance phases', () => assertParity(phases));

test('the sequence guard rejects omitted or reordered state-producing phases', () => {
  for (const name of ['registrar', 'supervisor-containment']) {
    assert.throws(() => assertParity(phases.filter(phase => phase.name !== name)));
  }
  const reordered = structuredClone(phases);
  [reordered[0], reordered[3]] = [reordered[3], reordered[0]];
  assert.throws(() => assertParity(reordered));
});

test('one matrix caps both architectures together at 10 and defaults to a small proof', () => {
  const expr = /shard: \$\{\{ fromJSON\((.*)\) \}\}/.exec(workflowText)?.[1];
  assert.ok(expr, 'shard expression');
  for (const count of [1, 2, 5, 10, 20]) {
    const shards = JSON.parse(evaluate(expr, { inputs: { wintun_integrity_shards: String(count) } }));
    assert.deepEqual(shards, Array.from({length:count}, (_, i) => i+1));
  }
  assert.match(workflowText, /wintun-integrity:[\s\S]*?strategy:\s+fail-fast: false\s+max-parallel: 10/);
  assert.deepEqual([...readWorkflow(workflowText).jobs.keys()].filter(id => id.startsWith('wintun-integrity')), ['wintun-integrity']);
  assert.match(workflowText, /wintun_integrity_scenario:[\s\S]*?default: proof/);
  assert.match(workflowText, /wintun_integrity_shards:[\s\S]*?default: '2'/);
  const runnerExpression = /runner: \$\{\{ fromJSON\((.*inputs.wintun_integrity_arch.*)\) \}\}/.exec(workflowText)?.[1];
  assert.deepEqual(JSON.parse(evaluate(runnerExpression, {inputs:{wintun_integrity_arch:'both'}})), ['windows-latest', 'windows-11-arm']);
});

test('hunt combines both scenarios and architectures under the single cap, interleaved by shard', () => {
  const matrix = workflowText.split('  wintun-integrity:\n')[1].split('\n  wintun:')[0];
  const inputs = {wintun_integrity_scenario:'hunt', wintun_integrity_arch:'both', wintun_integrity_shards:'20'};
  const dimension = name => {
    const expression = new RegExp(`${name}: \\$\\{\\{ fromJSON\\((.*)\\) \\}\\}`).exec(matrix)?.[1];
    assert.ok(expression, name);
    return JSON.parse(evaluate(expression, {inputs}));
  };
  const jobs = dimension('shard').flatMap(shard => dimension('scenario').flatMap(scenario => dimension('runner').map(runner => ({shard,scenario,runner}))));
  assert.equal(jobs.length, 80);
  for (const scenario of ['isolated','full']) for (const runner of ['windows-latest','windows-11-arm']) {
    assert.equal(jobs.filter(job => job.scenario === scenario && job.runner === runner).length, 20);
  }
  assert.ok(matrix.indexOf('\n        shard:') < matrix.indexOf('\n        scenario:'));
  assert.ok(matrix.indexOf('\n        scenario:') < matrix.indexOf('\n        runner:'));
  assert.match(matrix, /INTEGRITY_SCENARIO: \$\{\{ matrix\.scenario \}\}/);
  assert.match(matrix, /runner\.arch == 'X64' && matrix\.scenario == 'full'/);
  assert.match(matrix, /always\(\) && matrix\.scenario == 'full'/);
});

test('proof is single-shard and word-boundary expansion needs its own explicit count', () => {
  const integrity = workflowText.split('  wintun-integrity:\n')[1].split('\n  wintun:')[0];
  const shard = /shard: \$\{\{ fromJSON\((.*)\) \}\}/.exec(integrity)?.[1];
  assert.ok(shard);
  for (const count of ['1','2','5','10','20']) {
    assert.deepEqual(JSON.parse(evaluate(shard,{inputs:{wintun_integrity_scenario:'proof',wintun_integrity_shards:count}})),[1]);
  }
  for (const count of [undefined,'','invalid']) {
    assert.deepEqual(JSON.parse(evaluate(shard,{inputs:{wintun_integrity_scenario:'hunt',wintun_integrity_shards:count}})),[1]);
  }
  const boundary = workflowText.split('  wintun-boundaries:\n')[1].split('\n  wintun-payload-pilot:')[0];
  const replica = /replica: \$\{\{ fromJSON\((.*)\) \}\}/.exec(boundary)?.[1];
  assert.ok(replica);
  assert.match(workflowText,/wintun_boundary_shards:[\s\S]*?options: \['1', '2', '5'\]\s+default: '1'/);
  for (const scenario of ['boundaries','boundaries-hunt']) {
    assert.deepEqual(JSON.parse(evaluate(replica,{inputs:{wintun_integrity_scenario:scenario}})),[1]);
  }
  assert.deepEqual(JSON.parse(evaluate(replica,{inputs:{wintun_integrity_scenario:'boundaries',wintun_boundary_shards:'5'}})),[1]);
  assert.deepEqual(JSON.parse(evaluate(replica,{inputs:{wintun_integrity_scenario:'boundaries-hunt',wintun_boundary_shards:'5'}})),[1,2,3,4,5]);
  assert.match(boundary,/max-parallel: 10/);
});

test('rotation selects only qualified single boundaries and leaves explicit selections unchanged', () => {
  for (const [shard, expected, requested = 'rotate'] of [[1,'receive'],[6,'host'],[7,'receive'],[20,'ingress'],[20,'output','output']]) {
    const plan = JSON.parse(execFileSync(pwsh, ['-NoProfile','-File',runner,'-PlanOnly','-Scenario','isolated'], {
      encoding:'utf8',windowsHide:true,timeout:pwshTimeoutMs,
      env:{...process.env,GITHUB_ACTIONS:'false',NETSWITCH_WINTUN_CI:'0',NETSWITCH_WINTUN_INTEGRITY:'0',NETSWITCH_WINTUN_INTEGRITY_BOUNDARY:requested,INTEGRITY_SHARD:String(shard)},
    }));
    assert.equal(plan.boundary, expected);
  }
});

for (const arch of ['x64', 'arm64']) {
  for (const scenario of ['proof', 'isolated', 'full']) {
    test(`PowerShell plan is read-only: ${scenario}/${arch}`, () => {
      // No nested test runner, engine binary, network, adapter or fixture.
      const output = execFileSync(pwsh, ['-NoProfile', '-File', runner, '-PlanOnly', '-Scenario', scenario, '-Arch', arch], {
        encoding:'utf8', windowsHide:true, timeout:pwshTimeoutMs,
        env:{...process.env, GITHUB_ACTIONS:'false', NETSWITCH_WINTUN_CI:'0', NETSWITCH_WINTUN_INTEGRITY:'0'},
      });
      const plan = JSON.parse(output);
      assert.equal(plan.calibrationAfterExposure, scenario !== 'proof');
      assert.equal(plan.arch, arch);
      assert.equal(plan.scenario, scenario);
      if (scenario === 'proof') {
        assert.deepEqual(plan.phases.map(phase => phase.name), ['capture-proof','proof']);
        assert.equal(plan.repeats, 1);
      } else if (scenario === 'isolated') {
        assert.equal(plan.focus, 'tcp_8_MBps');
        assert.deepEqual(plan.phases.map(phase => phase.name), ['performance-dll']);
        assert.equal(plan.phases[0].timeoutSeconds, 480);
      } else {
        assert.equal(plan.focus, '', 'all five metrics run on each pair adapter');
        assert.deepEqual(plan.phases.map(phase => phase.name), phases.filter(phase => !phase.arch || phase.arch === arch).map(phase => phase.name));
      }
    });
  }
}
