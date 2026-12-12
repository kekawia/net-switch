import assert from 'node:assert/strict';
import { test } from 'node:test';
import { declarationProblems, driftProblems } from './drift.mjs';
import { buildLine, constraintHolds, nameHolds } from './golist.mjs';
import { HOLE, Reader, locate, sites } from './readers.mjs';
import { repoView } from './repo.mjs';

// See drift.mjs. These tests run the guard on the real tree, before the
// classifier decides which jobs a pull request needs. The guard's self-tests,
// mutations of the map, the workflows and the source that must each fail, are
// in self/drift-mutations.test.mjs and run in their own job.

const current = driftProblems();

test('every file a gated job reads selects that job when it changes', () => {
  assert.deepEqual(current.problems, []);
});

test('the reader graph reaches the known cross-area reads', () => {
  // Guards against a parsing change that silently finds nothing.
  const { groupsAt } = current;
  assert.ok(current.reach.size > 300, `only ${current.reach.size} files reached`);
  assert.ok(groupsAt('test/traces.test.mjs').includes('node'));
  assert.ok(groupsAt('internal/control/http.go').includes('node'), 'test/traces.test.mjs reads http.go');
  assert.ok(groupsAt('tests/windows/launch.mjs').includes('node'));
  assert.ok(groupsAt('tests/windows/launch.mjs').includes('control'));
  assert.ok(groupsAt('tests/windows/testisp/harness.mjs').includes('testisp'));
  assert.deepEqual(groupsAt('lib/engine.mjs'), ['node'], 'only frozen node tests reach lib/engine.mjs');
  assert.deepEqual(groupsAt('lib/server-factory.mjs'), ['node'], 'only frozen node tests reach lib/server-factory.mjs');
  assert.deepEqual(groupsAt('server.mjs'), ['node'], 'only frozen node tests reach server.mjs');
  assert.ok(groupsAt('tests/linux/suite/snap-inputs.json').includes('acceptance'), 'go:embed and the workflow');
  assert.ok(groupsAt('lib/lines.mjs').includes('go_linux'), 'the differential oracle runs on Linux');
  assert.ok(!groupsAt('lib/lines.mjs').includes('go_windows'), 'its step is Linux-only');
  // Computed paths the evaluator places: a template under internal/, a
  // URL joined onto a folder URL, and a computed name under the reader.
  assert.ok(groupsAt('internal/apps/node-tests.json').includes('node'), 'pure-port-fixtures.test.mjs reads internal/${name}/node-tests.json');
  assert.ok(groupsAt('tests/oracle/fixtures/combining.trace.json').includes('node'), 'traces.test.mjs reads new URL(name, dir)');
});

test('Go files are reached from the go commands, not from the map', () => {
  const { groupsAt, reach } = current;
  // go1-windows vets, tests and builds ./tests/... on Windows.
  assert.ok(groupsAt('tests/linux/wire/wire.go').includes('go_windows'), 'portable tests/linux Go builds on Windows');
  assert.ok(!groupsAt('tests/linux/cmd/nsaccept/main_linux.go').includes('go_windows'), 'a _linux file never builds on Windows');
  assert.ok(groupsAt('tests/linux/cmd/nsaccept/main_other.go').includes('go_windows'), '//go:build !linux builds on Windows');
  assert.ok(!groupsAt('tests/linux/cmd/nsaccept/main_other.go').includes('acceptance'), 'nor on the Linux acceptance runners');
  assert.ok(!groupsAt('tests/linux/app/app.go').includes('go_windows'), '//go:build linux');
  // Imports: the TestISP job builds ./tests/windows/testisp only.
  const testispOnly = [...reach].filter(([file, keys]) => file.startsWith('internal/') && [...keys.keys()].some(key => key.startsWith('testisp ')));
  assert.ok(testispOnly.length > 0, 'TestISP reaches internal packages through imports');
  assert.ok(groupsAt('internal/wintun/ring_windows.go').includes('go_windows'));
  assert.ok(!groupsAt('internal/wintun/ring_windows.go').includes('go_linux'));
  // The Go control build imports the root package, which embeds the UI.
  assert.ok(groupsAt('assets.go').includes('control'));
  assert.ok(groupsAt('ui/app.js').includes('control'), 'assets.go embeds ui/app.js');
  // The QUIC fixture is its own module, reached by -C and working-directory.
  assert.ok(groupsAt('tests/quicfixture/serve.go').includes('go_windows'));
  assert.ok(groupsAt('tests/quicfixture/serve.go').includes('acceptance'));
  // The helper module, from the Linux job's working directory.
  assert.ok(groupsAt('helper/main_linux_test.go').includes('helper'));
  assert.ok(!groupsAt('helper/main_windows.go').includes('helper'), 'the helper job runs on Linux');
});

test('every Go file outside generated trees that builds on Windows or Linux is compiled by some gated job', () => {
  // A go command the guard stopped parsing would otherwise reach nothing.
  const repo = repoView();
  const builds = file => ['windows', 'linux'].some(goos => nameHolds(file.split('/').at(-1), goos) && ((line => line === null || constraintHolds(line, goos))(buildLine(repo.read(file)))));
  const missing = repo.tracked.filter(file => file.endsWith('.go') && !/^(?:vendor|third_party|dist)\//.test(file) && builds(file) && !current.reach.has(file));
  assert.deepEqual(missing, []);
  // bind_other.go is //go:build !linux && !windows: no runner builds it.
  assert.ok(!current.reach.has('tests/quicfixture/bind_other.go'));
});

test('the go commands the oracle checks come from the workflows', () => {
  // golist-check.mjs runs go list for exactly these; a parsing change that
  // loses one would shrink what the oracle compares.
  const settings = new Set(current.go.map(command => [command.os, command.runner, command.dir || '.', command.tags.join(','), command.race ? 'race' : ''].filter(Boolean).join(' ')));
  const has = pattern => [...settings].some(setting => pattern.test(setting));
  assert.ok(has(/^Linux ubuntu-24\.04-arm \.$/), 'go1-linux on ARM64');
  assert.ok(has(/^Windows windows-latest \. race$/), 'race builds on Windows x64');
  assert.ok(!has(/^Windows windows-11-arm \. race$/), 'not on Windows ARM64');
  assert.ok(has(/^Linux ubuntu-24\.04 helper$/), 'the helper module from its working directory');
  assert.ok(has(/^Linux ubuntu-26\.04 tests\/quicfixture$/), 'the QUIC fixture on every acceptance runner');
  assert.ok(current.go.some(command => command.group === 'control' && command.patterns.includes('./cmd/netswitch')));
  for (const source of ['./cmd/netswitch', './cmd/netswitch-engine', './cmd/netswitch-worker', './cmd/netswitch-desktop', './cmd/netswitchctl']) {
    assert.ok(current.go.some(command => command.group === 'control' && command.tags.includes('lifecycle_test') && command.patterns.includes(source)), `installed candidate ${source} is compiled explicitly`);
  }
  assert.ok(current.go.some(command => command.group === 'control' && command.tests && command.patterns.includes('./tests/lifecycle')), 'installed assertions are compiled by Control CI');
});

test('every declared reader on the real tree has a reason, a call site and what it reads', () => {
  assert.deepEqual(declarationProblems(repoView()), []);
});

test('the evaluator places the path forms it accepts', () => {
  const repo = repoView();
  const at = (file, text, lang) => {
    const reader = new Reader(repo, file, { text, lang });
    return sites(reader).map(site => ({ key: site.key, where: site.values.map(item => locate(repo, item, reader)) }));
  };
  // The one read, list or run site in the snippet.
  const only = (file, text, lang) => {
    const found = at(file, text, lang).filter(site => !/^(?:new URL|path\.join|filepath\.Join|\(Join-Path)/.test(site.key));
    assert.equal(found.length, 1, JSON.stringify(found));
    return found[0].where;
  };
  // Literal, through a variable, a URL and a template.
  assert.deepEqual(only('test/x.test.mjs', "import { readFile } from 'node:fs/promises';\nconst p = new URL('../package.json', import.meta.url);\nawait readFile(p);\n")[0].files, ['package.json']);
  assert.ok(only('test/x.test.mjs', "import { readFile } from 'node:fs/promises';\nconst f = n => readFile(new URL(`../internal/${n}/node-tests.json`, import.meta.url));\n")[0].files.includes('internal/apps/node-tests.json'));
  // Temporary folders are outside the repository.
  assert.ok(only('test/x.test.mjs', "import { readFile, mkdtemp } from 'node:fs/promises';\nimport os from 'node:os';\nconst dir = await mkdtemp(os.tmpdir());\nawait readFile(dir);\n")[0].outside);
  assert.ok(only('internal/wintun/x_test.go', 'package wintun\nfunc T(t *testing.T) {\n\tdir := t.TempDir()\n\tos.ReadFile(filepath.Join(dir, "x"))\n}\n', 'go')[0].outside);
  // A loop over a literal list, in PowerShell, sees only its own binding.
  const loop = at('scripts/x.ps1', "$repoRoot = Join-Path $PSScriptRoot '..'\nforeach ($name in @('package.json', 'LICENSE')) { Test-Path (Join-Path $repoRoot $name) }\nforeach ($f in $files) { $name = $f.Name }\n", 'ps');
  assert.deepEqual(loop.find(site => site.key.startsWith('Test-Path')).where.flatMap(where => where.files), ['package.json', 'LICENSE']);
  // A computed name under the reader's folder: everything below it.
  const below = only('tests/windows/x.mjs', "import { readFile } from 'node:fs/promises';\nimport path from 'node:path';\nconst here = import.meta.dirname;\nexport const read = name => readFile(path.join(here, 'testisp', name));\n")[0];
  assert.ok(below.pattern && below.files.includes('tests/windows/testisp/harness.mjs'), JSON.stringify(below));
  assert.equal(HOLE, '\0');
});
