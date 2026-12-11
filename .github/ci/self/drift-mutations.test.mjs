import assert from 'node:assert/strict';
import { test } from 'node:test';
import { areaFor, areas } from '../changes.mjs';
import { declarationProblems, declared, driftProblems } from '../drift.mjs';
import { repoView } from '../repo.mjs';

// The drift guard's self-tests: in-memory mutations of the map, the workflows
// and the source, each of which must fail. Each one scans the whole tree
// again, about 40 scans in all, so they run in their own CI job beside the
// others instead of holding back the classifier that every job waits for.
// The real tree's own checks stay in ../drift.test.mjs, which the classifier
// runs before it decides anything.

const current = driftProblems();

const fails = (options, pattern) => {
  const { problems } = driftProblems(options);
  assert.ok(problems.some(problem => pattern.test(problem)), `${pattern} not in:\n${problems.join('\n')}`);
};
const mapped = (path, area) => (file, tracked) => file === path ? area : areaFor(file, tracked);
const without = (area, group) => name => [...new Set(name.split('+').flatMap(part => part === area ? areas[part].filter(item => item !== group) : areas[part]))];
const edit = (path, change) => ({ [path]: change(repoView().read(path)) });

test('a map that misses a reader fails the drift check', () => {
  // The exception this guard replaced: Node reads this Go source.
  fails({ areaOf: mapped('internal/control/http.go', 'go_shared') }, /^internal\/control\/http\.go .* node job/);
  fails({ areaOf: mapped('tests/windows/launch.mjs', 'tests_linux') }, /^tests\/windows\/launch\.mjs .* (node|control) job/);
  fails({ groupsOf: without('tests_linux', 'acceptance') }, /^tests\/linux\/suite\/snap-inputs\.json .* acceptance job/);
  // docs/ looks like documentation, but the installer check verifies it.
  fails({ areaOf: (file, tracked) => file.startsWith('docs/') ? 'docs' : areaFor(file, tracked) }, /^docs\/user-guide\.md \(area docs\) is read by (?:ci\.yml installer|scripts\/build-windows-installer\.ps1), which a installer job/);
  // Fixtures beside Go code that a Node test reads.
  fails({ areaOf: mapped('internal/apps/node-tests.json', 'go_shared') }, /^internal\/apps\/node-tests\.json \(area go_shared\) is read by test\/pure-port-fixtures\.test\.mjs, which a node job/);
});

test('a map that misses a Go build fails, whatever the map says about Go', () => {
  // Round 2's guard seeded Go from this map, so this passed with zero errors.
  fails({ groupsOf: without('tests_linux', 'go_windows') }, /^tests\/linux\/wire\/wire\.go \(area tests_linux\) .*go1-windows.* go_windows job/);
  // Reached only through imports from ./tests/windows/testisp.
  fails({ groupsOf: without('go_shared', 'testisp') }, /^internal\/\S+\.go \(area go_shared\) .*ci\.yml testisp.* imports .* testisp job/);
  // A Windows-only file in the Wintun package, from Go 1.0's go vet and go test.
  fails({ groupsOf: without('go_windows', 'go_windows') }, /^internal\/wintun\/\S+_windows\.go .* go_windows job/);
  // A file that only a build tag keeps on Windows.
  fails({ areaOf: mapped('tests/linux/cmd/nsaccept/main_other.go', 'go_linux') }, /main_other\.go \(area go_linux\) .* go_windows job/);
});

test('embeds are expanded the way Go does, and fail when they match nothing', () => {
  const ring = 'internal/wintun/ring_windows.go';
  const embed = line => edit(ring, text => text.replace(/^package wintun$/m, `package wintun\n\nimport _ "embed"\n\n${line}\nvar embedded string`));
  // Round 3's case: //go:embed *.md matches the package's README.md. The
  // locality rule now makes that README Wintun's input, so the real map
  // passes; a map that calls it documentation still fails.
  assert.deepEqual(driftProblems({ overrides: embed('//go:embed *.md') }).problems, []);
  fails({ overrides: embed('//go:embed *.md'), areaOf: mapped('internal/wintun/README.md', 'docs') }, /^internal\/wintun\/README\.md \(area docs\) is read by internal\/wintun\/ring_windows\.go, which a go_windows job runs/);
  // A glob that matches nothing fails, as it does in Go.
  fails({ overrides: embed('//go:embed *.txt') }, /ring_windows\.go: \/\/go:embed \*\.txt: no matching files found/);
  // A directory: its files, but not hidden or underscore ones without all:.
  const tree = { 'internal/wintun/guide/a.md': 'x', 'internal/wintun/guide/_b.md': 'x', 'internal/wintun/guide/.c.md': 'x' };
  const asDocs = (file, tracked) => file.startsWith('internal/wintun/guide/') ? 'docs' : areaFor(file, tracked);
  // (The TestISP program's "internal/wintun" string reads the whole folder
  // as well, so only what ring_windows.go reads counts here.)
  const embedded = options => driftProblems(options).problems.filter(problem => problem.includes('is read by internal/wintun/ring_windows.go,'));
  const directory = embedded({ overrides: { ...embed('//go:embed guide'), ...tree }, areaOf: asDocs });
  assert.ok(directory.some(problem => /^internal\/wintun\/guide\/a\.md .* go_windows job/.test(problem)), directory.join('\n'));
  assert.ok(!directory.some(problem => /guide\/[_.]/.test(problem)), 'hidden files skipped');
  assert.ok(embedded({ overrides: { ...embed('//go:embed all:guide'), ...tree }, areaOf: asDocs }).some(problem => /^internal\/wintun\/guide\/_b\.md .* go_windows job/.test(problem)));
  fails({ overrides: { ...embed('//go:embed "guide"'), 'internal/wintun/guide/_only.md': 'x' } }, /\/\/go:embed guide: cannot embed directory guide: contains no embeddable files/);
  // Patterns Go rejects.
  fails({ overrides: embed('//go:embed ../README.md') }, /\/\/go:embed \.\.\/README\.md: invalid pattern syntax/);
  fails({ overrides: embed('//go:embed "unterminated') }, /ring_windows\.go: \/\/go:embed: unterminated quote/);
  fails({ overrides: embed('//go:embed [z-a') }, /invalid pattern syntax/);
});

// ---- Computed readers (readers.mjs).

const ringTest = 'internal/wintun/ring_windows_test.go';
const addGoTest = body => edit(ringTest, text => `${text}\n${body}\n`);

test("the reviewer's Go case: a Windows test reads outside its folder through a variable", () => {
  fails({ overrides: addGoTest('func TestReadsTheRootReadme(t *testing.T) {\n\tname := "../../README.md"\n\tif _, err := os.ReadFile(name); err != nil {\n\t\tt.Fatal(err)\n\t}\n}') },
    /^README\.md \(area docs\) is read by internal\/wintun\/ring_windows_test\.go, which a (wintun|go_windows) job runs/);
  // The same name handed to a helper as an argument: the literal counts.
  fails({ overrides: addGoTest('func readNamed(t *testing.T, name string) []byte {\n\tb, _ := os.ReadFile(name)\n\treturn b\n}\n\nfunc TestHelper(t *testing.T) { readNamed(t, "../../README.md") }') },
    /^README\.md \(area docs\) is read by internal\/wintun\/ring_windows_test\.go/);
  // Climbing from a parameter with '..', or past a computed name.
  fails({ overrides: addGoTest('func readUp(dir string) { os.ReadFile(filepath.Join(dir, "..", "..", "README.md")) }') },
    /ring_windows_test\.go:\d+: os\.ReadFile\(filepath\.Join\(dir, "\.\.", "\.\.", "README\.md"\)\): climbs with '\.\.' from a parameter/);
  fails({ overrides: addGoTest('func readSibling(name string) { os.ReadFile(filepath.Join("..", name, "..", "..", "README.md")) }') },
    /climbs above the fixed part of a computed path/);
  // A name read beside the test is the package's own input: allowed, and
  // the file it can reach selects the test's jobs by the locality rule.
  const local = driftProblems({ overrides: { ...addGoTest('func readLocal(name string) { os.ReadFile(filepath.Join("testdata", name)) }'), 'internal/wintun/testdata/frame.bin': 'x' } });
  assert.deepEqual(local.problems, []);
  assert.ok(local.groupsAt('internal/wintun/testdata/frame.bin').includes('go_windows'), 'followed as everything under testdata');
});

test("the reviewer's PowerShell case: Get-ChildItem from the script's parent folder", () => {
  // Go 1.0 / Windows runs this script on every pull request that changes
  // Windows Go code.
  const script = 'scripts/prepare-webview2-tests.ps1';
  fails({ overrides: edit(script, text => `${text}\nGet-ChildItem -Path (Join-Path $PSScriptRoot "..") -Filter *.md -Recurse | Get-Content\n`) },
    /^scripts\/prepare-webview2-tests\.ps1:\d+: Get-ChildItem\(\(Join-Path \$PSScriptRoot "\.\."\)\): lists the whole repository/);
  // One folder lower it is followed: every file under lib/ reaches the Go 1.0
  // jobs, and the map doesn't select them there.
  fails({ overrides: edit(script, text => `${text}\nGet-ChildItem -Path (Join-Path $PSScriptRoot "../lib") -Recurse | Get-Content\n`) },
    /^lib\/tray\.cs \(area frozen\) is read by scripts\/prepare-webview2-tests\.ps1, which a go_windows job runs/);
  // A path from a computed name on the repository root, and from a variable
  // the script never sets.
  fails({ overrides: edit(script, text => `${text}\n$name = $args[0]\nGet-Content (Join-Path $PSScriptRoot "../$name")\n`) }, /prepare-webview2-tests\.ps1:\d+: .*a computed part directly on the repository root/);
  fails({ overrides: edit(script, text => `${text}\nGet-Content $env:REVIEW_INPUT\n`) }, /prepare-webview2-tests\.ps1:\d+: Get-Content\(\$env:REVIEW_INPUT\): reads a path from environment variable REVIEW_INPUT/);
});

test("the reviewer's workflow case: a step runs a computed executable", () => {
  const ci = '.github/workflows/ci.yml';
  const step = '      - name: Run the 1.0 profile against the real Windows engine\n';
  // A renamed step would make every replace below a silent no-op.
  assert.ok(repoView().read(ci).includes(step), `ci.yml has no step ${JSON.stringify(step)}`);
  fails({ overrides: edit(ci, text => text.replace(step, `      - run: '& $env:REVIEW_SCRIPT'\n${step}`)) }, /ci\.yml windows-acceptance: step \d+: computed executable &\(\$env:REVIEW_SCRIPT\)/);
  fails({ overrides: edit(ci, text => text.replace(step, `      - run: '& $script'\n${step}`)) }, /ci\.yml windows-acceptance: step \d+: computed executable &\(\$script\)/);
  // A POSIX shell: the first word of a command.
  fails({ overrides: edit(ci, text => text.replace('      - run: go vet ./...\n', '      - run: \'"$REVIEW" --check\'\n      - run: go vet ./...\n')) }, /ci\.yml linux-helper: computed executable \$REVIEW/);
  // What the job built itself runs fine: linux-acceptance.yml runs
  // "$RUNNER_TEMP/nsaccept", built by go build -o "$RUNNER_TEMP/nsaccept".
  assert.ok(!current.problems.some(problem => /nsaccept/.test(problem)));
  fails({ overrides: edit('.github/workflows/linux-acceptance.yml', text => text.replace('-o "$RUNNER_TEMP/nsaccept"', '-o "$RUNNER_TEMP/other"')) }, /linux-acceptance\.yml linux: computed executable \$RUNNER_TEMP\/nsaccept/);
});

test('other computed reader forms fail unless declared', () => {
  // A module imported by a computed name.
  fails({ overrides: edit('tests/windows/launch.mjs', text => `${text}\nexport const late = name => import(name);\n`) }, /^tests\/windows\/launch\.mjs: computed import import\(name\)/);
  // A script path from a computed name under the repository root.
  fails({ overrides: edit('tests/windows/launch.mjs', text => `${text}\nexport const source = name => readFile(path.join(repoRoot, name), 'utf8');\n`) },
    /^tests\/windows\/launch\.mjs:\d+: readFile\(path\.join\(repoRoot, name\)\): a computed part directly on the repository root/);
  fails({ overrides: edit('tests/windows/launch.mjs', text => `${text}\nexport const fromArgument = () => readFile(process.argv[2], 'utf8');\n`) }, /readFile\(process\.argv\[2\]\): reads a path from argument/);
  // A computed go package, script or test folder in a workflow.
  const ci = '.github/workflows/ci.yml';
  fails({ overrides: edit(ci, text => text.replace('go build -o dist/windows-test/udpreject.exe ./tests/windows/udpreject', 'go build -o dist/windows-test/udpreject.exe $package')) }, /windows-acceptance: computed package argument/);
  fails({ overrides: edit(ci, text => text.replace('node tests/windows/testisp/proof.mjs', 'node $proof')) }, /ci\.yml testisp: node script \$proof is computed/);
  fails({ overrides: edit(ci, text => text.replace('node tests/windows/testisp/proof.mjs', 'node tests/windows/testisp/missing.mjs')) }, /node script tests\/windows\/testisp\/missing\.mjs .* is not a tracked file/);
  fails({ overrides: edit(ci, text => text.replace('go test ./tests/windows/testisp', 'go test ./tests/windows/nothing')) }, /no Go files in tests\/windows\/nothing/);
  fails({ overrides: edit(ci, text => text.replace('go vet ./internal/...', 'go vet -unknownflag ./internal/...')) }, /unknown go vet flag -unknownflag/);
});

test('declarations need a reason, a call site and what they read, and match per call site', () => {
  const repo = repoView();
  assert.deepEqual(declarationProblems(repo), []);
  const entry = declared.find(item => item.from === 'test/windows-acceptance.test.mjs' && item.call === 'import(${JSON.stringify(sharedURL)})');
  const change = (patch, pattern) => {
    const saved = { ...entry };
    Object.assign(entry, patch);
    try {
      assert.ok(declarationProblems(repo).some(problem => pattern.test(problem)), pattern);
      fails({}, pattern);
    } finally {
      for (const key of Object.keys(entry)) delete entry[key];
      Object.assign(entry, saved);
    }
  };
  change({ why: '' }, /declared reader test\/windows-acceptance\.test\.mjs import\(\$\{JSON\.stringify\(sharedURL\)\}\): no reason given/);
  change({ why: '   ' }, /no reason given/);
  change({ reads: [] }, /needs either the repository paths it reads or where outside the repository it points, not neither/);
  change({ outside: 'somewhere' }, /not both/);
  change({ reads: ['lib/missing.mjs'] }, /lib\/missing\.mjs is not a tracked file or folder/);
  change({ from: 'scripts/missing.ps1' }, /scripts\/missing\.ps1 is not a tracked file/);
  // A declaration that no longer matches its call site is stale, and the
  // site it used to cover fails again.
  fails({ overrides: edit('test/windows-acceptance.test.mjs', text => text.replaceAll('import(${JSON.stringify(sharedURL)})', 'import(${JSON.stringify(otherURL)})')) }, /stale declared reader in test\/windows-acceptance\.test\.mjs: import\(\$\{JSON\.stringify\(sharedURL\)\}\) matches 0 call sites/);
  fails({ overrides: edit('test/windows-acceptance.test.mjs', text => text.replaceAll('import(${JSON.stringify(sharedURL)})', 'import(${JSON.stringify(otherURL)})')) }, /computed import import\(\$\{JSON\.stringify\(otherURL\)\}\)/);
  // A third site with the same call is not covered by the two-site entry.
  fails({ overrides: edit('test/windows-acceptance.test.mjs', text => `${text}\nconst extra = () => import(\${JSON.stringify(sharedURL)});\n`) },
    /miscounted declared reader in test\/windows-acceptance\.test\.mjs: import\(\$\{JSON\.stringify\(sharedURL\)\}\) matches 3 call sites, declared 2/);
  // Another computed import on the declared line is its own call site.
  fails({ overrides: edit('test/windows-acceptance.test.mjs', text => `${text}\nconst extra = () => import(process.env.OTHER);\n`) }, /computed import import\(process\.env\.OTHER\)/);
});

test('folder, working-directory and -C forms are followed', () => {
  const ci = '.github/workflows/ci.yml';
  const only = (options, pattern, everything) => {
    const { problems } = driftProblems(options);
    assert.ok(problems.length > 0 && problems.every(problem => pattern.test(problem)), `${pattern}:\n${problems.join('\n')}`);
    if (everything) assert.deepEqual(everything.filter(file => !problems.some(problem => problem.startsWith(`${file} `))), []);
  };
  // node --test on a folder runs the scripts in it (and what they import),
  // not the Go files beside them.
  const folder = driftProblems({ overrides: edit(ci, text => text.replace('node tests/windows/testisp/proof.mjs', 'node --test tests/oracle')) }).problems;
  assert.ok(folder.some(problem => /^lib\/engine\.mjs \(area frozen\) is read by tests\/oracle\/harness\.mjs,/.test(problem)), folder.join('\n'));
  fails({ overrides: edit(ci, text => text.replace('node tests/windows/testisp/proof.mjs', 'node --test tests/linux/wire')) }, /node test argument tests\/linux\/wire has no scripts under it/);
  // The helper job's "go vet ./..." runs in its working directory. Moved to a
  // shared Go package, it reaches that package's tree and nothing else.
  const packet = repoView().tracked.filter(file => /^internal\/engine\/packet\/[^/]+\.go$/.test(file) && !/_windows/.test(file));
  only({ overrides: edit(ci, text => text.replace('        working-directory: helper\n', '        working-directory: internal/engine/packet\n')) },
    /^internal\/engine\/packet\/\S+ \(area go_shared\) is read by ci\.yml linux-helper: go (vet|test|build) \.\/\.\.\. .* helper job/, packet);
  // go -C changes the directory too, relative to the working directory.
  only({ overrides: edit(ci, text => text.replace('      - run: go vet ./...\n', '      - run: go -C ../internal/engine/packet vet ./...\n')) },
    /^internal\/engine\/packet\/\S+ \(area go_shared\) is read by ci\.yml linux-helper: go -C \.\.\/internal\/engine\/packet vet \.\/\.\.\. .* helper job/, packet);
});
