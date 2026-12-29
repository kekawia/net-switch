import assert from 'node:assert/strict';
import { test } from 'node:test';
import { actions } from '../dev/demo-server.mjs';

const reset = actions['POST /api/demo'];
const state = actions['GET /api/state'];
const hide = actions['POST /api/app-hidden'];
const pickLine = actions['POST /api/app-line'];

test('the running list and Start menu share Edge’s executable, while VALORANT starts closed', async () => {
  const initial = await reset({ many: true });
  assert.equal(initial.apps.length, 30);
  const menu = await actions['GET /api/installed-apps']();
  const edge = initial.apps.find((app) => app.name === 'Microsoft Edge');
  assert.match(edge.path, /msedge\.exe$/);
  assert.equal(menu.find((app) => app.name === edge.name).path, edge.path);
  const game = menu.find((app) => app.name === 'VALORANT');
  assert(!initial.apps.some((app) => app.path === game.path));
  const picked = await pickLine({ path: game.path, line: initial.lines[0].id });
  assert.equal(picked.apps.find((app) => app.path === game.path).line, initial.lines[0].id);
});

test('hidden rates follow the traffic split, a line change and a failed line', async () => {
  const initial = await reset({ many: true });
  const path = initial.apps.find((app) => app.name === 'Microsoft Edge').path;
  const edge = (snapshot) => snapshot.apps.find((app) => app.path === path);
  const phone = initial.lines.find((line) => line.metered);
  const hidden = edge(await hide({ path, hidden: true }));
  assert.equal(hidden.hidden, true);
  assert.equal(hidden.lineUp[phone.id], hidden.rate.up * phone.share);
  assert.equal(hidden.lineDown[phone.id], hidden.rate.down * phone.share);
  assert(hidden.lineUp[phone.id] > 0);
  assert.equal(edge(await state()).hidden, true);
  const pinned = await pickLine({ path, line: phone.id });
  assert.equal(pinned.apps.length, 30);
  assert.equal(edge(pinned).lineUp[phone.id], edge(pinned).rate.up);
  const moved = edge(await actions['POST /api/demo/line']({ index: 3, down: true }));
  assert.equal(moved.lineUp[phone.id], 0);
  assert.equal(moved.lineDown[phone.id], 0);
  assert.equal(moved.lineUp[initial.lines[0].id], moved.rate.up);
  const shown = edge(await hide({ path, hidden: false }));
  assert.equal(shown.line, phone.id);
  assert(!('hidden' in shown));
  assert(!('lineUp' in shown));
});

test('hiding uses the full program path and refuses unknown apps and invalid choices', async () => {
  const { apps } = await reset({ sameName: true });
  const [first, second] = apps.filter((app) => app.name === 'Claude');
  await hide({ path: second.path, hidden: true });
  await assert.rejects(hide({ path: first.path, hidden: 'false' }), { status: 400 });
  await assert.rejects(hide({ path: '', hidden: true }), { status: 400 });
  await assert.rejects(hide({ path: 'C:\\Missing\\Steam.exe', hidden: true }), { status: 400 });
  assert.deepEqual((await state()).apps.filter((app) => app.hidden).map((app) => app.path), [second.path]);
});
