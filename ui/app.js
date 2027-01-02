'use strict';

// Set before anything draws, so the window opens in the theme it closed in.
applyTheme(localStorage.getItem('theme'));

// Inside Net Switch's own window the key arrives in a message from the window
// (netswitch-session) instead of the address.
let webViewFallback = null;
let webViewRefreshSent = false;
let token = readToken();
const RESORT_MS = 3000;
// Line colors, by position: the main line amber, the next cyan, then four more
// hues (styles.css --line-0 to --line-5). A seventh line starts over.
const PALETTE_SIZE = 6;
const KB = 1024;
const MB = 1024 * KB;
const GB = 1024 * MB;
// Up to this many choices per app (Shared and the lines) sit side by side;
// more become a list. A narrow window has room for fewer.
const MAX_KEYS = 4;
const MAX_KEYS_NARROW = 3;
const narrowWindow = matchMedia('(max-width: 640px)');
const compactWindow = matchMedia('(max-width: 480px)');
const systemLight = matchMedia('(prefers-color-scheme: light)');
// Windows' "Animation effects" off: things fade but don't move.
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

// Motion started from here, on one of the page's own curves (styles.css).
// Skipped where nothing animates: Net Switch's own checks of this page run
// it without a browser.
function animateNode(node, keyframes, duration, curve) {
  if (typeof node.animate !== 'function') return null;
  const easing = getComputedStyle(document.documentElement).getPropertyValue(curve).trim() || 'ease';
  return node.animate(keyframes, { duration, easing });
}

function canMove() {
  return !reducedMotion.matches && typeof document.body.animate === 'function';
}

const els = {
  status: document.getElementById('routing-status'),
  modeTag: document.getElementById('mode-tag'),
  toggle: document.getElementById('routing-toggle'),
  page: document.getElementById('page'),
  lines: document.getElementById('lines'),
  appsSection: document.getElementById('apps-section'),
  listSearch: document.getElementById('list-search'),
  filter: document.getElementById('app-filter'),
  clearFilter: document.getElementById('clear-filter'),
  combine: document.getElementById('combine'),
  divider: document.getElementById('toolbar-divider'),
  shares: document.getElementById('shares'),
  notices: document.getElementById('notices'),
  apps: document.getElementById('apps'),
  empty: document.getElementById('empty'),
  listMessage: document.getElementById('list-message'),
  openSettings: document.getElementById('open-settings'),
  addApp: document.getElementById('add-app'),
  dim: document.getElementById('dim'),
  panel: document.getElementById('panel'),
  tip: document.getElementById('tip'),
};

let state = null;
let unreachable = false;
// The server restarted since this window opened, so its key no longer works.
let outdated = false;
let actionError = null;
// Which action the error is about, so a panel can show it under its field.
let failedAction = null;
let busyAction = null;
let order = [];
let lastSortAt = 0;
let pollTimer = null;
// The line an app is being moved to: a line id, or '' for the default.
const pendingLine = new Map();
const rows = new Map();
let filterText = '';
let hiddenOpen = false;
// Line cards by line id, reused from poll to poll.
const cards = new Map();
let addCard = null;
// After Quit only the closed screen is left: nothing polls or redraws any more.
let closed = false;
// The window's first screen just appears; motion answers what changes after it.
let ready = false;

// The side panel: { kind: 'line', id }, { kind: 'proxy-form', id }, { kind: 'settings' }, { kind: 'apps' },
// { kind: 'add-line' } or { kind: 'app', key }, or null.
let panel = null;
// The app whose panel the tray asked for, until it is open.
let wantedApp = null;
// The tray asked for the settings, maybe before the first reading.
let wantSettings = false;
// The switches for the Windows program itself, which it keeps and sends; null in
// a browser and on Linux.
let desktopChoices = null;
// The place being typed in an app's panel: { site, port, line }.
let placeDraft = null;
// The apps in the Start menu, for choosing a line before an app has run:
// null until asked for, then [{ name, path, key?, hasIcon? }].
let installed = null;
let installedError = null;
let loadingInstalled = false;
let appQuery = '';
// The path of the app whose line is being chosen in that list.
let pickedApp = null;
let confirmingRemove = false;
// What's typed in the panel and not saved yet; null while nothing is.
const drafts = { label: null, cap: null, probeTargets: null, limit: null };
let proxyDraft = null;
let proxyTest = null;
let advancedOpen = false;
// Shares being set by hand, by line id, until the server has them.
let shareDraft = null;
let sendingShares = false;
let sharesQueued = false;
let combineParts = null;

// ------------------------------------------------------------ helpers

// The theme saved in Settings: 'dark', 'light', or null to follow Windows.
function applyTheme(choice) {
  const theme = choice === 'dark' || choice === 'light' ? choice : null;
  const root = document.documentElement;
  if (theme) root.dataset.theme = theme;
  else delete root.dataset.theme;
  const light = theme ? theme === 'light' : matchMedia('(prefers-color-scheme: light)').matches;
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', light ? '#f5f6f8' : '#0f1013');
  if (theme) localStorage.setItem('theme', theme);
  else localStorage.removeItem('theme');
  return light ? 'light' : 'dark';
}

// The window paints its frame in the page's theme; it is told each change.
// A theme picked in Settings crossfades into the other; Windows' own switch,
// followed by "Like Windows", has already repainted the page by itself.
let shownTheme = null;
function syncTheme() {
  const choice = state ? (state.settings?.theme ?? null) : localStorage.getItem('theme');
  const picked = choice === 'dark' || choice === 'light' ? choice : null;
  const next = picked ?? (systemLight.matches ? 'light' : 'dark');
  const fade =
    shownTheme !== null &&
    next !== shownTheme &&
    picked !== (document.documentElement.dataset.theme ?? null) &&
    document.visibilityState === 'visible' &&
    typeof document.startViewTransition === 'function';
  if (fade) document.startViewTransition(() => applyTheme(choice));
  else applyTheme(choice);
  if (next === shownTheme) return;
  shownTheme = next;
  window.chrome?.webview?.postMessage(JSON.stringify({ type: 'netswitch-theme', theme: next }));
}

// Inside Net Switch's own window the window hands over the key, and a new one
// when Net Switch restarts.
function initWebViewSession() {
  const wv = window.chrome && window.chrome.webview;
  if (!wv || window.__netswitchWebViewBound) return Boolean(wv);
  window.__netswitchWebViewBound = true;
  wv.addEventListener('message', (event) => {
    let msg = event && event.data;
    if (typeof msg === 'string') {
      try { msg = JSON.parse(msg); } catch { return; }
    }
    // Closing the Windows window keeps its page alive. A new visit starts
    // with the full list, but minimizing and restoring keeps the search.
    if (msg?.type === 'netswitch-reopened') {
      pointerInList = false;
      heldHides.clear();
      if (state && els.filter.value) {
        els.filter.value = '';
        filterApps();
      }
      return;
    }
    if (msg?.type === 'netswitch-choices' && msg.choices) {
      desktopChoices = msg.choices;
      if (state) render();
      return;
    }
    if (msg?.type === 'netswitch-open-settings') {
      wantSettings = true;
      openWantedSettings();
      return;
    }
    if (msg?.type === 'netswitch-focus-app') {
      wantedApp = msg.path;
      openWantedApp();
      return;
    }
    if (!msg || msg.type !== 'netswitch-session' || typeof msg.token !== 'string' || !msg.token) return;
    if (webViewFallback) { clearTimeout(webViewFallback); webViewFallback = null; }
    webViewRefreshSent = false;
    sessionStorage.setItem('token', msg.token);
    if (msg.token === token) return;
    token = msg.token;
    outdated = false;
    unreachable = false;
    clearTimeout(pollTimer);
    poll();
  });
  return true;
}

// In a browser the key arrives in the address, and is moved out of it at once
// so it doesn't stay in the address bar or the browser's history. The tab
// keeps it, so reloading the window still works. Net Switch's service serves
// a version that never takes it from the address and sends a browser without
// one to pairing (lifecycle.ServiceAsset); this one is for the demo.
function readToken() {
  const fromAddress = new URLSearchParams(location.hash.slice(1)).get('token');
  if (fromAddress) {
    sessionStorage.setItem('token', fromAddress);
    history.replaceState(null, '', location.pathname + location.search);
    return fromAddress;
  }
  return sessionStorage.getItem('token');
}

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false) {
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
  }
  return node;
}

async function api(path, body) {
  let response;
  try {
    response = await fetch(path, {
      credentials: 'omit',
      method: body ? 'POST' : 'GET',
      headers: { 'X-Token': token, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw Object.assign(new Error('Net Switch isn’t responding.'), { unreachable: true });
  }
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) throw Object.assign(new Error(data.error), { outdated: true });
  // field: the box the mistake is in, when Net Switch says.
  if (!response.ok) throw Object.assign(new Error(data.error || 'Something went wrong. Try again.'), { field: data.field ?? null });
  return data;
}

// [number, unit], so a line's big reading can set the unit smaller. Never more
// than three digits, which is what the speeds' places are wide enough for.
function rateParts(bytesPerSecond) {
  if (!bytesPerSecond || bytesPerSecond < 1) return ['0', 'KB/s'];
  if (bytesPerSecond < 1024) return ['<1', 'KB/s'];
  const kilobytes = Math.round(bytesPerSecond / 1024);
  if (kilobytes < 1000) return [String(kilobytes), 'KB/s'];
  const megabytes = bytesPerSecond / 1024 / 1024;
  return [megabytes < 99.95 ? megabytes.toFixed(1) : String(Math.round(megabytes)), 'MB/s'];
}

function formatRate(bytesPerSecond) {
  return rateParts(bytesPerSecond).join(' ');
}

// A speed limit as [number, unit]: the number that was typed, not a reading
// rounded to three digits. The tray panel writes it the same way
// (internal/desktop/flyout.go limitRate).
function limitParts(bytesPerSecond) {
  const megabytes = Number((bytesPerSecond / MB).toFixed(2));
  if (bytesPerSecond >= 1000 * KB && Math.round(megabytes * MB) === bytesPerSecond) return [String(megabytes), 'MB/s'];
  return [String(Number((bytesPerSecond / KB).toFixed(1))), 'KB/s'];
}

// "1.1 MB/s down", "200 KB/s up" or both.
function limitText({ down, up }) {
  return [down && `${limitParts(down).join(' ')} down`, up && `${limitParts(up).join(' ')} up`].filter(Boolean).join(' · ');
}

// Data amounts: MB under a gigabyte, then GB with one decimal ("10 GB", not
// "10.0 GB"). A no-break space keeps the number and its unit on one line.
function formatData(bytes) {
  if (!bytes || bytes < MB) return bytes > 0 ? '<1 MB' : '0 MB';
  if (bytes < GB) return `${Math.round(bytes / MB)} MB`;
  const gigabytes = bytes / GB;
  return `${gigabytes >= 100 ? Math.round(gigabytes) : Number(gigabytes.toFixed(1))} GB`;
}

function connectionCount(count) {
  return count === 1 ? '1 connection' : `${count} connections`;
}

// "a", "a and b", "a, b and c".
function listText(items) {
  if (items.length < 2) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
}

// Splits total into whole percents that add up to it, in proportion to the weights.
function percentSteps(weights, total = 100) {
  const sum = weights.reduce((a, b) => a + b, 0);
  const exact = weights.map((weight) => (sum > 0 ? (weight / sum) * total : total / weights.length));
  const counts = exact.map(Math.floor);
  let left = total - counts.reduce((a, b) => a + b, 0);
  const byRemainder = exact.map((value, index) => [value - Math.floor(value), index]).sort((a, b) => b[0] - a[0]);
  for (const [, index] of byRemainder) {
    if (left <= 0) break;
    counts[index] += 1;
    left -= 1;
  }
  return counts;
}

// A short name shown after a pause over a control, and to the keyboard as
// it reaches the control. One shared popover, so it sits above the side panel.
let tipTimer = null;
let tipFor = null;
let tipHiddenAt = 0;
// A name marked data-tip-cut shows itself in full, only while its end is cut
// off; on a line choice that name is the .seg-text inside it. A control marked
// data-tip-left has its name beside it, over the empty part of its row.
function showTip(target) {
  const name = target.querySelector('.seg-text') ?? target;
  const cut = 'tipCut' in target.dataset && name.scrollWidth > name.clientWidth;
  const text = target.dataset.tip ?? (cut ? name.textContent : '');
  if (!text || !els.tip?.showPopover || !target.isConnected) return;
  tipFor = target;
  els.tip.textContent = text;
  if (!els.tip.matches(':popover-open')) els.tip.showPopover();
  const box = target.getBoundingClientRect();
  // Its size before it grows in: a box measure would catch it still shrunk.
  const tip = { width: els.tip.offsetWidth, height: els.tip.offsetHeight };
  if ('tipLeft' in target.dataset) {
    els.tip.style.left = `${Math.max(8, box.left - tip.width - 8)}px`;
    els.tip.style.top = `${box.top + (box.height - tip.height) / 2}px`;
    els.tip.style.setProperty('transform-origin', '100% 50%');
    return;
  }
  const left = Math.min(Math.max(8, box.left + box.width / 2 - tip.width / 2), innerWidth - tip.width - 8);
  const above = box.top - tip.height - 8;
  els.tip.style.left = `${left}px`;
  els.tip.style.top = `${above >= 8 ? above : box.bottom + 8}px`;
  // It grows from the side facing the control, at the control's middle.
  els.tip.style.setProperty('transform-origin', `${Math.round(box.left + box.width / 2 - left)}px ${above >= 8 ? '100%' : '0'}`);
}

function hideTip() {
  clearTimeout(tipTimer);
  tipTimer = null;
  tipFor = null;
  if (els.tip?.matches?.(':popover-open')) {
    els.tip.hidePopover();
    tipHiddenAt = Date.now();
  }
}

function startTips() {
  if (!els.tip?.showPopover) return;
  document.addEventListener('pointerover', (event) => {
    const target = event.target.closest?.('[data-tip], [data-tip-cut]');
    if (target === tipFor) return;
    hideTip();
    if (!target) return;
    // Once one name has shown, the next shows at once while the pointer moves along.
    const warm = Date.now() - tipHiddenAt < 300;
    tipTimer = setTimeout(() => showTip(target), warm ? 0 : 500);
  });
  document.addEventListener('focusin', (event) => {
    const target = event.target.closest?.('[data-tip], [data-tip-cut]');
    if (target && target.matches(':focus-visible')) showTip(target);
  });
  document.addEventListener('focusout', hideTip);
  document.addEventListener('pointerdown', hideTip);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') hideTip();
  });
}

// ------------------------------------------------------------ lines

function allLines() {
  return state?.lines ?? [];
}

function isVirtualLine(line) {
  return Boolean(line?.vpn || line?.proxy);
}

// A VPN or proxy line set to Block apps if it drops: its apps go nowhere else.
function blocksOnDrop(line) {
  return isVirtualLine(line) && !line.fallback;
}

function mainLine() {
  const list = allLines();
  return list.find((line) => line.main) ?? list[0] ?? null;
}

function primaryPhysLine() {
  const list = allLines();
  return list.find((line) => !isVirtualLine(line)) ?? list[0] ?? null;
}

function lineById(id) {
  if (id === null || id === undefined) return null;
  return allLines().find((line) => line.id === id) ?? null;
}

function colorOf(id) {
  const index = allLines().findIndex((line) => line.id === id);
  return index < 0 ? 0 : index % PALETTE_SIZE;
}

function lineIcon(kind, line = null) {
  if (line?.vpn) return 'vpn';
  if (line?.proxy) return 'proxy';
  if (kind === 'dialup') return 'wired'; // over the cable to a modem
  return ['wired', 'wifi', 'phone'].includes(kind) ? kind : 'other';
}

function lineUp(line) {
  return Boolean(line.connected) && !line.problem;
}

// The line a line's own apps use now, when that isn't the line itself: it is
// down or over its data cap.
function standIn(line) {
  const target = lineById(line?.target);
  return target && target.id !== line.id ? target : null;
}

// Lines that take part in sharing: physical lines not kept for chosen apps, not over their cap.
function sharingLines() {
  return allLines().filter((line) => !isVirtualLine(line) && !line.strict && !line.exhausted);
}

function blockedAppsCount(line) {
  if (!line || !routingOn()) return 0;
  return (state?.apps ?? []).filter((app) => !sharesLines(app) && homeLine(app)?.id === line.id).length;
}

function periodWord(cap) {
  return cap?.period === 'day' ? 'today' : 'this month';
}

// When a capped line's count starts over: "tomorrow" or "on November 1".
function resetText(line) {
  if (line.cap?.period === 'day') return 'tomorrow';
  const start = new Date(line.usage?.periodStart ?? Number.NaN);
  if (Number.isNaN(start.getTime())) return 'next month';
  const next = new Date(start);
  while (next <= new Date()) next.setMonth(next.getMonth() + 1);
  return `on ${next.toLocaleDateString([], { month: 'long', day: 'numeric' })}`;
}

function usageText(line) {
  const used = line.usage?.bytes ?? 0;
  if (line.cap) return `${formatData(used)} of ${formatData(line.cap.bytes)} ${periodWord(line.cap)}`;
  const start = new Date(line.usage?.periodStart ?? Number.NaN);
  const since = Number.isNaN(start.getTime()) ? '' : ` since ${start.toLocaleDateString([], { month: 'long', day: 'numeric' })}`;
  return `${formatData(used)} used${since}`;
}

// A line's health in its card: [text, tone]. The ping is the last internet
// test's round trip, which only runs while routing is on.
function lineHealth(line) {
  if (isVirtualLine(line) && (!line.connected || line.problem === 'no address' || line.problem === 'no route')) {
    return ['Disconnected', 'down'];
  }
  // Connected again, and trusted once an internet test passes.
  if (line.problem === 'checking') return ['Checking…', 'warn'];
  if (line.problem === 'no internet') return ['No internet', 'warn'];
  if (line.problem) return [line.problem === 'no address' ? 'No address' : 'No route', 'down'];
  if (!line.connected) return ['Not connected', 'down'];
  if (line.exhausted) return ['Cap reached', 'down'];
  if (routingOn() && Number.isFinite(line.ping)) return [`${line.ping} ms`, 'ok'];
  return ['Online', 'ok'];
}

// What a line is doing that its card and panel should say, beside its speed
// and health: its apps moved to another line, paused, or a VPN or proxy's
// reach. Nothing for a line simply carrying its apps. A card leaves out the
// "until": its health beside it already says why.
function lineNote(line, short = false) {
  if (!routingOn()) return '';
  const other = standIn(line);
  if (other && short) return `Its apps use the ${other.label}`;
  if (other && line.exhausted) return `Its apps use the ${other.label} until the cap resets`;
  // Out of data with no other line to take its apps.
  if (line.exhausted && line.blocked) return 'Its apps are paused until the cap resets';
  if (line.exhausted && line.main) return 'Still in use: no other line can take over';
  if (other) return `Its apps use the ${other.label} until it’s back`;
  if (isVirtualLine(line)) {
    if (line.blocked && !line.exhausted) {
      const count = blockedAppsCount(line);
      return count > 0 ? (count === 1 ? '1 app blocked' : `${count} apps blocked`) : 'Apps blocked';
    }
    if (line.vpn) return line.onlyChosen === false ? 'All apps unless put on a line' : 'Only apps you choose';
    if (line.proxy) return line.proxy.server;
  }
  return '';
}

// "7.9 of 10 GB": the unit once when both amounts share it.
function capShort(line) {
  const used = formatData(line.usage?.bytes ?? 0);
  const cap = formatData(line.cap.bytes);
  const [usedNumber, usedUnit] = used.split(/\s/);
  return usedUnit === cap.split(/\s/)[1] ? `${usedNumber} of ${cap}` : `${used} of ${cap}`;
}

// The pill in the top bar: [text, tone].
function routingSummary() {
  const status = state.routing.status;
  if (status === 'starting') return ['Starting routing…', 'idle'];
  if (status === 'stopping') return ['Turning off routing…', 'idle'];
  if (status === 'off') return ['Routing off', 'idle'];
  if (heldBy()) return [`Paused by ${heldBy()}’s kill switch`, 'warn'];
  if (status === 'error') return ['Routing stopped', 'down'];
  const list = allLines();
  const main = mainLine();
  if (!main || list.length === 1) return ['Routing on', 'ok'];
  const other = standIn(main);
  if (other) return [`Routing on · running on the ${other.label}`, 'warn'];
  const online = list.filter(lineUp).length;
  if (online === list.length) {
    if (list.length === 2) return ['Routing on · both lines online', 'ok'];
    return [list.some(isVirtualLine) ? `Routing on · ${list.length} lines online` : `Routing on · all ${list.length} lines online`, 'ok'];
  }
  if (list.length === 2 && lineUp(main)) return [`Routing on · ${main.label} only`, 'warn'];
  return [`Routing on · ${online} of ${list.length} lines online`, 'warn'];
}

function routingOn() {
  return state?.routing.status === 'on';
}

// The VPN whose kill switch keeps Net Switch from routing, or null. The engine
// calls it "VPN firewall" when it can't tell which one it is.
function heldBy() {
  const firewall = state?.routing.vpnFirewall;
  if (!firewall?.steppedOut) return null;
  return firewall.blocker && firewall.blocker !== 'VPN firewall' ? firewall.blocker : 'your VPN';
}

// Routing is on and the engine is answering, so the speeds shown are current.
function measuring() {
  return routingOn() && state.routing.measuring;
}

// What apps use while Net Switch doesn't route them, and what the window calls
// the system it follows. The state only names it when it isn't Windows.
function onLinux() {
  return state?.system === 'linux';
}
function normalConnection() {
  return onLinux() ? 'your normal connection' : 'Windows’ normal connection';
}
function appMenu() {
  return onLinux() ? 'applications menu' : 'Start menu';
}

// The person chose to combine lines, and there are lines to combine.
function combining() {
  return Boolean(state?.combine?.on) && allLines().length > 1 && state.features?.combine !== false;
}

// Combining is really splitting new connections right now. While only one
// line works they all use it, so apps behave as without combining.
function sharing() {
  return combining() && Boolean(state.combine.active);
}

// ------------------------------------------------------------ app choices

// How Net Switch knows the app: a sandboxed Linux app by its own name, since
// several can share one program path; any other app by its program path.
function pinTarget(app) {
  return app.identity ?? app.path;
}

// The line the app is put on, or null for the default.
function pinnedLine(app) {
  return lineById(app.line);
}

// The choice shown as made: a line id, or null for Shared while combining.
// Without combining the default is the main line, so that key shows it.
function choiceOf(app) {
  const pinned = pinnedLine(app)?.id ?? null;
  if (combining()) return pinned;
  return pinned ?? mainLine()?.id ?? null;
}

// The line an app belongs on when it isn't spread over several.
function homeLine(app) {
  return pinnedLine(app) ?? mainLine();
}

// This app's new connections are spread over the lines right now.
function sharesLines(app) {
  return !pinnedLine(app) && sharing();
}

function lineOptions() {
  const options = allLines().map((line, index) => ({ value: line.id, label: line.label, color: index % PALETTE_SIZE }));
  if (combining()) options.unshift({ value: null, label: 'Shared', shared: true });
  return options;
}

// The Shared mark, a short bar with a stripe per sharing line, is drawn from
// one value on the page: set it once per redraw. Set through the style object:
// the page's security policy allows that, not style attributes.
function paintSharedMark() {
  const colors = sharingLines().map((line) => `var(--line-${colorOf(line.id)})`);
  const step = 100 / Math.max(colors.length, 1);
  const stripes = colors.map((color, index) => `${color} ${(index * step).toFixed(2)}% ${((index + 1) * step).toFixed(2)}%`);
  const value = colors.length > 1 ? `linear-gradient(90deg, ${stripes.join(', ')})` : (colors[0] ?? 'var(--line-0)');
  if (document.body.style.getPropertyValue('--shared') !== value) document.body.style.setProperty('--shared', value);
}

// ------------------------------------------------------------ actions

// The state an action answered with. A reading of the state that was already
// on its way when it arrived is older, and is dropped: it would put the old
// state back for a second, and rows would slide away and back.
let stateVersion = 0;
function takeState(next) {
  state = next;
  stateVersion += 1;
}

// Resolves true when the action worked.
async function run(name, task) {
  if (busyAction) return false;
  busyAction = name;
  actionError = null;
  failedAction = null;
  render();
  let ok = false;
  try {
    const result = await task();
    if (result?.lines) takeState(result);
    ok = true;
  } catch (error) {
    actionError = error.message;
    failedAction = error.field ? `${name}:${error.field}` : name;
  } finally {
    busyAction = null;
    render();
  }
  return ok;
}

// Clear a failed routing toggle once polling shows the requested state was reached
// (for example after Control's automatic retry succeeded).
function clearResolvedActionError() {
  if (!actionError || !state?.routing) return;
  const status = state.routing.status;
  if ((failedAction === 'routing-on' || failedAction === 'retry' || failedAction === 'restart') && status === 'on') {
    actionError = null;
    failedAction = null;
  } else if (failedAction === 'routing-off' && status === 'off') {
    actionError = null;
    failedAction = null;
  }
}

// Off-line or pre-routing connections an app still holds relative to value
// (a line ID, or null for Shared). Used so clicking its chosen line moves or
// spreads lingering connections, and for the app panel's quiet status note.
function appOffLineState(app, value = choiceOf(app)) {
  if (!routingOn() || app.blocked) return { offCount: 0, offLines: [], outsideCount: 0, oneLineShared: false };
  const shared = value === null && combining() && Boolean(state?.combine?.active);
  const outsideByLine = app.outside?.byLine ?? {};
  if (shared) {
    const outsideCount = Number(app.outside?.connections ?? 0);
    const activeRouted = Object.entries(app.connections ?? {}).filter(([, n]) => n > 0);
    const oneLineShared = activeRouted.length === 1 && activeRouted[0][1] >= 2;
    return { offCount: 0, offLines: [], outsideCount, oneLineShared };
  }
  const home = value ? lineById(value) : mainLine();
  const target = home?.target ?? home?.id ?? value;
  if (!target) return { offCount: 0, offLines: [], outsideCount: 0, oneLineShared: false };
  const placeTargets = new Set((app.places ?? []).map((p) => lineById(p.line)?.target ?? p.line));
  let offCount = 0;
  let outsideCount = 0;
  const offLines = new Set();
  for (const [id, n] of Object.entries(app.connections ?? {})) {
    if (n > 0 && id !== target && !placeTargets.has(id)) {
      offCount += n;
      offLines.add(id);
    }
  }
  for (const [id, n] of Object.entries(outsideByLine)) {
    if (n > 0 && id !== target && !placeTargets.has(id)) {
      offCount += n;
      outsideCount += n;
      offLines.add(id);
    }
  }
  return { offCount, offLines: [...offLines], outsideCount, oneLineShared: false };
}

function appCanRetryMove(app, value) {
  if (!app.reconnectable) return false;
  const info = appOffLineState(app, value);
  return info.offCount > 0 || info.outsideCount > 0 || info.oneLineShared;
}

// Quiet status note in the app panel only when Windows shares the connections
// so Net Switch cannot move them automatically.
function appLineNote(app) {
  if (!routingOn() || app.blocked || app.reconnectable || chosenLineTrouble(app)) return '';
  const info = appOffLineState(app);
  if (info.offCount > 0) {
    const one = info.offCount === 1;
    const noun = one ? 'connection still uses' : 'connections still use';
    const names = info.offLines.map((id) => lineById(id)?.label ?? id).join(' and ');
    return `${info.offCount} ${noun} ${names}. ${one ? 'Windows shares it, so it moves on its own.' : 'Windows shares them, so they move on their own.'}`;
  }
  if (info.outsideCount > 0) {
    const one = info.outsideCount === 1;
    const noun = one ? 'older connection opened before routing' : 'older connections opened before routing';
    return `${info.outsideCount} ${noun}. ${one ? 'Windows shares it, so it moves on its own.' : 'Windows shares them, so they move on their own.'}`;
  }
  return '';
}

// Picking a line, or Shared, for an app that is cut off also lets it back on.
async function chooseLine(app, value) {
  if ((!app.blocked && choiceOf(app) === value && !appCanRetryMove(app, value)) || pendingLine.has(app.key)) return;
  pendingLine.set(app.key, value ?? '');
  actionError = null;
  failedAction = null;
  render();
  // Without combining the main line is the default, so choosing it clears the app's choice.
  const line = !combining() && value === mainLine()?.id ? null : value;
  try {
    takeState(await api('/api/app-line', { path: pinTarget(app), line }));
  } catch (error) {
    actionError = error.message;
  } finally {
    pendingLine.delete(app.key);
    render();
  }
}

// Cuts the app off the internet, or lets it back on through the line it had.
async function setBlocked(app, block) {
  if (pendingLine.has(app.key) || Boolean(app.blocked) === block) return;
  pendingLine.set(app.key, { block });
  actionError = null;
  failedAction = null;
  render();
  try {
    takeState(await api('/api/app-line', { path: pinTarget(app), block }));
  } catch (error) {
    actionError = error.message;
  } finally {
    pendingLine.delete(app.key);
    render();
  }
}

// Routing the person wants on: on, starting, or failing and about to be tried
// again. Turning it off from any of those stops the retries too.
function routingWanted() {
  return state?.routing.wanted ?? routingOn();
}

// The busy name says which way it was pressed, so the label stays right even
// after a poll has brought the new state.
function toggleRouting() {
  const on = !routingWanted();
  run(on ? 'routing-on' : 'routing-off', () => api('/api/routing', { on }));
}

// The closed screen only appears once Net Switch confirmed it is shutting
// down. The title bar stays, so the window can still be moved and closed.
async function quit() {
  if (busyAction) return;
  busyAction = 'quit';
  actionError = null;
  failedAction = null;
  render();
  try {
    await api('/api/quit', {});
  } catch (error) {
    busyAction = null;
    if (error.outdated) outdated = true;
    else {
      actionError = `Net Switch couldn’t quit. ${error.message}`;
      failedAction = 'quit';
    }
    render();
    return;
  }
  busyAction = null;
  closed = true;
  clearTimeout(pollTimer);
  if (window.chrome && window.chrome.webview) window.chrome.webview.postMessage(JSON.stringify({ type: 'netswitch-quit' }));
  hideTip();
  panel = null;
  if (els.panel.open) els.panel.close();
  els.dim.hidden = true;
  document.title = 'Net Switch (closed)';
  els.openSettings.hidden = true;
  els.toggle.hidden = true;
  els.modeTag.hidden = true;
  els.status.textContent = 'Net Switch is closed';
  delete document.body.dataset.stale;
  els.page.replaceChildren(
    h(
      'div',
      { class: 'closed' },
      h('h2', { text: 'Net Switch is closed' }),
      h('p', { text: `Every app uses ${normalConnection()} again. You can close this window.` }),
    ),
  );
}

// ------------------------------------------------------------ top bar

// The tray icon brings back only a window titled exactly "Net Switch", so a
// window that can't work, or one from test mode, says so in its title as well.
function windowTitle() {
  if (outdated || !token) return 'Net Switch (old window)';
  return state?.mode === 'proxy' ? 'Net Switch (test mode)' : 'Net Switch';
}

function renderTopbar() {
  const status = state?.routing.status;
  const stale = unreachable || outdated;
  document.title = windowTitle();
  // The bar shows no status line: the cards and notices say it. Screen readers
  // still hear it change.
  const text = stale ? 'Not connected to Net Switch' : state ? routingSummary()[0] : 'Connecting…';
  if (els.status.textContent !== text) els.status.textContent = text;
  // Test mode only routes traffic sent through its local proxy, so say where that is.
  const test = state?.mode === 'proxy' && !stale;
  els.modeTag.hidden = !test;
  if (test) {
    const tag = state.routing.proxyPort ? `Test mode · proxy 127.0.0.1:${state.routing.proxyPort}` : 'Test mode';
    if (els.modeTag.textContent !== tag) els.modeTag.textContent = tag;
  }
  // Keep the last known screen visible, but clearly out of date and not clickable.
  if (stale) document.body.dataset.stale = '';
  else delete document.body.dataset.stale;
  // Out of the keyboard's reach too: nothing there works until Net Switch is back.
  els.lines.inert = stale;
  els.appsSection.inert = stale;

  // The settings need a working connection to Net Switch; without one they would only pretend.
  els.openSettings.hidden = stale || !state;
  // Only a server that can list the Start menu's apps offers this. Without a
  // connection it stays, faded and out of reach like the rest of the list.
  els.addApp.hidden = !state?.features?.installedApps;

  const toggle = els.toggle;
  toggle.hidden = !state || stale;
  const label = toggle.querySelector('.label');
  let buttonText;
  let unavailable = Boolean(busyAction);
  if (busyAction === 'routing-on' || busyAction === 'routing-off') {
    buttonText = busyAction === 'routing-on' ? 'Starting…' : 'Turning off…';
    unavailable = true;
  } else if (status === 'stopping') {
    buttonText = 'Turning off…';
    unavailable = true;
  } else {
    // Also while starting or retrying: Turn off is how the person stops it.
    buttonText = routingWanted() ? 'Turn off' : 'Turn on';
  }
  if (label.textContent !== buttonText) label.textContent = buttonText;
  // Off, turning it on is the one thing to do, so it stands out.
  toggle.classList.toggle('button-primary', !routingWanted() && status !== 'stopping');
  toggle.disabled = unavailable;
}

// ------------------------------------------------------------ line cards

function openLinePanel(id) {
  panel = { kind: 'line', id };
  confirmingRemove = false;
  drafts.label = null;
  drafts.cap = null;
  proxyTest = null;
  actionError = null;
  failedAction = null;
  render();
}

function lineWhereText(line) {
  if (line.proxy) return `${String(line.proxy.protocol || 'proxy').toUpperCase()} · ${line.proxy.server}`;
  return [line.alias, line.ssid].filter(Boolean).join(' · ');
}

// Sets a node's text only when it changed, so a poll doesn't disturb a
// selection or a screen reader.
function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

// An upload speed after an arrow: the plain number beside it is the download.
function uploadRate() {
  return h(
    'span',
    { class: 'up' },
    h('span', { class: 'ico', 'data-icon': 'up', role: 'img', 'aria-label': 'Upload' }),
    h('span', { class: 'up-value' }),
  );
}

function setUpload(node, text) {
  node.hidden = !text;
  setText(node.querySelector('.up-value'), text);
}

// A card's parts: the line's icon, name and tags; its speeds and health; and
// at the foot its data cap, or what its apps are doing instead.
function buildCard(line, index) {
  const isMain = Boolean(line.main ?? index === 0);
  const tags = [
    // "Main" only means something next to other lines.
    isMain && allLines().length > 1 ? 'Main' : null,
    line.vpn && !isMain ? 'VPN' : null,
    line.proxy ? String(line.proxy.protocol || 'proxy').toUpperCase() : null,
    line.metered ? 'Metered' : null,
  ].filter(Boolean);
  return [
    h(
      'span',
      { class: 'card-name' },
      h('span', { class: 'tile', 'aria-hidden': 'true' }, h('span', { class: 'ico', 'data-icon': lineIcon(line.kind, line) })),
      h('span', { class: 'card-label', 'data-tip-cut': '', text: line.label }),
      tags.map((tag) => h('span', { class: 'tag', text: tag })),
    ),
    h(
      'span',
      { class: 'card-speed' },
      h('span', { class: 'speed-value' }),
      h('span', { class: 'speed-unit' }),
      h(
        'span',
        { class: 'card-side' },
        uploadRate(),
        h('span', { class: 'health' }, h('i', { class: 'dot', 'aria-hidden': 'true' }), h('span', { class: 'health-text' })),
      ),
    ),
    h(
      'span',
      { class: 'card-foot' },
      h('span', { class: 'usage-bar', 'aria-hidden': 'true' }, h('i')),
      h('span', { class: 'usage-text', 'data-tip-cut': '' }),
      h('span', { class: 'card-note', 'data-tip-cut': '' }),
    ),
  ];
}

// Built when what it shows changes; the values change in place every second.
function updateCard(card, line, index) {
  const node = card.node;
  const isMain = Boolean(line.main ?? index === 0);
  const signature = JSON.stringify([
    index,
    isMain,
    allLines().length > 1,
    line.label,
    line.kind,
    Boolean(line.vpn),
    line.proxy?.protocol ?? null,
    line.metered,
  ]);
  if (card.signature !== signature) {
    node.dataset.color = String(index % PALETTE_SIZE);
    rebuildKeepingFocus(node, () => buildCard(line, index), `card:${line.id}`);
    card.signature = signature;
  }
  const rate = routingOn() ? line.rate : null;
  // A line that doesn't work and carries nothing shows a dash, not a speed of 0.
  const idle = !lineUp(line) && !(rate?.down > 0 || rate?.up > 0);
  const [number, unit] = rate && !idle ? rateParts(rate.down) : ['—', ''];
  setText(node.querySelector('.speed-value'), number);
  setText(node.querySelector('.speed-unit'), unit);
  setUpload(node.querySelector('.up'), rate && !idle ? formatRate(rate.up) : '');
  const [healthText, tone] = lineHealth(line);
  node.querySelector('.health').dataset.tone = tone;
  setText(node.querySelector('.health-text'), healthText);
  node.dataset.tone = tone;
  if (routingOn()) delete node.dataset.off;
  else node.dataset.off = '';

  // The foot: the cap while the line carries its own apps or has used it up
  // (the message above says where its apps went), else what they do instead.
  // With routing off the count so far still stands.
  const note = lineNote(line, true);
  const showCap = Boolean(line.cap) && (line.exhausted || !(routingOn() && standIn(line)));
  const bar = node.querySelector('.usage-bar');
  const usage = node.querySelector('.usage-text');
  bar.hidden = !showCap;
  usage.hidden = !showCap && !(line.metered && !note);
  if (showCap) {
    const fraction = Math.min(1, (line.usage?.bytes ?? 0) / line.cap.bytes);
    bar.style.setProperty('--used', String(fraction));
    bar.dataset.level = line.exhausted || fraction >= 1 ? 'full' : 'ok';
    setText(usage, capShort(line));
    usage.dataset.tip = [usageText(line), line.exhausted ? lineNote(line) : ''].filter(Boolean).join('. ');
  } else if (!usage.hidden) {
    setText(usage, usageText(line));
    delete usage.dataset.tip;
  }
  const noteNode = node.querySelector('.card-note');
  noteNode.hidden = showCap || !note;
  setText(noteNode, note);
}

function renderLines() {
  const list = allLines();
  list.forEach((line, index) => {
    let card = cards.get(line.id);
    if (!card) {
      const id = line.id;
      card = {
        signature: '',
        // The whole card opens the line's settings.
        node: h('button', {
          class: 'card',
          type: 'button',
          'data-id': id,
          'data-focus': `card:${id}`,
          'aria-haspopup': 'dialog',
          onclick: () => openLinePanel(id),
        }),
      };
      cards.set(id, card);
    }
    updateCard(card, line, index);
    if (els.lines.children[index] !== card.node) els.lines.insertBefore(card.node, els.lines.children[index] ?? null);
  });
  for (const [id, card] of cards) {
    if (!list.some((line) => line.id === id)) {
      card.node.remove();
      cards.delete(id);
    }
  }
  renderAddCard(list.length);
  spreadCards();
}

// When the cards take more than one row, each row gets about as many, so a
// fifth line doesn't stretch over a row of its own. Widths include the gap
// after each tile; the last row also holds the add tile.
let linesWidth = 0;
const CARD_GAP = 12;
const CARD_MIN = 180 + CARD_GAP;
const ADD_TILE = 114 + CARD_GAP;

function spreadCards() {
  const count = cards.size;
  const room = linesWidth + CARD_GAP;
  if (room < CARD_MIN + ADD_TILE) return;
  const lastRoom = room - (addCard ? ADD_TILE : 0);
  for (let rows = 1; ; rows += 1) {
    const across = Math.ceil(count / rows);
    const last = Math.max(1, count - across * (rows - 1));
    const width = Math.min(room / across, lastRoom / last);
    if (width < CARD_MIN) continue;
    if (rows === 1) els.lines.style.removeProperty('--card');
    else els.lines.style.setProperty('--card', `${Math.floor(width) - CARD_GAP}px`);
    return;
  }
}

if (typeof ResizeObserver === 'function') {
  new ResizeObserver(([entry]) => {
    linesWidth = entry.contentRect.width;
    spreadCards();
  }).observe(els.lines);
}

// Lines can be added: adapters found on this PC, or a proxy (not in test
// mode, and up to eight lines).
function canAddProxy() {
  return state.mode !== 'proxy' && allLines().length < 8;
}

// "Wi-Fi (HomeNet) is ready to add." for what was found on this PC.
function readyText(candidates) {
  const names = candidates.map((item) => (item.ssid ? `${item.label} (${item.ssid})` : item.label));
  return `${listText(names)} ${names.length === 1 ? 'is' : 'are'} ready to add.`;
}

// The dashed tile after the cards. With only one line it fills the row and
// says which connection is ready, or how to get another.
function renderAddCard(lineCount) {
  const candidates = state.candidates ?? [];
  const show = candidates.length > 0 || lineCount <= 1 || canAddProxy();
  if (!show) {
    addCard?.remove();
    addCard = null;
    return;
  }
  if (!addCard) {
    addCard = h('button', {
      class: 'add-line',
      type: 'button',
      'data-focus': 'add-line',
      'aria-haspopup': 'dialog',
      onclick: openAddLinePanel,
    });
  }
  if (addCard.parentNode !== els.lines || addCard.nextSibling) els.lines.append(addCard);
  const wide = lineCount <= 1;
  // A VPN that only leads to certain places, or keeps Net Switch out, is in the
  // panel's list but nothing to wait for.
  const ready = candidates.filter((item) => !item.vpn || (item.hasDefaultRoute && !heldBy()));
  const found = ready.length ? readyText(ready) : null;
  const signature = JSON.stringify([wide, found]);
  if (addCard.dataset.signature === signature) return;
  addCard.dataset.signature = signature;
  addCard.toggleAttribute('data-wide', wide);
  addCard.toggleAttribute('data-found', Boolean(found));
  // Beside other cards there is only room for the words over it.
  setAttr(addCard, 'data-tip', wide ? null : found);
  const parts = [h('span', { class: 'ico', 'data-icon': 'add', 'aria-hidden': 'true' }), h('span', { text: 'Add a line' })];
  if (wide) {
    parts.push(
      h('span', {
        class: 'add-line-text',
        text: found ?? 'Plug in a Wi-Fi stick or another network cable, or connect a phone with USB tethering. It shows up here.',
      }),
    );
  }
  addCard.replaceChildren(...parts);
}

function openAddLinePanel() {
  panel = { kind: 'add-line' };
  actionError = null;
  failedAction = null;
  render();
}

// Add a line: what Windows has that could become one, and a proxy.
function buildAddLinePanel() {
  const candidates = state.candidates ?? [];
  const busy = Boolean(busyAction);
  const found = candidates.length
    ? candidates.map((candidate) => {
        const adding = busyAction === `add:${candidate.alias}`;
        const alias = candidate.alias === candidate.label ? null : candidate.alias;
        const where = [candidate.vpn ? 'VPN' : null, alias, candidate.ssid].filter(Boolean).join(' · ');
        return h(
          'div',
          { class: 'candidate' },
          h(
            'span',
            { class: 'tile neutral', 'aria-hidden': 'true' },
            h('span', { class: 'ico', 'data-icon': lineIcon(candidate.kind, candidate) }),
          ),
          h('span', { class: 'candidate-name' }, h('strong', { text: candidate.label }), where ? h('span', { text: where }) : null),
          h('button', {
            class: 'button button-primary',
            type: 'button',
            text: adding ? 'Adding…' : 'Add',
            'aria-label': where ? `Add ${candidate.label} (${where})` : `Add ${candidate.label}`,
            'aria-disabled': busy ? 'true' : null,
            'data-focus': `add:${candidate.alias}`,
            onclick: async () => {
              if (busyAction) return;
              if (await run(`add:${candidate.alias}`, () => api('/api/lines/add', { alias: candidate.alias }))) closePanel();
            },
          }),
        );
      })
    : [
        h('p', {
          class: 'setting-help',
          text: 'Nothing new right now. Plug in a Wi-Fi stick or another network cable, or connect a phone with USB tethering. It shows up here.',
        }),
      ];
  const sections = [h('section', { class: 'panel-section' }, h('h3', { class: 'field-label', text: 'Found on this PC' }), found)];
  if (canAddProxy()) {
    sections.push(
      h(
        'section',
        { class: 'panel-section' },
        h('h3', { class: 'field-label', text: 'Proxy' }),
        h(
          'div',
          { class: 'setting' },
          h('div', { class: 'setting-text' }, h('span', { class: 'setting-name', text: 'SOCKS5, HTTP or HTTPS' })),
          h('button', {
            class: 'button',
            type: 'button',
            text: 'Add proxy…',
            'data-focus': 'add-proxy',
            'aria-disabled': busy ? 'true' : null,
            onclick: () => {
              if (!busyAction) openProxyForm(null);
            },
          }),
        ),
      ),
    );
  }
  return [
    panelHead('Add a line', null, 'add'),
    h('div', { class: 'panel-body' }, panelError(), sections),
  ];
}

// ------------------------------------------------------------ combining

function toggleCombine() {
  if (busyAction) return;
  const on = !combining();
  run('combine', () => api('/api/combine', { on }));
}

function markUnavailable(node, unavailable) {
  if (unavailable) node.setAttribute('aria-disabled', 'true');
  else node.removeAttribute('aria-disabled');
}

function chooseMode(mode) {
  if (busyAction) return;
  shareDraft = null;
  run('combine-mode', () => api('/api/combine', { mode }));
}

// The shares set by hand, in whole percents adding up to 100, by line id.
function manualShares(lines) {
  if (shareDraft && lines.every((line) => line.id in shareDraft)) return shareDraft;
  const percents = percentSteps(lines.map((line) => Math.max(0, Number(line.weight) || 0)));
  return Object.fromEntries(lines.map((line, index) => [line.id, percents[index]]));
}

// One slider moved: the others share what is left, keeping their proportions.
// A typed share glides the sliders there; a dragged one moves them with it.
function moveShare(lines, id, value, glide = false) {
  const current = manualShares(lines);
  const others = lines.filter((line) => line.id !== id);
  const rest = percentSteps(
    others.map((line) => current[line.id]),
    100 - value,
  );
  shareDraft = { [id]: value, ...Object.fromEntries(others.map((line, index) => [line.id, rest[index]])) };
  renderShareValues(false, glide);
}

// Sends the latest shares; a newer drag while one is on its way follows it.
async function sendShares() {
  if (sendingShares) {
    sharesQueued = true;
    return;
  }
  sendingShares = true;
  try {
    do {
      sharesQueued = false;
      const weights = { ...shareDraft };
      try {
        takeState(await api('/api/combine', { weights }));
        actionError = null;
      } catch (error) {
        actionError = error.message;
        failedAction = null;
      }
    } while (sharesQueued);
  } finally {
    sendingShares = false;
    shareDraft = null;
    render();
  }
}

// The Combine switch and Auto or Manual sit in the apps' toolbar; the
// explanation shows over the name and is read with the switch.
function ensureCombine() {
  if (combineParts) return combineParts;
  const parts = {
    what: h(
      'span',
      { class: 'combine-what' },
      h('span', { class: 'shared-mark', 'aria-hidden': 'true' }),
      h('span', { class: 'combine-label', id: 'combine-name', text: 'Combine lines' }),
    ),
    text: h('p', { class: 'feature-text sr-only', id: 'combine-text', 'aria-live': 'polite' }),
    modes: h('div', { class: 'segmented', role: 'group', 'aria-label': 'How Shared apps use the lines' }),
    button: h('button', {
      class: 'switch',
      type: 'button',
      role: 'switch',
      'aria-labelledby': 'combine-name',
      'aria-describedby': 'combine-text',
      'data-focus': 'combine',
      onclick: toggleCombine,
    }),
    shares: h('div', { class: 'shares' }),
  };
  els.shares.append(h('div', { class: 'shares-clip' }, parts.shares));
  for (const [mode, label] of [
    ['auto', 'Auto'],
    ['manual', 'Manual'],
  ]) {
    parts.modes.append(
      h('button', {
        class: 'seg',
        type: 'button',
        'data-mode': mode,
        'data-focus': `mode:${mode}`,
        text: label,
        onclick: (event) => {
          if (event.currentTarget.getAttribute('aria-pressed') !== 'true') chooseMode(mode);
        },
      }),
    );
  }
  els.combine.append(parts.what, parts.text, parts.button, parts.modes);
  combineParts = parts;
  return parts;
}

function combineMessage(on, sharers) {
  const names = sharers.map((line) => `the ${line.label}`);
  if (sharers.length < 2) {
    const main = mainLine();
    if (main && isVirtualLine(main) && main.onlyChosen === false) {
      return `Paused while ${main.label} carries all apps unless pinned.`;
    }
    const kept = allLines()
      .filter((line) => !isVirtualLine(line) && (line.strict || line.exhausted))
      .map((line) => `the ${line.label} ${line.exhausted ? 'has used its data cap' : 'only carries apps you choose'}`);
    if (kept.length) return `Combining needs two lines that can be shared, and ${listText(kept)}.`;
    return 'Combining needs two physical connections. VPN and proxy lines stay separate.';
  }
  if (!on) {
    return `Share new connections between ${listText(names)}, so speed tests and downloads in several parts get ${sharers.length === 2 ? 'both speeds' : 'all their speeds'}.`;
  }
  if (!routingOn()) return 'Combining starts when routing is on.';
  if (!state.combine.active) {
    const main = mainLine();
    if (main && isVirtualLine(main) && main.onlyChosen === false) {
      return `Paused while ${main.label} carries all apps unless pinned.`;
    }
    const carrier = standIn(main) ?? main;
    return `Paused while only one line works. New connections use the ${carrier.label} until another is back.`;
  }
  return state.combine.mode === 'manual'
    ? 'Apps set to Shared split new connections by your shares below.'
    : 'Apps set to Shared use whichever line has free speed.';
}

// Lines combining leaves alone: kept for chosen apps, over their cap, or a VPN or proxy.
function leftOutLines() {
  return allLines().filter((line) => isVirtualLine(line) || line.strict || line.exhausted);
}

// In the apps' toolbar: the switch, then Auto or Manual while it is on. Under
// the toolbar in Manual: each line's share, dragged or typed.
function renderCombine() {
  const list = allLines();
  const physicalCount = list.filter((line) => !isVirtualLine(line)).length;
  els.combine.hidden = physicalCount < 2 || state.features?.combine === false;
  els.divider.hidden = els.combine.hidden || els.addApp.hidden;
  if (els.combine.hidden) {
    els.shares.hidden = true;
    return;
  }
  const parts = ensureCombine();
  const on = combining();
  const manual = state.combine?.mode === 'manual';
  const active = on && Boolean(state.combine.active);
  const waiting = on && routingOn() && !active;
  const sharers = sharingLines();

  // Lines left out are named in the explanation; in Manual they show beside the shares too.
  const left = leftOutLines();
  const leftNames = listText(left.map((line) => `the ${line.label}`)).replace(/^t/, 'T');
  const leftText = left.length && on && !manual && sharers.length > 1 ? ` ${leftNames} ${left.length === 1 ? 'is' : 'are'} left out.` : '';
  const message = combineMessage(on, sharers) + leftText;
  setText(parts.text, message);
  parts.what.dataset.tip = message;
  els.combine.dataset.state = active ? 'active' : waiting ? 'waiting' : on ? 'on' : 'off';

  // The switch moves at once and says it is busy until the server agrees.
  // Busy controls are marked unavailable rather than disabled, so the
  // keyboard focus stays on them.
  const busy = busyAction === 'combine';
  parts.button.setAttribute('aria-checked', String(busy ? !on : on));
  if (busy) parts.button.setAttribute('aria-busy', 'true');
  else parts.button.removeAttribute('aria-busy');
  markUnavailable(parts.button, Boolean(busyAction));
  parts.button.disabled = !on && sharers.length < 2;

  parts.modes.hidden = !on;
  for (const key of parts.modes.children) {
    const pressed = (key.dataset.mode === 'manual') === manual;
    key.setAttribute('aria-pressed', String(pressed && busyAction !== 'combine-mode'));
    if (busyAction === 'combine-mode' && !pressed) key.setAttribute('aria-busy', 'true');
    else key.removeAttribute('aria-busy');
    markUnavailable(key, Boolean(busyAction));
  }

  // Auto balances live by free speed, so fixed shares only show in Manual.
  const showShares = on && manual && sharers.length > 1;
  els.shares.hidden = !showShares;
  if (!showShares) return;
  const signature = JSON.stringify([
    sharers.map((line) => [line.id, line.label, colorOf(line.id)]),
    left.map((line) => [line.id, line.label, colorOf(line.id), Boolean(line.exhausted)]),
  ]);
  if (parts.shares.dataset.signature !== signature) {
    parts.shares.dataset.signature = signature;
    rebuildKeepingFocus(parts.shares, () => [
      ...sharers.map((line) => shareItem(line, sharers)),
      ...left.map((line) => leftOutItem(line)),
    ]);
  }
  renderShareValues();
}

// A typed share: whole numbers from 0 to 100. Enter or leaving the box sets
// it, Escape puts the last value back; the other lines share the rest.
function commitTypedShare(input, sharers, id) {
  const typed = input.value.trim();
  const value = Number.parseInt(typed, 10);
  if (typed === '' || !Number.isFinite(value)) {
    renderShareValues(true);
    return;
  }
  const clamped = Math.min(100, Math.max(0, value));
  if (manualShares(sharers)[id] === clamped) {
    renderShareValues(true);
    return;
  }
  moveShare(sharers, id, clamped, true);
  renderShareValues(true);
  sendShares();
}

function shareItem(line, sharers) {
  const slider = h('input', {
    class: 'share-range',
    type: 'range',
    min: '0',
    max: '100',
    step: '1',
    'data-focus': `share:${line.id}`,
    'aria-label': `${line.label}’s share`,
    oninput: (event) => moveShare(sharers, line.id, Number(event.target.value)),
    onchange: () => sendShares(),
  });
  const input = h('input', {
    class: 'share-input',
    type: 'text',
    inputmode: 'numeric',
    maxlength: '3',
    autocomplete: 'off',
    spellcheck: 'false',
    'data-focus': `share-value:${line.id}`,
    'aria-label': `${line.label}’s share in percent`,
    onfocus: (event) => event.target.select(),
    oninput: (event) => {
      const digits = event.target.value.replace(/\D/g, '').slice(0, 3);
      if (digits !== event.target.value) event.target.value = digits;
    },
    onkeydown: (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        commitTypedShare(event.target, sharers, line.id);
        event.target.select();
      } else if (event.key === 'Escape') {
        // Puts the number back without closing a panel or anything else.
        event.preventDefault();
        event.stopPropagation();
        renderShareValues(true);
        event.target.select();
      }
    },
    onblur: (event) => commitTypedShare(event.target, sharers, line.id),
  });
  return h(
    'div',
    { class: 'share', 'data-color': String(colorOf(line.id)), 'data-id': line.id },
    h('span', { class: 'share-name', text: line.label }),
    slider,
    // A click anywhere on the box puts the cursor in it.
    h('label', { class: 'share-value' }, input, h('span', { class: 'share-unit', 'aria-hidden': 'true', text: '%' })),
  );
}

// A line that combining leaves alone, and why.
function leftOutItem(line) {
  let why = 'Chosen apps only';
  if (line.exhausted) why = 'Cap reached';
  else if (isVirtualLine(line)) why = line.vpn ? 'VPN, kept apart' : 'Proxy, kept apart';
  return h(
    'div',
    {
      class: 'share',
      'data-color': String(colorOf(line.id)),
      'data-off': '',
      'data-tip': line.exhausted
        ? `The ${line.label} has used its data cap, so combining leaves it out until the cap resets.`
        : isVirtualLine(line)
          ? `Combining shares physical lines only, so it leaves the ${line.label} out.`
          : `Only apps you put on the ${line.label} use it, so combining leaves it out.`,
    },
    h('span', { class: 'share-name', text: line.label }),
    h('span', { text: why }),
  );
}

// Each share's number and slider in Manual mode. A box being typed in keeps
// what is typed until it is set, unless force says to show the value.
function renderShareValues(force = false, glide = false) {
  if (!combineParts || !state || state.combine?.mode !== 'manual') return;
  const sharers = sharingLines();
  const set = manualShares(sharers);
  for (const item of combineParts.shares.querySelectorAll('.share')) {
    const line = lineById(item.dataset.id);
    if (!line || !item.dataset.id) continue;
    const percent = set[line.id] ?? 0;
    const input = item.querySelector('.share-input');
    if (input && (force || document.activeElement !== input) && input.value !== String(percent)) input.value = String(percent);
    const slider = item.querySelector('.share-range');
    if (slider) {
      slider.setAttribute('aria-valuetext', `${percent}%`);
      if (glide) glideSlider(slider, percent);
      else if (slider.glideTo !== percent) placeSlider(slider, percent);
    }
  }
}

function placeSlider(slider, value) {
  if (slider.glideFrame) cancelAnimationFrame(slider.glideFrame);
  slider.glideFrame = 0;
  slider.glideTo = undefined;
  if (slider.value !== String(value)) slider.value = String(value);
  slider.style.setProperty('--value', String(value));
}

// 200 ms on the page's ease-out curve (--ease-out, 0.23 1 0.32 1), which
// 1 - (1 - t)^5 follows closely; a range input has no transition of its own.
function glideSlider(slider, to) {
  const from = Number(slider.style.getPropertyValue('--value'));
  if (!canMove() || !Number.isFinite(from) || from === to) {
    placeSlider(slider, to);
    return;
  }
  if (slider.glideFrame) cancelAnimationFrame(slider.glideFrame);
  slider.glideTo = to;
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, Math.max(0, (now - start) / 200));
    const value = from + (to - from) * (1 - (1 - t) ** 5);
    slider.value = String(Math.round(value));
    slider.style.setProperty('--value', String(value));
    if (t < 1) slider.glideFrame = requestAnimationFrame(step);
    else placeSlider(slider, to);
  };
  slider.glideFrame = requestAnimationFrame(step);
}

// ------------------------------------------------------------ notices

// One look for every notice; its icon says what kind it is. A Windows
// setting to change is "setup", a data cap "cap", done "done".
const NOTICE_ICONS = { error: 'alert', update: 'download', setup: 'setup', cap: 'gauge', done: 'check', status: 'info' };

function notice(kind, text, actions = [], details = null) {
  const icon = NOTICE_ICONS[kind] ?? 'info';
  return h(
    'div',
    { class: 'notice', 'data-kind': kind, role: kind === 'error' ? 'alert' : null },
    h('span', { class: 'ico', 'data-icon': icon, 'aria-hidden': 'true' }),
    h(
      'div',
      { class: 'notice-body' },
      h('p', { text }),
      details ? h('details', {}, h('summary', { text: 'Details' }), h('pre', { text: details })) : null,
    ),
    actions.length ? h('div', { class: 'notice-actions' }, actions) : null,
  );
}

function closeButton(onclick) {
  return h(
    'button',
    { class: 'icon-button', type: 'button', 'aria-label': 'Close this message', 'data-tip': 'Close', onclick },
    h('span', { class: 'ico', 'data-icon': 'close', 'aria-hidden': 'true' }),
  );
}

// What Net Switch advises about Windows' settings, or changed there. Each can
// be closed at the top of the window and stays in Settings.
const closedAdvice = new Set(JSON.parse(localStorage.getItem('closed-advice') ?? '[]'));

function saveClosedAdvice() {
  localStorage.setItem('closed-advice', JSON.stringify([...closedAdvice]));
}

function windowsAdvice() {
  const { setup } = state;
  const main = mainLine();
  const changed = [];
  if (setup.changed.cableDefault) changed.push(`the ${main?.label ?? 'main line'} is the default connection`);
  if (setup.changed.keepBoth) changed.push('Wi-Fi stays connected while a cable is plugged in');
  const keepBoth = () => api('/api/setup/keep-both', {});
  return [
    setup.wifiBlocked && {
      id: 'wifi-blocked',
      kind: 'setup',
      text: `Windows is set to block Wi-Fi while a cable is plugged in, so ${wifiName()} can’t connect.`,
      action: () => actionButton('Allow Wi-Fi with the cable', 'Changing…', 'keep-both', keepBoth),
    },
    setup.cableNotDefault && main && {
      id: 'cable-default',
      kind: 'setup',
      text: `When routing is off, Windows sends your internet through another line, not the ${main.label}.`,
      action: () =>
        actionButton(`Make the ${main.label} the default`, 'Changing…', 'cable-default', () => api('/api/setup/cable-default', {})),
    },
    setup.keepBothConnected && {
      id: 'keep-both',
      kind: 'setup',
      text: `Windows may disconnect ${wifiName()} while a cable is plugged in, mostly after a restart.`,
      action: () => actionButton('Keep both connected', 'Changing…', 'keep-both', keepBoth),
    },
    changed.length > 0 && {
      id: `changed:${Number(setup.changed.cableDefault)}${Number(setup.changed.keepBoth)}`,
      kind: 'done',
      text: `Net Switch changed Windows settings: ${changed.join(', and ')}.`,
      action: () => actionButton('Undo', 'Undoing…', 'undo', () => api('/api/setup/undo', {})),
    },
  ].filter(Boolean);
}

// The advice nobody closed. A change that was undone shows again when it is
// made again; the rest stays closed, or every drop of a line would bring it back.
function openAdvice() {
  const advice = windowsAdvice();
  for (const id of closedAdvice) {
    if (!id.startsWith('changed:') || advice.some((item) => item.id === id)) continue;
    closedAdvice.delete(id);
    saveClosedAdvice();
  }
  return advice.filter((item) => !closedAdvice.has(item.id));
}

function actionButton(label, busyLabel, name, task, { quiet = false, primary = false } = {}) {
  let look = 'button';
  if (quiet) look = 'button button-quiet';
  else if (primary) look = 'button button-primary';
  return h('button', {
    class: look,
    type: 'button',
    text: busyAction === name ? busyLabel : label,
    'data-focus': name,
    'aria-disabled': busyAction ? 'true' : null,
    onclick: () => run(name, task),
  });
}

const UPDATE_BUSY_PHASES = new Set(['downloading', 'verifying', 'ready', 'preparing', 'snapshotted', 'applying', 'checking', 'rolling-back']);

function updateBusy() {
  return UPDATE_BUSY_PHASES.has(state?.updateStatus?.phase);
}

function applyUpdateButton(version, retry = false) {
  return actionButton(retry ? 'Try again' : 'Update now', 'Starting…', 'update-apply',
    () => api('/api/update/apply', { version }), { primary: !retry });
}

function availableUpdateAction(offer) {
  if (state.features?.signedUpdates) return applyUpdateButton(offer.version);
  // The same UI is retained by the frozen 0.3.x reference server. It does not
  // advertise the native installer capability, so preserve its manual flow.
  return h('a', { class: 'button button-primary', href: offer.installer, target: '_blank', rel: 'noopener noreferrer', text: 'Download', 'data-focus': 'update-download' });
}

function updateNotice() {
  const status = state.updateStatus;
  const offer = state.update;
  if (!status && !offer) return null;
  const version = status?.version ?? offer.version;
  const dismiss = (label = 'Dismiss') => actionButton(label, 'Hiding…', 'update-status-dismiss',
    () => api('/api/update/status-dismiss', { operation: status.operation }), { quiet: true });
  let node;
  switch (status?.phase) {
    case 'downloading':
      node = notice('update', `Downloading Net Switch ${version}…`);
      // The bar runs under the message, how much has come in at its end.
      node.querySelector('.notice-body').append(
        h('div', { class: 'update-download' },
          h('progress', { class: 'update-progress', 'aria-label': `Downloading Net Switch ${version}` }),
          h('span', { class: 'update-size' })),
      );
      break;
    case 'verifying':
      node = notice('update', `Checking signature for Net Switch ${version}…`, [h('span', { class: 'update-size' })]);
      break;
    case 'ready':
    case 'preparing':
    case 'snapshotted':
    case 'applying':
    case 'checking':
    case 'rolling-back':
      node = notice('update', `Installing Net Switch ${version}… Routing reconnects in a moment.`);
      break;
    case 'download-error':
      node = notice('error', `Couldn’t download Net Switch ${version}.`, [applyUpdateButton(version, true), dismiss('Not now')]);
      break;
    case 'signature-error':
      node = notice('error', `Net Switch ${version} failed its signature check and wasn’t installed.`, [dismiss()]);
      break;
    case 'rolled-back':
      node = notice('error', `Couldn’t install Net Switch ${version}. Kept ${status.previousVersion} with your settings.`,
        [applyUpdateButton(version, true), dismiss()]);
      break;
    case 'failed':
      node = notice('error', `Couldn’t install Net Switch ${version}.`, [dismiss()], status.error);
      break;
    case 'reboot-required':
      node = notice('done', `Updated to ${version}. Restart Windows when convenient to finish.`, [dismiss()]);
      break;
    default:
      if (!offer) return null;
      const manual = !offer.packageManager && !state.features?.signedUpdates;
      const message = manual
        ? `Net Switch ${offer.version} is out (you have ${state.version}). Download it and run the installer: it updates this copy and keeps your settings.`
        : `Net Switch ${offer.version} is out.${offer.packageManager ? ' Update with your package manager.' : ''}`;
      node = notice('update', message, [
        ...(!offer.packageManager ? [availableUpdateAction(offer)] : []),
        h('a', { class: 'button button-quiet', href: offer.page, target: '_blank', rel: 'noopener noreferrer', text: 'What’s new', 'data-focus': 'update-notes' }),
        actionButton('Not now', 'Hiding…', 'update-dismiss', () => api('/api/update/dismiss', { version: offer.version }), { quiet: true }),
      ]);
  }
  node.dataset.update = status?.phase ?? 'available';
  // One update notice through all its steps: it changes in place, never closes and reopens.
  node.dataset.slot = 'update';
  // Byte progress is updated in place below. It must not replace the buttons,
  // collapse Details or repeatedly announce an unchanged status sentence.
  node.dataset.noticeKey = JSON.stringify([status?.phase, status?.operation, version, status?.previousVersion, status?.error, offer?.page, offer?.packageManager, state.features?.signedUpdates]);
  if (node.dataset.kind !== 'error') node.querySelector('.notice-body p').setAttribute('role', 'status');
  return node;
}

function renderUpdateProgress() {
  const node = els.notices.querySelector('.notice-slot:not([data-leaving]) [data-update]');
  const status = state?.updateStatus;
  if (!node || !status) return;
  const size = Math.max(0, Number(status.size) || 0);
  const downloaded = Math.min(size || Infinity, Math.max(0, Number(status.downloaded) || 0));
  const number = new Intl.NumberFormat(undefined, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const label = node.querySelector('.update-size');
  if (label) label.textContent = status.phase === 'downloading'
    ? `${number.format(downloaded / MB)}${size ? ` / ${number.format(size / MB)}` : ''} MB`
    : `${number.format(size / MB)} MB`;
  const progress = node.querySelector('progress');
  if (progress) {
    if (size > 0) { progress.max = size; progress.value = downloaded; }
    else progress.removeAttribute('value');
  }
}

// The Wi-Fi line Windows' Wi-Fi settings are about, for their notices.
function wifiName() {
  const wifi = allLines().find((line) => line.kind === 'wifi');
  return wifi ? `the ${wifi.label}` : 'Wi-Fi';
}

function renderNotices() {
  const list = [];
  const updating = updateBusy();
  if (!token) {
    list.push(notice('error', 'Open Net Switch from its shortcut.'));
  } else if (outdated && !updating) {
    list.push(
      notice('error', 'This window is from an earlier session of Net Switch. Close it and open Net Switch from its shortcut.'),
    );
  } else if (unreachable && !updating) {
    list.push(notice('error', 'Net Switch isn’t running. Open it again from its shortcut.'));
  }
  if (state && ((!unreachable && !outdated) || updating)) {
    const update = updateNotice();
    if (update) list.push(update);
  }
  if (state && !unreachable && !outdated) {
    const { routing } = state;
    if (heldBy()) {
      const vpn = heldBy();
      list.push(
        notice(
          'setup',
          `${vpn[0].toUpperCase()}${vpn.slice(1)}’s kill switch blocks Net Switch, so your PC uses the VPN alone. Net Switch starts again by itself when the VPN is off. To use both at once, turn off the VPN’s kill switch.`,
          [actionButton('Try again', 'Starting…', 'retry', () => api('/api/routing', { on: true }))],
        ),
      );
    } else if (routing.status === 'error' && routing.error) {
      const [first, ...rest] = routing.error.split('\n');
      // Once Net Switch has stopped trying, Turn on in the top bar is the retry.
      const canRetry = (state.elevated || state.mode === 'proxy') && routingWanted();
      // Routing that should be on is started again by itself after a while. The
      // time is given to the minute: text that changed every second would
      // rebuild the notice, and its button, under the pointer.
      const when = routing.retryAt
        ? ` Net Switch tries again by itself${routing.retryAt - Date.now() > 60_000 ? ` at ${new Date(routing.retryAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : ' shortly'}.`
        : '';
      const failed = notice(
        'error',
        first + when,
        canRetry ? [actionButton('Try again', 'Starting…', 'retry', () => api('/api/routing', { on: true }))] : [],
        rest.join('\n') || null,
      );
      // Its retry time changes; the notice stays open meanwhile.
      failed.dataset.slot = 'routing-error';
      list.push(failed);
    }
    if (routing.status === 'on' && !routing.measuring) {
      list.push(
        notice('error', 'Speeds aren’t updating because the routing engine isn’t answering. If this lasts, restart routing.', [
          actionButton('Restart routing', 'Restarting…', 'restart', async () => {
            await api('/api/routing', { on: false });
            return api('/api/routing', { on: true });
          }),
        ]),
      );
    }
    if (routing.status === 'on') {
      for (const line of allLines()) {
        if (!isVirtualLine(line) || !line.blocked || line.exhausted) continue;
        // The notification's own words (internal/control/vpn_proxy.go).
        let what = `${line.label} is off.`;
        if (line.proxy) what = `${line.label} isn’t working.`;
        else if (line.problem === 'no internet') what = `${line.label} doesn’t reach the internet.`;
        const who = line.onlyChosen === false ? 'your apps' : 'the apps on it';
        const fallbackTarget =
          allLines().find((item) => !isVirtualLine(item) && lineUp(item) && !item.strict && !item.exhausted) ??
          primaryPhysLine();
        list.push(
          notice(
            'error',
            `${what} Net Switch is blocking ${who} so nothing leaks.`,
            fallbackTarget && fallbackTarget.id !== line.id
              ? [
                  actionButton(`Use ${fallbackTarget.label}`, 'Switching…', `fallback:${line.id}`, () =>
                    api('/api/lines/update', { id: line.id, fallback: true }),
                  ),
                ]
              : [],
          ),
        );
      }
      // A line that used up its data cap: its apps moved, and the person may want to raise it.
      for (const line of allLines()) {
        if (!line.exhausted || !line.cap) continue;
        const other = standIn(line);
        // The main line keeps going when nothing can take over, which costs data.
        const where = other
          ? `Its apps use the ${other.label} until the cap resets ${resetText(line)}.`
          : line.blocked
            ? `Its apps are paused until the cap resets ${resetText(line)}${blocksOnDrop(line) ? '' : ', because no other line can take over'}.`
            : `It’s still in use, because no other line can take over. The cap resets ${resetText(line)}.`;
        const name = isVirtualLine(line) ? line.label : `The ${line.label}`;
        const used = notice('cap', `${name} has used its ${formatData(line.cap.bytes)} for ${periodWord(line.cap)}. ${where}`, [
            h('button', {
              class: 'button',
              type: 'button',
              text: 'Change the cap',
              'aria-haspopup': 'dialog',
              'data-focus': `cap:${line.id}`,
              'aria-disabled': busyAction ? 'true' : null,
              onclick: () => {
                if (!busyAction) openLinePanel(line.id);
              },
            }),
          ]);
        // Which line its apps use can change; the notice stays open meanwhile.
        used.dataset.slot = `cap:${line.id}`;
        list.push(used);
      }
    }
    for (const { id, kind, text, action } of openAdvice()) {
      const close = closeButton(() => {
        closedAdvice.add(id);
        saveClosedAdvice();
        render();
      });
      list.push(notice(kind, text, [action(), close]));
    }
    if (state.usageError) {
      list.push(
        notice(
          'status',
          String(state.usageError).startsWith('Corrupt usage history') ? 'Saved data use was damaged and reset.' : 'Can’t save data use right now.',
        ),
      );
    }
  }
  // While a panel is open its own error line shows this. When routing itself
  // already shows its own error notice, don't stack a duplicate generic
  // routing-toggle error underneath it.
  const routingErrorShown =
    Boolean(state && !unreachable && !outdated && state.routing?.status === 'error' && state.routing?.error) &&
    (failedAction === 'routing-on' || failedAction === 'retry' || failedAction === 'restart');
  if (actionError && !panel && !routingErrorShown) {
    const close = closeButton(() => {
      actionError = null;
      failedAction = null;
      render();
    });
    list.push(notice('error', actionError, [close]));
  }

  const signature = JSON.stringify([list.map((item) => item.dataset.noticeKey ?? item.textContent), busyAction]);
  if (els.notices.dataset.signature !== signature) {
    placeNotices(list);
    els.notices.dataset.signature = signature;
  }
  renderUpdateProgress();
}

// Each notice sits in a slot kept by what it says, which opens when it comes
// and closes when it goes; one whose buttons change is redrawn in its slot.
// The window's first notices are just there, like the rest of the window.
function placeNotices(list) {
  const slots = new Map();
  for (const slot of els.notices.children) {
    if (!('leaving' in slot.dataset)) slots.set(slot.dataset.key, slot);
  }
  const kept = new Set();
  let before = null;
  for (const item of list) {
    const key = item.dataset.slot ?? item.dataset.noticeKey ?? item.textContent;
    let slot = kept.has(key) ? null : slots.get(key);
    if (slot) rebuildKeepingFocus(slot.children[0], () => [item]);
    else slot = h('div', { class: 'notice-slot', 'data-key': key, 'data-new': ready ? '' : null }, h('div', { class: 'notice-clip' }, item));
    kept.add(key);
    const next = els.notices.children[before ? [...els.notices.children].indexOf(before) + 1 : 0] ?? null;
    if (next !== slot) {
      if (slot.isConnected && els.notices.moveBefore) els.notices.moveBefore(slot, next);
      else els.notices.insertBefore(slot, next);
    }
    before = slot;
  }
  for (const [key, slot] of slots) {
    if (!kept.has(key)) closeNotice(slot);
  }
}

function closeNotice(slot) {
  if (typeof slot.animate !== 'function') {
    slot.remove();
    return;
  }
  slot.inert = true;
  slot.dataset.leaving = '';
  // Gone once it has closed, or soon anyway where nothing is drawn (a hidden window).
  const remove = () => slot.remove();
  slot.addEventListener('transitionend', (event) => {
    if (event.target === slot && event.propertyName === 'opacity') remove();
  });
  setTimeout(remove, 400);
}

// ------------------------------------------------------------ apps

// Icons are asked for with the window's key in a header, never in the
// address, and kept for the window's life: one picture per app.
const iconUrls = new Map();
function iconUrl(key) {
  if (!iconUrls.has(key)) {
    iconUrls.set(
      key,
      fetch('/api/icon?key=' + encodeURIComponent(key), { headers: { 'X-Token': token }, credentials: 'omit' })
        .then((response) => {
          if (!response.ok) throw new Error('Icon unavailable');
          return response.blob();
        })
        .then((blob) => URL.createObjectURL(blob))
        .catch(() => {
          // Asked again next time the app's row or panel is drawn.
          iconUrls.delete(key);
          return null;
        }),
    );
  }
  return iconUrls.get(key);
}

// An app's own icon, or the first letter of its name on a tile.
function appIcon(app) {
  const letter = h('span', { class: 'app-icon letter', 'aria-hidden': 'true', text: (app.name || '?').charAt(0).toUpperCase() });
  if (!app.hasIcon || !token) return letter;
  const image = h('img', { alt: '', width: 22, height: 22 });
  const holder = h('span', { class: 'app-icon', 'aria-hidden': 'true' }, image);
  iconUrl(app.key).then((url) => {
    if (url) image.src = url;
    else holder.replaceWith(letter);
  });
  return holder;
}

function createRow(app) {
  const parts = {
    icon: h('span', { class: 'row-icon' }),
    name: h('span', { class: 'row-label' }),
    badge: h('span', { class: 'badge', text: 'Skips VPN', hidden: true }),
    hiddenBadge: h('span', { class: 'badge', text: 'Hidden', hidden: true }),
    sub: h('span', { class: 'row-sub', 'data-tip-cut': '', hidden: true }),
    down: h('span', { class: 'row-down' }),
    up: uploadRate(),
    route: h('div', { class: 'row-control' }),
  };
  // The name opens the app's panel.
  parts.open = h(
    'button',
    {
      class: 'row-open',
      type: 'button',
      'aria-haspopup': 'dialog',
      'data-focus': `open:${app.key}`,
      'data-tip-cut': '',
      onclick: () => openAppPanel(app.key),
    },
    parts.name,
  );
  parts.eye = h(
    'button',
    {
      class: 'icon-button row-eye',
      type: 'button',
      'data-focus': `eye:${app.key}`,
      onclick: () => toggleHidden(currentApp(app)),
    },
    h('span', { class: 'ico', 'aria-hidden': 'true' }),
  );
  // Its speeds open it too, at the speed limit.
  parts.rates = h(
    'button',
    {
      class: 'row-rates',
      type: 'button',
      'aria-haspopup': 'dialog',
      'data-focus': `rates:${app.key}`,
      'data-tip-left': '',
      onclick: () => openLimit(currentApp(app)),
    },
    parts.down,
    parts.up,
  );
  const node = h(
    'li',
    { class: 'row', 'data-key': app.key },
    parts.icon,
    h('div', { class: 'row-name' }, h('div', { class: 'row-title' }, parts.open, parts.badge, parts.hiddenBadge, parts.eye), parts.sub),
    parts.rates,
    parts.route,
  );
  const row = { node, parts, signature: {} };
  rows.set(app.key, row);
  return row;
}

function maxKeys() {
  // Three route keys consume 240px and erase the app name at phone widths.
  // Use the existing route picker when those choices no longer fit.
  if (compactWindow.matches) return 2;
  return narrowWindow.matches ? MAX_KEYS_NARROW : MAX_KEYS;
}

// The chosen line can't carry the app right now, and why, for the tooltip
// over its red dot; null while it can.
function chosenLineTrouble(app) {
  if (!routingOn() || app.blocked || sharesLines(app)) return null;
  const home = homeLine(app);
  if (!home) return null;
  if (routeBlockedFor(app)) return `${home.label} is off. This app is blocked so nothing leaks.`;
  const other = standIn(home);
  if (other) {
    return home.exhausted
      ? `The ${home.label} has used its data cap, so this app uses the ${other.label} until the cap resets.`
      : `The ${home.label} isn’t connected, so this app uses the ${other.label} until it’s back.`;
  }
  if (!lineUp(home)) return `The ${home.label} isn’t connected.`;
  return null;
}

// The app as Net Switch last reported it; a panel's app that has left the list
// stays as it was last seen.
function currentApp(app) {
  return state?.apps.find((item) => item.key === app.key) ?? app;
}

// Sets an attribute, or removes it for null, only when that changes something.
function setAttr(node, name, value) {
  if (value === null) {
    if (node.hasAttribute(name)) node.removeAttribute(name);
  } else if (node.getAttribute(name) !== value) node.setAttribute(name, value);
}

// A line's name on an app's track, its end cut when the track is short of room.
// It keeps the width of its bold form, so choosing never nudges its neighbours.
function lineName(label) {
  return h('span', { class: 'seg-label', 'data-label': label }, h('span', { class: 'seg-text', text: label }));
}

// One choice on an app's track. Built once per set of lines; paintChoices
// marks which one is chosen. Pressing the chosen one changes nothing.
function lineKey(app, option) {
  const value = option.value ?? '';
  return h(
    'button',
    {
      class: 'seg',
      type: 'button',
      'data-focus': `key:${app.key}:${value}`,
      'data-value': value,
      'data-look': option.shared ? 'shared' : null,
      'data-color': option.shared ? null : String(option.color),
      'data-tip-cut': '',
      onclick: () => chooseLine(currentApp(app), option.value),
    },
    lineName(option.label),
  );
}

// More choices than fit side by side: one list, its dot in the chosen line's color.
function linePicker(app, options, trouble) {
  const pending = pendingLine.has(app.key);
  const waiting = pending ? pendingLine.get(app.key) : null;
  const shown = typeof waiting === 'string' ? waiting : app.blocked ? null : (choiceOf(app) ?? '');
  const chosen = options.find((option) => (option.value ?? '') === shown) ?? null;
  const select = h(
    'select',
    {
      'aria-label': `Line for ${app.name}`,
      'data-focus': `pick:${app.key}`,
      'aria-busy': pending ? 'true' : null,
      'aria-disabled': pending ? 'true' : null,
      onchange: (event) => {
        if (pending) return;
        chooseLine(app, event.target.value || null);
      },
    },
    // A cut-off app has no line chosen: the list says so until one is picked.
    chosen ? null : h('option', { value: '', text: 'Blocked', disabled: true, selected: true }),
    options.map((option) => h('option', { value: option.value ?? '', text: option.label, selected: chosen === option })),
  );
  const pick = h('div', { class: 'pick', 'data-tip': trouble }, select);
  if (!chosen) pick.dataset.look = 'plain';
  else if (chosen.shared) pick.dataset.look = 'shared';
  else pick.dataset.color = String(chosen.color);
  // As on the keys: the line keeps its color, its dot turns red.
  if (trouble) pick.dataset.down = '';
  return pick;
}

// Cuts the app off the internet, or turns it back on. paintChoices sets which.
function banButton(app) {
  return h(
    'button',
    {
      class: 'ban',
      type: 'button',
      'data-focus': `ban:${app.key}`,
      onclick: () => {
        const now = currentApp(app);
        setBlocked(now, !now.blocked);
      },
    },
    h('span', { class: 'ico', 'data-icon': 'ban', 'aria-hidden': 'true' }),
  );
}

// Marks an app's track: the chosen line, a move or cut on its way, the chosen
// line's trouble. While a move is on its way the choices are marked
// unavailable rather than disabled, so the keyboard focus stays on the one
// that was pressed; the highlight already goes where the app is headed.
function paintChoices(group, app, trouble) {
  const pending = pendingLine.has(app.key);
  const waiting = pending ? pendingLine.get(app.key) : null;
  const cutting = waiting !== null && typeof waiting === 'object' ? waiting.block : null;
  let shown = app.blocked ? null : (choiceOf(app) ?? '');
  if (typeof waiting === 'string') shown = waiting;
  else if (cutting !== null) shown = cutting ? null : (choiceOf(app) ?? '');
  let shownSeg = null;
  for (const seg of group.querySelectorAll(':scope > .seg')) {
    const value = seg.dataset.value;
    const pressed = !pending && !app.blocked && shown === value;
    if (shown === value) shownSeg = seg;
    setAttr(seg, 'data-shown', shown === value ? '' : null);
    setAttr(seg, 'aria-pressed', String(pressed));
    setAttr(seg, 'data-down', pressed && trouble ? '' : null);
    setAttr(seg, 'data-tip', pressed && trouble ? trouble : null);
    setAttr(seg, 'aria-busy', pending && waiting === value ? 'true' : null);
    setAttr(seg, 'aria-disabled', pending ? 'true' : null);
  }
  const ban = group.querySelector(':scope > .ban');
  if (ban) {
    setAttr(ban, 'data-on', (cutting ?? Boolean(app.blocked)) ? '' : null);
    setAttr(ban, 'aria-pressed', String(Boolean(app.blocked)));
    setAttr(ban, 'aria-label', app.blocked ? `Turn internet access back on for ${app.name}` : `Cut internet access for ${app.name}`);
    setAttr(ban, 'data-tip', app.blocked ? 'Internet access is cut. Pick a line to turn it back on.' : 'Cut internet access for this app');
    setAttr(ban, 'aria-busy', cutting !== null ? 'true' : null);
    setAttr(ban, 'aria-disabled', pending ? 'true' : null);
  }
  // Tab comes back to the chosen line, unless the keyboard is on the track now.
  if (!group.contains(document.activeElement)) {
    const controls = choiceControls(group);
    setChoiceStop(group, shownSeg ?? controls.find((control) => control.tagName === 'SELECT') ?? controls[0]);
  }
  placeThumb(group);
}

// The chosen line's highlight is one layer under the track that slides from
// the last choice to the new one, its color changing on the way. It is
// placed without moving when it first shows, and when the track changes size.
function placeThumb(group, instant = false) {
  const thumb = group.querySelector(':scope > .choice-thumb');
  const fill = thumb?.firstElementChild;
  if (!fill || !group.isConnected) return;
  const seg = group.querySelector(':scope > .seg[data-shown]');
  if (!seg) {
    if (instant) thumb.style.transition = 'none';
    thumb.dataset.hidden = '';
    if (instant) restoreTransition(thumb);
    return;
  }
  // Measured against the layer, which spans the track inside its padding.
  const left = seg.offsetLeft - thumb.offsetLeft;
  const right = thumb.offsetWidth - left - seg.offsetWidth;
  const clip = `inset(0 ${right}px 0 ${left}px round 7px)`;
  const look = `${clip}|${seg.dataset.look ?? ''}|${seg.dataset.color ?? ''}`;
  const hidden = 'hidden' in thumb.dataset;
  if (thumb.dataset.place === look && !hidden) return;
  const jump = instant || hidden || !thumb.dataset.place;
  if (jump) {
    thumb.style.transition = 'none';
    fill.style.transition = 'none';
  }
  fill.style.setProperty('clip-path', clip);
  setAttr(thumb, 'data-look', seg.dataset.look ?? null);
  setAttr(thumb, 'data-color', seg.dataset.color ?? null);
  thumb.dataset.place = look;
  if (instant) delete thumb.dataset.hidden;
  if (jump) restoreTransition(thumb, fill);
  // Shown again after a cut: placed at once, then faded in.
  delete thumb.dataset.hidden;
}

// Applies what was just set without a transition, then gives the transitions back.
function restoreTransition(...nodes) {
  void nodes[0].offsetWidth;
  for (const node of nodes) node.style.removeProperty('transition');
}

const choiceSizes = typeof ResizeObserver === 'function'
  ? new ResizeObserver((entries) => {
      for (const { target } of entries) {
        if (target.isConnected) placeThumb(target, true);
        else choiceSizes.unobserve(target);
      }
    })
  : null;

// The app's own line is a VPN or proxy line that is blocked right now.
function routeBlockedFor(app) {
  const home = !sharesLines(app) ? homeLine(app) : null;
  return Boolean(routingOn() && home && isVirtualLine(home) && home.blocked && !home.exhausted);
}

// The app's line choice: Shared and each line side by side (or a list when
// more choices than that fit), then the cut-off button. An app Net Switch
// can't close connections for, such as a Windows service, can't be cut off:
// it keeps the button's room, so the choices line up with the other rows.
function lineControl(app, options, useList) {
  if (!app.switchable) {
    return [
      h('span', {
        class: 'cant-move',
        text: 'Can’t be moved',
        'data-tip': `Net Switch can’t tell which program this is. It’s often a virtual machine${onLinux() ? ' or a container' : ', WSL or Docker'}.`,
      }),
    ];
  }
  const trouble = chosenLineTrouble(app);
  const canCut = Boolean(app.reconnectable);
  const choices = useList
    ? [linePicker(app, options, trouble)]
    : [h('span', { class: 'choice-thumb', 'aria-hidden': 'true', 'data-hidden': '' }, h('i')), ...options.map((option) => lineKey(app, option))];
  const group = h('div', { class: 'choice', role: 'toolbar', 'aria-label': `Line for ${app.name}` }, choices, canCut ? banButton(app) : null);
  paintChoices(group, app, trouble);
  choiceSizes?.observe(group);
  return [group, canCut ? null : h('span', { class: 'ban-space', 'aria-hidden': 'true' })];
}

// Each row's choices are one Tab stop, so 30 apps don't take 150 presses to
// get past: Tab lands on the chosen line, the arrow keys move between the
// lines and the cut-off button, and Enter or Space picks. Moving never picks,
// since a pick moves the app's connections.
function choiceControls(group) {
  return [...group.querySelectorAll(':scope > .seg, :scope > .pick > select, :scope > .ban')];
}

function setChoiceStop(group, stop) {
  for (const control of choiceControls(group)) {
    const index = control === stop ? 0 : -1;
    if (control.tabIndex !== index) control.tabIndex = index;
  }
}

// On every track: the app rows and an app's panel.
function startChoiceKeys() {
  document.addEventListener('keydown', (event) => {
    const group = event.target.closest?.('.choice');
    const step = { ArrowLeft: -1, ArrowRight: 1, Home: -Infinity, End: Infinity }[event.key];
    if (!group || step === undefined || event.altKey || event.ctrlKey || event.metaKey) return;
    const controls = choiceControls(group);
    const at = controls.indexOf(event.target);
    if (at === -1) return;
    event.preventDefault();
    const next = Number.isFinite(step) ? controls[Math.min(Math.max(at + step, 0), controls.length - 1)] : controls.at(step < 0 ? 0 : -1);
    next.focus();
  });
  // The control last moved to stays the stop, until the keyboard leaves the track.
  document.addEventListener('focusin', (event) => {
    const group = event.target.closest?.('.choice');
    if (group && choiceControls(group).includes(event.target)) setChoiceStop(group, event.target);
  });
}

// An app Net Switch can tell apart has a panel for its line and places.
function hasPanel(app) {
  return Boolean(app.switchable && pinTarget(app));
}

function canHide(app) {
  // Old Linux entries that can't identify one app can only be cleared.
  return hasPanel(app) && !app.unlisted && (app.hidden || !app.pinNeedsReselection);
}

// "2 places on Wi-Fi stick", with a dot per line they use; null without places.
function placesSummary(app) {
  const places = app.places ?? [];
  if (!places.length) return null;
  const used = allLines().filter((line) => places.some((place) => place.line === line.id));
  const count = places.length === 1 ? '1 place' : `${places.length} places`;
  const where = used.length === 1 ? used[0].label : `${used.length} lines`;
  return { text: `${count} on ${where}`, colors: used.map((line) => colorOf(line.id)) };
}

// "port 443" or "ports 27015-27030"; empty for any port.
function portText(place) {
  if (!place.port) return '';
  return `${place.port.includes('-') ? 'ports' : 'port'} ${place.port}`;
}

// A place in one line, for its controls' names: "callofduty.com",
// "1.1.1.1 · port 53", "Any site · ports 27015-27030".
function placeLabel(place) {
  return [place.site || 'Any site', portText(place)].filter(Boolean).join(' · ');
}

// The folder an app's file is in, as short as it can be to tell the app from
// others with its name: "2.1.4" or "Beta\bin". Empty when no other has the name.
function tellingFolder(app) {
  const separator = app.path?.includes('/') ? '/' : '\\';
  const folders = (item) => item.path.split(separator).slice(0, -1);
  const others = state.apps.filter((item) => item.key !== app.key && item.name === app.name && item.path).map(folders);
  if (!app.path || !others.length) return '';
  const own = folders(app);
  for (let count = 1; count <= own.length; count += 1) {
    const end = own.slice(-count).join(separator);
    if (!others.some((other) => other.slice(-count).join(separator) === end)) return end;
  }
  return '';
}

function updateRow(row, app, options, useList, inGroup) {
  const { parts } = row;
  const iconSignature = `${app.hasIcon}|${app.name}`;
  if (row.signature.icon !== iconSignature) {
    parts.icon.replaceChildren(appIcon(app));
    row.signature.icon = iconSignature;
  }
  setText(parts.name, app.name);
  setAttr(parts.open, 'data-tip', app.path || null);
  parts.open.disabled = !hasPanel(app);
  parts.eye.hidden = !canHide(app);
  parts.hiddenBadge.hidden = !app.hidden || inGroup;
  setAttr(row.node, 'data-hidden', app.hidden ? '' : null);
  setAttr(row.node, 'data-held', app.hidden && !inGroup && !filterText ? '' : null);
  setAttr(parts.eye, 'aria-label', app.hidden ? `Show ${app.name} in the list` : `Hide ${app.name} from the list`);
  setAttr(parts.eye, 'data-tip', app.hidden ? 'Show in the list' : 'Hide from the list');
  setAttr(parts.eye, 'aria-disabled', busyAction ? 'true' : null);
  if (app.blocked) row.node.dataset.blocked = '';
  else delete row.node.dataset.blocked;

  const main = mainLine();
  const pinned = pinnedLine(app);
  const skipsVpn = Boolean(main?.vpn && main.onlyChosen === false && pinned && !pinned.vpn);
  parts.badge.hidden = !skipsVpn;

  // Under the name: its folder when another app has the same name, its speed
  // limit, where its places go, and UDP a proxy line refused. A cut-off app has
  // no speed to limit.
  const folder = tellingFolder(app);
  const limited = Boolean(app.limit?.on) && !app.blocked;
  const pausedLimit = Boolean(app.limit) && !app.limit.on && !app.blocked;
  const limit = limited ? `Limited to ${limitText(app.limit)}` : pausedLimit ? `Limit paused (${limitText(app.limit)})` : '';
  const places = placesSummary(app);
  const udpDrop = Number(app.unsupportedUdp) || 0;
  const udpText = udpDrop > 0 ? `${udpDrop} UDP refused · TCP-only proxy` : '';
  const subSignature = JSON.stringify([folder, limit, places, udpText]);
  if (row.signature.sub !== subSignature) {
    const lead = [folder && `Folder ${folder}`, limit].filter(Boolean).join(' · ');
    const rest = [places?.text, udpText].filter(Boolean).join(' · ');
    parts.sub.hidden = !lead && !rest;
    parts.sub.replaceChildren(
      lead && rest ? `${lead} · ` : lead,
      ...(places?.colors ?? []).map((color) => h('span', { class: 'place-dot', 'data-color': String(color), 'aria-hidden': 'true' })),
      rest,
    );
    row.signature.sub = subSignature;
  }

  // Its speeds, or "Blocked" while it is cut off. Without current measurements
  // show nothing rather than a false zero.
  const current = measuring();
  setText(parts.down, app.blocked ? 'Blocked' : current ? formatRate(app.rate.down) : '');
  setUpload(parts.up, current && !app.blocked ? formatRate(app.rate.up) : '');
  parts.rates.disabled = !hasPanel(app) || Boolean(app.blocked) || !current;
  setAttr(parts.rates, 'data-tip', limited || pausedLimit ? 'Change its limit' : 'Limit its speed');
  setAttr(
    parts.rates,
    'aria-label',
    parts.rates.disabled ? null : `${limited || pausedLimit ? `Change ${app.name}’s limit` : `Limit ${app.name}’s speed`}, now ${appRateText(app)}`,
  );
  const idle = !current || (app.rate.down < 1 && app.rate.up < 1);
  if (idle) row.node.dataset.idle = '';
  else delete row.node.dataset.idle;

  // The track is built once per set of lines and marked in place, so its
  // highlight can slide; the list (when the choices don't fit) is rebuilt.
  const inPlace = app.switchable && !useList;
  const trouble = chosenLineTrouble(app);
  const keysSignature = JSON.stringify([
    app.switchable,
    app.reconnectable,
    options,
    useList,
    app.name,
    ...(inPlace ? [] : [Boolean(app.blocked), choiceOf(app), trouble, pendingLine.get(app.key) ?? null]),
  ]);
  if (row.signature.keys !== keysSignature) {
    rebuildKeepingFocus(parts.route, () => lineControl(app, options, useList), `key:${app.key}:${choiceOf(app) ?? ''}`);
    row.signature.keys = keysSignature;
  } else if (inPlace) {
    const group = parts.route.querySelector(':scope > .choice');
    if (group) paintChoices(group, app, trouble);
  }
}

// The list and Add an app search the same names, including program filenames.
function matchesApp(app, query) {
  const file = app.path?.split(/[\\/]/).pop();
  return [app.name, file, app.identity].some((name) => name?.toLowerCase().includes(query));
}

function filterApps() {
  hideTip();
  filterText = els.filter.value.trim().toLowerCase();
  els.clearFilter.hidden = !els.filter.value;
  els.apps.scrollTop = 0;
  renderApps();
}

function clearFilter() {
  els.filter.value = '';
  els.filter.focus();
  filterApps();
}

// Keep a just-hidden app under the pointer for a second click to undo it.
const heldHides = new Set();
function toggleHidden(app) {
  if (busyAction) return;
  if (!app.hidden && !panel && !filterText && listHeld()) heldHides.add(app.key);
  else heldHides.delete(app.key);
  return run('app-hidden', () => api('/api/app-hidden', { path: pinTarget(app), hidden: !app.hidden }));
}

function toggleHiddenGroup() {
  heldHides.clear();
  hiddenOpen = !hiddenOpen;
  renderApps();
  if (!hiddenOpen) return;
  // The sticky button can be far above its actual place in the list. Measure
  // from the first app below it to reveal the group with the least scrolling.
  const list = els.apps;
  const first = hiddenGroup.node.nextElementSibling;
  const start = first.getBoundingClientRect().top - list.getBoundingClientRect().top - hiddenGroup.node.offsetHeight;
  if (start > 0) list.scrollTop += Math.min(list.scrollHeight - list.clientHeight - list.scrollTop, start);
}

function createHiddenGroup() {
  const title = h('span', { class: 'hidden-title' });
  const down = h('span');
  const up = uploadRate();
  const metered = h('span', { class: 'hidden-meter' });
  const button = h(
    'button',
    {
      type: 'button',
      class: 'hidden-toggle',
      onclick: toggleHiddenGroup,
    },
    h('span', { class: 'ico', 'aria-hidden': 'true' }),
    title,
    h('span', { class: 'row-rates' }, down, up),
    metered,
  );
  return { node: h('li', { class: 'hidden-group' }, button), button, title, down, up, metered };
}

const hiddenGroup = createHiddenGroup();

function updateHiddenGroup(hidden) {
  const { button, title, down, up, metered } = hiddenGroup;
  setAttr(button, 'aria-expanded', String(hiddenOpen));
  setText(title, hidden.length === 1 ? '1 hidden app' : `${hidden.length} hidden apps`);
  const current = measuring();
  const sum = (read) => hidden.reduce((total, app) => total + read(app), 0);
  setText(down, current ? formatRate(sum((app) => app.rate.down)) : '');
  setUpload(up, current ? formatRate(sum((app) => app.rate.up)) : '');

  // Shared apps can use several lines at once. Count only the bytes actually
  // carried on metered lines, in both directions, regardless of the app's choice.
  const lines = allLines().filter((line) => line.metered);
  const used = current
    ? lines.reduce((total, { id }) => total + sum((app) => (app.lineDown[id] ?? 0) + (app.lineUp[id] ?? 0)), 0)
    : 0;
  const label = lines.length === 1 ? lines[0].label : 'Metered';
  setText(metered, used ? `${label} · ${formatRate(used)}` : '');
  setAttr(metered, 'data-tip', used ? `Downloads and uploads on ${listText(lines.map((line) => line.label))}` : null);
}

// Cut-off apps sit at the bottom; the rest by how much they use, busiest first.
function sortApps(apps) {
  return [...apps].sort(
    (a, b) => Number(Boolean(a.blocked)) - Number(Boolean(b.blocked)) || b.sortScore - a.sortScore || a.name.localeCompare(b.name),
  );
}

// While the pointer is over the list or the keyboard is in it, the rows hold
// their places, so a row never moves under the mouse and a second click on the
// cut-off button undoes the first; new apps join at the bottom meanwhile. A
// clicked button keeps the focus after the pointer leaves, so only a focus the
// keyboard put there, in the window in front, counts.
let pointerInList = false;

function listHeld() {
  return pointerInList || (document.hasFocus() && els.apps.querySelector(':focus-visible') !== null);
}

function startListHold() {
  els.apps.addEventListener('pointerenter', (event) => {
    pointerInList = event.pointerType !== 'touch';
  });
  els.apps.addEventListener('pointerleave', () => {
    pointerInList = false;
    if (heldHides.size && !listHeld()) renderApps();
  });
}

function listOrder(apps, byKey) {
  const now = Date.now();
  const known = new Set(order);
  const unseen = apps.filter((app) => !known.has(app.key));
  const held = listHeld();
  if (!held || filterText) heldHides.clear();
  if (!held && !filterText && (unseen.length > 0 || now - lastSortAt > RESORT_MS)) {
    order = sortApps(apps).map((app) => app.key);
    lastSortAt = now;
  } else if (unseen.length > 0) {
    order = [...order, ...sortApps(unseen).map((app) => app.key)];
  }
  order = order.filter((key) => byKey.has(key));

  if (filterText) return order.filter((key) => matchesApp(byKey.get(key), filterText));
  const hidden = apps.filter((app) => app.hidden);
  if (!hidden.length) {
    hiddenOpen = false;
    return order;
  }
  updateHiddenGroup(hidden);
  const visible = [];
  const grouped = [];
  for (const key of order) {
    if (!byKey.get(key).hidden || heldHides.has(key)) visible.push(key);
    else if (hiddenOpen) grouped.push(key);
  }
  // The group button occupies its own row, without taking an app key.
  return [...visible, null, ...grouped];
}

function renderApps() {
  const apps = state.apps;
  const byKey = new Map(apps.map((app) => [app.key, app]));
  const visible = listOrder(apps, byKey);
  const groupAt = visible.indexOf(null);
  const shown = new Set(visible);
  // Rows that change places glide there (FLIP): where each one is now, then
  // from there to its new place. Gone rows go at once; the rest close up.
  const moving = [...els.apps.children].some((node, index) => (node.dataset.key ?? null) !== visible[index]);
  const glide = ready && moving && !filterText && canMove() && !els.apps.hidden;
  const before = new Map();
  if (glide) {
    for (const [key, row] of rows) before.set(key, row.node.getBoundingClientRect().top);
    for (const row of rows.values()) row.glide?.cancel();
  }

  if (groupAt < 0) hiddenGroup.node.remove();
  for (const [key, row] of rows) {
    if (!shown.has(key)) {
      row.node.remove();
      rows.delete(key);
    }
  }
  const options = lineOptions();
  const useList = options.length > maxKeys();
  const added = [];
  visible.forEach((key, index) => {
    let row = hiddenGroup;
    if (key !== null) {
      const app = byKey.get(key);
      row = rows.get(key);
      if (!row) {
        row = createRow(app);
        added.push(row);
      }
      updateRow(row, app, options, useList, groupAt >= 0 && index > groupAt);
    }
    const next = els.apps.children[index] ?? null;
    if (next === row.node) return;
    // A move keeps the row's focus and running transitions where the browser can.
    if (row.node.isConnected && els.apps.moveBefore) els.apps.moveBefore(row.node, next);
    else els.apps.insertBefore(row.node, next);
  });

  if (glide) {
    for (const [key, top] of before) {
      const row = rows.get(key);
      const shift = row ? top - row.node.getBoundingClientRect().top : 0;
      if (Math.abs(shift) < 1) continue;
      row.glide = animateNode(row.node, [{ transform: `translateY(${shift}px)` }, { transform: 'none' }], 250, '--ease-in-out');
    }
  }
  // A new app fades in; the list's first apps just appear with the window.
  if (ready) {
    for (const row of added) animateNode(row.node, [{ opacity: 0 }, { opacity: 1 }], 150, '--ease-out');
  }
  renderEmpty(visible.length === 0);
}

// What the list says instead of apps: routing off, paused by a VPN, starting or stopping, or no app online.
let startingSince = null;
function renderEmpty(isEmpty) {
  // Stopped for good after failing reads as off: every app uses Windows' connection.
  const status = state.routing.status === 'error' && !routingWanted() ? 'off' : state.routing.status;
  startingSince = status === 'starting' ? (startingSince ?? Date.now()) : null;
  const held = heldBy() !== null;
  let signature = '';
  let text = '';
  if (held) {
    signature = 'held';
    text = 'Routing is paused. Every app uses your VPN.';
  } else if (status === 'off' && routingWanted() && allLines().length === 0) {
    signature = 'no line';
    text = 'Net Switch has no line yet. Add one above, and routing starts by itself.';
  } else if (status === 'off') {
    signature = 'off';
    text = `Routing is off. Every app uses ${normalConnection()}.`;
  } else if (status === 'starting' && Date.now() - startingSince > 10_000) {
    signature = 'starting slowly';
    text = 'Still starting. This can take longer while your PC is busy. Your internet works meanwhile.';
  } else if (status === 'starting') {
    signature = 'starting';
    text = 'Starting routing…';
  } else if (status === 'stopping') {
    signature = 'stopping';
    text = 'Turning off routing…';
  }
  els.listMessage.hidden = signature === '';
  if (els.listMessage.dataset.signature !== signature) {
    els.listMessage.replaceChildren(...(text ? [h('p', { text })] : []));
    els.listMessage.dataset.signature = signature;
  }
  // While routing is off the apps' choices still count, but the list makes way for why nothing moves.
  els.apps.hidden = status === 'off' || held || isEmpty;
  els.listSearch.hidden = status === 'off' || held;
  const showEmpty = isEmpty && status === 'on' && !held;
  els.empty.hidden = !showEmpty;
  if (!showEmpty) return;
  const query = filterText ? els.filter.value.trim() : '';
  const signatureEmpty = JSON.stringify([query, els.addApp.hidden, appMenu()]);
  if (els.empty.dataset.signature !== signatureEmpty) {
    const message = query ? `No app matches “${query}”.` : 'No app is using the internet right now.';
    els.empty.replaceChildren(h('p', { text: message }));
    if (query && !els.addApp.hidden) {
      els.empty.append(h('button', {
        class: 'button', type: 'button', text: `Look in the ${appMenu()}`, 'aria-haspopup': 'dialog',
        onclick: () => openAppsPanel(query),
      }));
    }
    els.empty.dataset.signature = signatureEmpty;
  }
}

// ------------------------------------------------------------ side panel

// Rebuilds a part of the window without losing the keyboard's place in it:
// the element with the same data-focus gets the focus back, and a text field
// its caret.
function rebuildKeepingFocus(container, build, fallbackKey = null) {
  const active = document.activeElement;
  const inside = active && active !== document.body && container.contains(active);
  const key = inside ? (active.dataset.focus ?? fallbackKey) : null;
  let selection = null;
  if (inside && typeof active.selectionStart === 'number') selection = [active.selectionStart, active.selectionEnd];
  container.replaceChildren(...build().filter((child) => child !== null && child !== undefined && child !== false));
  if (!key) return;
  // A control that is gone (Make main line, once the line is main) hands the
  // focus to the panel's Close, so it never drops out of the panel.
  const next =
    container.querySelector(`[data-focus="${CSS.escape(key)}"]`) ??
    (key === fallbackKey ? container.querySelector('button:not(:disabled), select:not(:disabled)') : null) ??
    (container === els.panel ? container.querySelector('[data-focus="close"]') : null);
  if (!next) return;
  next.focus();
  if (selection && typeof next.setSelectionRange === 'function') {
    try {
      next.setSelectionRange(...selection);
    } catch {
      // Not every field keeps a caret.
    }
  }
}

function openSettingsPanel() {
  panel = { kind: 'settings' };
  drafts.probeTargets = null;
  actionError = null;
  failedAction = null;
  render();
}

function openAppPanel(key) {
  panel = { kind: 'app', key };
  placeDraft = null;
  drafts.limit = null;
  actionError = null;
  failedAction = null;
  render();
}

function openWantedSettings() {
  if (!wantSettings || !state) return;
  wantSettings = false;
  if (panel?.kind !== 'settings') openSettingsPanel();
}

// The tray's Change button asks for an app's panel, sometimes before the
// window has its first reading.
function openWantedApp() {
  if (!wantedApp || !state) return;
  const app = knownApp(wantedApp);
  wantedApp = null;
  if (app && hasPanel(app)) openAppPanel(app.key);
}

// Opens an app's panel with its download limit ready to type in.
function openLimit(app) {
  openAppPanel(app.key);
  if (app.limit?.on) focusLimit();
  else startLimit(app);
}

function openAppsPanel(query = '') {
  panel = { kind: 'apps' };
  appQuery = query;
  pickedApp = null;
  actionError = null;
  failedAction = null;
  render();
  if (query) els.panel.querySelector('#app-search').focus();
  loadInstalled();
}

// Asked each time the panel opens, since a program may have been installed
// meanwhile. The list from before stays on screen until the new one is there.
async function loadInstalled() {
  if (loadingInstalled) return;
  loadingInstalled = true;
  installedError = null;
  render();
  try {
    const answer = await api('/api/installed-apps');
    installed = Array.isArray(answer) ? answer : (answer?.apps ?? []);
  } catch (error) {
    if (!installed) installedError = error.message;
  } finally {
    loadingInstalled = false;
    render();
  }
}

// The app Net Switch already knows by this name or program path. Windows
// paths ignore case; a Linux app's own name doesn't.
function knownApp(path) {
  return state.apps.find(
    (item) => item.identity === path || item.key === path || (path.includes('\\') ? item.path.toLowerCase() === path.toLowerCase() : item.path === path),
  );
}

// The line an app is on already: null for none, 'blocked' while it is cut off.
function lineOfPath(path) {
  const app = knownApp(path);
  if (app?.blocked) return 'blocked';
  return app?.line ? lineById(app.line) : null;
}

// Puts an app from the Start menu on a line, or cuts it off, before it runs.
async function pickInstalledLine(appTarget, change) {
  if (busyAction) return;
  const ok = await run('add-app', () => api('/api/app-line', { path: appTarget, ...change }));
  if (ok) closePanel();
}

function buildAppsPanel() {
  const busy = Boolean(busyAction);
  const query = appQuery.trim().toLowerCase();
  const search = h(
    'div',
    { class: 'search' },
    h('span', { class: 'ico', 'data-icon': 'search', 'aria-hidden': 'true' }),
    h('input', {
      id: 'app-search',
      class: 'input',
      type: 'search',
      placeholder: 'Search',
      autocomplete: 'off',
      spellcheck: 'false',
      'aria-label': 'Search the apps',
      'aria-controls': 'app-choices',
      'data-focus': 'app-search',
      value: appQuery,
      oninput: (event) => {
        appQuery = event.target.value;
        render();
      },
    }),
  );

  let body;
  if (installedError) {
    body = h(
      'div',
      { class: 'apps-message' },
      h('p', { text: installedError }),
      h('button', {
        class: 'button',
        type: 'button',
        'data-focus': 'apps-retry',
        text: 'Try again',
        onclick: () => loadInstalled(),
      }),
    );
  } else if (!installed) {
    body = h('p', { class: 'apps-message', role: 'status', text: `Looking for apps in the ${appMenu()}…` });
  } else {
    const shown = installed.filter((app) => !query || matchesApp(app, query));
    body = shown.length
      ? h(
          'ul',
          { id: 'app-choices', class: 'app-choices', 'aria-label': `Apps in the ${appMenu()}` },
          shown.map((app) => {
            // A sandboxed Linux app goes by its own name; any other by its program path.
            const appTarget = app.identity ?? app.path;
            const picked = pickedApp === appTarget;
            const current = lineOfPath(appTarget);
            const cut = current === 'blocked';
            const where = cut ? 'Blocked' : current ? `On the ${current.label}` : null;
            return h(
              'li',
              { class: 'app-choice', 'data-picked': picked ? '' : null },
              h(
                'button',
                {
                  class: 'app-choice-name',
                  type: 'button',
                  'data-focus': `app-choice:${appTarget}`,
                  'aria-expanded': String(picked),
                  onclick: () => {
                    pickedApp = picked ? null : appTarget;
                    render();
                  },
                },
                // The icon endpoint takes the program path as its key too.
                appIcon({ name: app.name, key: app.key ?? app.path, hasIcon: Boolean(app.hasIcon) }),
                h('span', { class: 'app-choice-label', text: app.name }),
                where ? h('span', { class: 'app-choice-line', text: where }) : null,
              ),
              picked
                ? h(
                    'div',
                    { class: 'choice', role: 'group', 'aria-label': `Line for ${app.name}` },
                    allLines().map((line, index) =>
                      h(
                        'button',
                        {
                          class: 'seg',
                          type: 'button',
                          'data-color': String(index % PALETTE_SIZE),
                          'data-focus': `app-line:${appTarget}:${line.id}`,
                          'data-shown': !cut && current?.id === line.id ? '' : null,
                          'data-tip-cut': '',
                          'aria-pressed': String(!cut && current?.id === line.id),
                          'aria-disabled': busy ? 'true' : null,
                          onclick: () => {
                            if (cut || current?.id !== line.id) pickInstalledLine(appTarget, { line: line.id });
                          },
                        },
                        lineName(line.label),
                      ),
                    ),
                    h(
                      'button',
                      {
                        class: 'ban',
                        type: 'button',
                        'data-focus': `app-line:${appTarget}:block`,
                        'data-tip': cut ? 'Internet access is cut. Pick a line to turn it back on.' : 'Cut internet access for this app',
                        'aria-label': cut ? `Turn internet access back on for ${app.name}` : `Cut internet access for ${app.name}`,
                        'aria-pressed': String(cut),
                        'aria-disabled': busy ? 'true' : null,
                        onclick: () => pickInstalledLine(appTarget, { block: !cut }),
                      },
                      h('span', { class: 'ico', 'data-icon': 'ban', 'aria-hidden': 'true' }),
                    ),
                  )
                : null,
            );
          }),
        )
      : h('p', { class: 'apps-message', text: query ? `No app in the ${appMenu()} matches that.` : `No apps were found in the ${appMenu()}.` });
  }

  return [
    panelHead('Add an app', 'Choose its line before it starts', 'add'),
    h('div', { class: 'panel-body' }, panelError(), h('section', { class: 'panel-section apps-section' }, search, body)),
  ];
}

// A new place goes to the first line the app isn't on.
function newPlaceDraft(app) {
  const home = homeLine(app);
  const line = allLines().find((item) => item.id !== home?.id) ?? allLines()[0];
  return { site: '', port: '', line: line?.id ?? null };
}

function changePlace(app, place, index, changes) {
  return run(`app-place:${index}`, () =>
    api('/api/app-places', { path: pinTarget(app), site: place.site, port: place.port, ...changes }),
  );
}

async function addPlace(app) {
  if (busyAction) return;
  const ok = await run('app-place', async () => {
    const result = await api('/api/app-places', {
      path: pinTarget(app),
      site: placeDraft.site.trim(),
      port: placeDraft.port.trim(),
      line: placeDraft.line,
    });
    // Emptied before the panel is drawn again, so the boxes are ready for the next one.
    placeDraft.site = '';
    placeDraft.port = '';
    return result;
  });
  if (!ok) focusField('place');
}

// One place: where, its line, and a way to remove it.
function placeRow(app, place, index) {
  const busy = Boolean(busyAction);
  const label = placeLabel(place);
  const pick = h(
    'div',
    { class: 'pick', 'data-color': String(colorOf(place.line)) },
    h(
      'select',
      {
        'aria-label': `Line for ${label}`,
        'data-focus': `place-line:${index}`,
        'aria-busy': busyAction === `app-place:${index}` ? 'true' : null,
        'aria-disabled': busy ? 'true' : null,
        onchange: (event) => {
          if (busyAction) {
            event.target.value = place.line;
            return;
          }
          changePlace(app, place, index, { line: event.target.value });
        },
      },
      allLines().map((line) => h('option', { value: line.id, text: line.label, selected: line.id === place.line })),
    ),
  );
  const remove = h(
    'button',
    {
      class: 'icon-button',
      type: 'button',
      'aria-label': `Remove ${label}`,
      'data-tip': 'Remove',
      'data-focus': `place-remove:${index}`,
      'aria-disabled': busy ? 'true' : null,
      onclick: async () => {
        if (busyAction) return;
        await changePlace(app, place, index, { remove: true });
        // The last place is gone: the keyboard goes on to the box for a new one.
        if (document.activeElement === els.panel.querySelector('[data-focus="close"]')) focusField('place');
      },
    },
    h('span', { class: 'ico', 'data-icon': 'close', 'aria-hidden': 'true' }),
  );
  // The site, and its ports under it, so a long name never hides them.
  const where = h(
    'span',
    { class: 'place-where' },
    h('span', { class: place.site ? 'place-site' : 'place-site place-any', translate: place.site ? 'no' : null, text: place.site || 'Any site' }),
    place.port ? h('span', { class: 'place-port', text: portText(place) }) : null,
  );
  return h('li', { class: 'place' }, where, pick, remove);
}

// A limit as its two boxes hold it.
function limitBoxes(limit) {
  const [down, downUnit] = limit?.down ? limitParts(limit.down) : ['', 'MB/s'];
  const [up, upUnit] = limit?.up ? limitParts(limit.up) : ['', 'KB/s'];
  return { down, downUnit, up, upUnit };
}

// What a box says in bytes per second: null while it is empty, which is no
// limit, and NaN for no number.
function limitBytes(boxes, way) {
  const typed = boxes[way].trim().replace(',', '.');
  return typed ? Math.round(Number(typed) * (boxes[`${way}Unit`] === 'MB/s' ? MB : KB)) : null;
}

// Whether Save has something to do: the boxes say something the app isn't held to.
function limitChanged(app) {
  if (!drafts.limit) return false;
  return ['down', 'up'].some((way) => limitBytes(drafts.limit, way) !== ((app.limit?.on && app.limit[way]) || null));
}

function focusLimit() {
  const box = els.panel.querySelector('[data-focus="limit-down"]');
  box?.focus();
  box?.select();
}

// Turns the limit on in the panel only: nothing is held until Save. It starts
// at the app's last limit or, the first time, at half of what it downloads now.
function startLimit(app) {
  const half = measuring() ? app.rate.down / 2 : 0;
  drafts.limit = limitBoxes(app.limit);
  if (!app.limit && half >= 10 * KB) {
    const [down, downUnit] = rateParts(half);
    Object.assign(drafts.limit, { down, downUnit, half: true });
  }
  actionError = null;
  failedAction = null;
  render();
  focusLimit();
}

function toggleLimit(app) {
  const started = drafts.limit !== null;
  if (!started && !app.limit) {
    startLimit(app);
    return;
  }
  drafts.limit = null;
  if (started && !app.limit?.on) {
    actionError = null;
    failedAction = null;
    render();
  } else {
    run('app-limit-switch', () => api('/api/app-limit', { path: pinTarget(app), on: !app.limit.on }));
  }
}

async function saveLimit(app) {
  if (busyAction || !limitChanged(app)) return;
  // What isn't a number goes as typed, so Net Switch says what is wrong with it.
  const [down, up] = ['down', 'up'].map((way) => {
    const bytes = limitBytes(drafts.limit, way);
    return bytes === null || Number.isFinite(bytes) ? bytes : drafts.limit[way];
  });
  const none = down === null && up === null;
  const ok = await run('app-limit', async () => {
    const result = await api('/api/app-limit', { path: pinTarget(app), down, up });
    // Before the panel is drawn again: the boxes show what was saved, and an
    // app that leaves the list with its limit keeps none.
    drafts.limit = null;
    if (none && panel?.app) panel.app.limit = null;
    return result;
  });
  if (!ok) focusField('limit');
  else if (none) els.panel.querySelector('[data-focus="app-limit"]')?.focus();
}

function limitHelp(app) {
  if (drafts.limit?.half) return `Download starts at half of what ${app.name} uses now.`;
  if (app.limit && !app.limit.on && !drafts.limit) return `Turn it on to go back to ${limitText(app.limit)}.`;
  // Windows services: one program for many, which can't be cut off either.
  if (!app.reconnectable) return 'Windows Update and the rest of Windows share it.';
  return app.limit || drafts.limit ? null : `Keeps ${app.name} from slowing down everything else.`;
}

// One direction: the number, and its unit in the same box.
function limitField(app, way, boxes, save) {
  const name = way === 'down' ? 'Download' : 'Upload';
  const change = (changes) => {
    drafts.limit = { ...(drafts.limit ?? boxes), ...changes };
    if (fieldFailed('limit')) {
      actionError = null;
      failedAction = null;
    }
    markUnavailable(save, Boolean(busyAction) || !limitChanged(currentApp(app)));
  };
  return h(
    'div',
    { class: 'place-col' },
    h('label', { class: 'place-label', for: `limit-${way}`, text: name }),
    h(
      'div',
      { class: 'limit-box' },
      h('input', {
        id: `limit-${way}`,
        class: 'input',
        type: 'text',
        inputmode: 'decimal',
        name: way,
        placeholder: 'No limit',
        autocomplete: 'off',
        'data-focus': `limit-${way}`,
        'aria-invalid': failedAction === `app-limit:${way}` ? 'true' : null,
        'aria-describedby': fieldFailed('limit') ? 'limit-error' : null,
        value: boxes[way],
        oninput: (event) => change({ [way]: event.target.value }),
      }),
      h(
        'div',
        { class: 'pick', 'data-look': 'plain' },
        h(
          'select',
          { 'aria-label': `${name} unit`, 'data-focus': `limit-${way}-unit`, onchange: (event) => change({ [`${way}Unit`]: event.target.value }) },
          ['KB/s', 'MB/s'].map((unit) => h('option', { value: unit, text: unit, selected: unit === boxes[`${way}Unit`] })),
        ),
      ),
    ),
  );
}

function buildLimitSection(app, busy) {
  const on = drafts.limit !== null || Boolean(app.limit?.on);
  const boxes = drafts.limit ?? limitBoxes(app.limit);
  const save = h('button', {
    class: 'button',
    type: 'submit',
    'data-focus': 'limit-save',
    text: busyAction === 'app-limit' ? 'Saving…' : 'Save',
    'aria-disabled': busy || !limitChanged(app) ? 'true' : null,
  });
  return h(
    'section',
    { class: 'panel-section' },
    switchRow({
      id: 'app-limit',
      name: 'Speed limit',
      help: limitHelp(app),
      checked: on,
      busy: busyAction === 'app-limit-switch',
      disabled: busy,
      onToggle: () => toggleLimit(currentApp(app)),
    }),
    on
      ? h(
          'form',
          {
            class: 'limit-form',
            onsubmit: (event) => {
              event.preventDefault();
              saveLimit(currentApp(app));
            },
          },
          limitField(app, 'down', boxes, save),
          limitField(app, 'up', boxes, save),
          save,
          fieldError('limit'),
        )
      : null,
  );
}

function buildAppPanel(app) {
  const busy = Boolean(busyAction);
  const options = lineOptions();
  const trouble = chosenLineTrouble(app);
  const lineSection = h(
    'section',
    { class: 'panel-section' },
    h('span', { class: 'field-label', text: 'Line' }),
    h('div', { class: 'panel-choice' }, lineControl(app, options, options.length > MAX_KEYS)),
    app.blocked
      ? h('p', { class: 'setting-help', text: 'Internet access is cut. Pick a line to turn it back on.' })
      : trouble
        ? h('p', { class: 'setting-help', text: trouble })
        : h('p', { class: 'setting-help', 'data-live': 'line-note', hidden: true }),
  );

  const places = app.places ?? [];
  const draft = placeDraft;
  const chosen = lineById(draft.line);
  const clearError = () => {
    if (fieldFailed('place')) {
      actionError = null;
      failedAction = null;
    }
  };
  const site = h('input', {
    id: 'place-site',
    class: 'input input-mono',
    type: 'text',
    name: 'site',
    autocomplete: 'off',
    spellcheck: 'false',
    'data-focus': 'place-site',
    'aria-invalid': failedAction === 'app-place:site' ? 'true' : null,
    'aria-describedby': fieldFailed('place') ? 'place-error' : 'place-help',
    value: draft.site,
    oninput: (event) => {
      draft.site = event.target.value;
      clearError();
    },
  });
  const port = h('input', {
    id: 'place-port',
    class: 'input input-mono',
    type: 'text',
    inputmode: 'numeric',
    name: 'port',
    placeholder: 'Any',
    autocomplete: 'off',
    spellcheck: 'false',
    'data-focus': 'place-port',
    'aria-invalid': failedAction === 'app-place:port' ? 'true' : null,
    'aria-describedby': fieldFailed('place') ? 'place-error' : null,
    value: draft.port,
    oninput: (event) => {
      draft.port = event.target.value;
      clearError();
    },
  });
  const linePick = h(
    'div',
    { class: 'pick place-line', 'data-color': String(colorOf(chosen?.id)) },
    h(
      'select',
      {
        'aria-label': 'Line for the new place',
        'data-focus': 'place-line',
        onchange: (event) => {
          draft.line = event.target.value;
          render();
        },
      },
      allLines().map((line) => h('option', { value: line.id, text: line.label, selected: line.id === chosen?.id })),
    ),
  );
  const form = h(
    'form',
    {
      class: 'place-form',
      onsubmit: (event) => {
        event.preventDefault();
        addPlace(app);
      },
    },
    h(
      'div',
      { class: 'place-fields' },
      h('div', { class: 'place-col' }, h('label', { class: 'place-label', for: 'place-site', text: 'Site or address' }), site),
      h('div', { class: 'place-col' }, h('label', { class: 'place-label', for: 'place-port', text: 'Port' }), port),
    ),
    fieldError('place') ?? h('p', { class: 'field-help', id: 'place-help', text: 'A site also covers the names under it.' }),
    h(
      'div',
      { class: 'place-actions' },
      linePick,
      h('button', {
        class: 'button button-primary',
        type: 'submit',
        'data-focus': 'place-add',
        text: busyAction === 'app-place' ? 'Adding…' : 'Add',
        'aria-disabled': busy ? 'true' : null,
      }),
    ),
  );
  const placesSection = h(
    'section',
    { class: 'panel-section' },
    h('span', { class: 'field-label', id: 'places-title', text: 'Places on another line' }),
    places.length ? h('ul', { class: 'places', 'aria-labelledby': 'places-title' }, places.map((place, index) => placeRow(app, place, index))) : null,
    form,
  );

  // Under its name: what it does right now, kept up to date in place (renderPanel).
  const head = panelHead(app.name, app.path || null, appIcon(app));
  head.querySelector('.panel-title').append(h('p', { class: 'panel-detail', 'data-live': 'rate', hidden: true }));
  const hide = canHide(app) && switchRow({
    id: 'app-hidden',
    name: 'Hide from the list',
    checked: Boolean(app.hidden),
    busy: busyAction === 'app-hidden',
    disabled: busy,
    onToggle: () => toggleHidden(app),
  });
  return [head, h('div', { class: 'panel-body' }, panelError(), lineSection, buildLimitSection(app, busy), placesSection, hide)];
}

function appRateText(app) {
  return `${formatRate(app.rate.down)} down · ${formatRate(app.rate.up)} up`;
}

function closePanel() {
  if (els.panel.open) els.panel.close();
}

// A panel's head: its picture (a line's icon on a tile, Net Switch's mark, an
// app's icon), title and one line under it, and Close.
function panelHead(title, detail, icon = null, color = null) {
  let picture = icon;
  if (icon === 'mark') {
    picture = h('span', { class: 'mark', 'aria-hidden': 'true' }, h('i'), h('i'));
  } else if (typeof icon === 'string') {
    picture = h(
      'span',
      { class: color === null ? 'tile neutral' : 'tile', 'data-color': color === null ? null : String(color), 'aria-hidden': 'true' },
      h('span', { class: 'ico', 'data-icon': icon }),
    );
  }
  return h(
    'header',
    { class: 'panel-head' },
    picture,
    h('div', { class: 'panel-title' }, h('h2', { id: 'panel-title', text: title }), detail ? h('p', { class: 'panel-detail', 'data-tip-cut': '', text: detail }) : null),
    h(
      'button',
      {
        class: 'icon-button',
        type: 'button',
        'aria-label': 'Close',
        'data-tip': 'Close (Esc)',
        'data-focus': 'close',
        onclick: closePanel,
      },
      h('span', { class: 'ico', 'data-icon': 'close', 'aria-hidden': 'true' }),
    ),
  );
}

// An on/off setting: its name and what it does on the left, the switch on the
// right. While something else is saving it is marked unavailable, not
// disabled, so the keyboard focus stays on it.
// follow: the row belongs with the one above it, with no rule between them.
function switchRow({ id, name, help, checked, busy, disabled, onToggle, follow = false }) {
  return h(
    'div',
    { class: follow ? 'setting setting-follow' : 'setting' },
    h(
      'div',
      { class: 'setting-text' },
      h('label', { class: 'setting-name', for: id, text: name }),
      help ? h('p', { class: 'setting-help', id: `${id}-help`, text: help }) : null,
    ),
    h('button', {
      class: 'switch',
      id,
      type: 'button',
      role: 'switch',
      'data-focus': id,
      'aria-checked': String(busy ? !checked : checked),
      'aria-busy': busy ? 'true' : null,
      'aria-describedby': help ? `${id}-help` : null,
      'aria-disabled': disabled ? 'true' : null,
      onclick: () => {
        if (!disabled) onToggle();
      },
    }),
  );
}

// The field each saving action belongs to: its error shows under that field.
const FIELD_OF = {
  'line-label': 'name',
  'line-cap': 'cap',
  'probe-targets': 'targets',
  'proxy-host': 'proxy-host',
  'proxy-port': 'proxy-port',
  'proxy-sni': 'proxy-sni',
  'proxy-label': 'proxy-label',
  // A new place: the site box, the port box, or both together (too many places).
  'app-place': 'place',
  'app-place:site': 'place',
  'app-place:port': 'place',
  'app-limit': 'limit',
  'app-limit:down': 'limit',
  'app-limit:up': 'limit',
};

function fieldFailed(field) {
  return Boolean(actionError) && FIELD_OF[failedAction] === field;
}

function fieldError(field) {
  return fieldFailed(field) ? h('p', { class: 'field-error', id: `${field}-error`, role: 'alert', text: actionError }) : null;
}

// The keyboard goes to a field with an error, so it can be fixed straight away.
function focusField(field) {
  const focusKey = {
    name: 'name',
    cap: 'cap-amount',
    targets: 'targets',
    'proxy-host': 'proxy-host',
    'proxy-port': 'proxy-port',
    'proxy-sni': 'proxy-sni',
    'proxy-label': 'proxy-label',
    place: failedAction === 'app-place:port' ? 'place-port' : 'place-site',
    limit: failedAction === 'app-limit:up' ? 'limit-up' : 'limit-down',
  }[field];
  els.panel.querySelector(`[data-focus="${focusKey}"]`)?.focus();
}

// A field's error, shown under it before anything is sent.
function failField(action, message) {
  actionError = message;
  failedAction = action;
  render();
  focusField(FIELD_OF[action]);
}

function panelError() {
  if (!actionError || FIELD_OF[failedAction]) return null;
  return h('p', { class: 'panel-error', role: 'alert', text: actionError });
}

function updateLine(line, changes, name) {
  return run(name, () => api('/api/lines/update', { id: line.id, ...changes }));
}

async function saveLabel(line) {
  const label = (drafts.label ?? line.label).trim();
  if (!label) {
    failField('line-label', 'Give the line a name.');
    return;
  }
  if (label === line.label) {
    drafts.label = null;
    render();
    return;
  }
  if (await updateLine(line, { label }, 'line-label')) {
    drafts.label = null;
    render();
  } else if (fieldFailed('name')) {
    focusField('name');
  }
}

async function saveCap(line, form) {
  if (line.cap && drafts.cap === null) return;
  const amount = Number(String(form.elements.amount.value).replace(',', '.'));
  const period = drafts.cap?.period ?? line.cap?.period ?? 'month';
  if (!(amount > 0)) {
    failField('line-cap', 'Enter a data cap above 0 GB, like 10.');
    return;
  }
  const resetDay = Number(form.elements.resetDay?.value ?? 1);
  const cap = { bytes: Math.round(amount * GB), period, ...(period === 'month' ? { resetDay } : {}) };
  if (await updateLine(line, { cap }, 'line-cap')) {
    drafts.cap = null;
    render();
  } else if (fieldFailed('cap')) {
    focusField('cap');
  }
}

function toggleCap(line) {
  if (line.cap) {
    drafts.cap = null;
    updateLine(line, { cap: null }, 'line-cap-off');
  } else {
    drafts.cap = drafts.cap ? null : { period: 'month' };
    actionError = null;
    failedAction = null;
    render();
    els.panel.querySelector('[data-focus="cap-amount"]')?.focus();
  }
}

function capAmountText(line) {
  if (!line.cap) return '10';
  return String(Number((line.cap.bytes / GB).toFixed(2)));
}

function defaultProxyPort(protocol) {
  if (protocol === 'http') return '8080';
  if (protocol === 'https') return '443';
  return '1080';
}

function splitHostPort(server, protocol) {
  const fallbackPort = defaultProxyPort(protocol);
  if (!server) return ['', fallbackPort];
  const bracket = /^\[([^\]]+)\]:(\d+)$/.exec(server);
  if (bracket) return [bracket[1], bracket[2]];
  const idx = server.lastIndexOf(':');
  if (idx > 0 && server.indexOf(':') === idx) return [server.slice(0, idx), server.slice(idx + 1)];
  return [server, fallbackPort];
}

function joinHostPort(host, port) {
  const cleanHost = host.trim();
  const cleanPort = port.trim();
  if (!cleanHost || !cleanPort) return '';
  if (cleanHost.includes(':') && !cleanHost.startsWith('[')) return `[${cleanHost}]:${cleanPort}`;
  return `${cleanHost}:${cleanPort}`;
}

function carrierLabel(carrier) {
  if (!carrier || carrier === 'main') {
    const phys = primaryPhysLine();
    return phys ? phys.label : 'Main line';
  }
  if (carrier === 'local') return 'This PC';
  return lineById(carrier)?.label ?? 'Main line';
}

function openProxyForm(editId = null) {
  const editLine = editId ? lineById(editId) : null;
  const proto = editLine?.proxy?.protocol ?? 'socks5';
  const [host, port] = editLine?.proxy ? splitHostPort(editLine.proxy.server, proto) : ['127.0.0.1', '1080'];
  proxyDraft = {
    protocol: proto,
    host,
    port,
    serverName: editLine?.proxy?.serverName ?? '',
    label: editLine?.label ?? '',
    carrier: editLine?.proxy?.carrier ?? 'local',
    auth: Boolean(editLine?.proxy?.hasAuth),
    username: editLine?.proxy?.username ?? '',
    password: '',
    hadAuth: Boolean(editLine?.proxy?.hasAuth),
    touchedPort: Boolean(editLine),
  };
  proxyTest = null;
  confirmingRemove = false;
  actionError = null;
  failedAction = null;
  panel = { kind: 'proxy-form', id: editLine?.id ?? null };
  render();
}

function validateProxyDraft(draft) {
  const host = draft.host.trim();
  const portNum = Number(draft.port.trim());
  if (!host || /\s/.test(host)) return { action: 'proxy-host', error: 'Enter a server address or hostname, like 127.0.0.1.' };
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return { action: 'proxy-port', error: 'Enter a port between 1 and 65535, like 1080.' };
  }
  if (draft.protocol === 'https' && /\s/.test(draft.serverName.trim())) {
    return { action: 'proxy-sni', error: 'Enter a valid TLS server name without spaces.' };
  }
  if (draft.label.trim().length > 40) {
    return { action: 'proxy-label', error: 'Give the proxy a name of up to 40 characters.' };
  }
  return { server: joinHostPort(host, String(portNum)) };
}

function buildProxyPayload(draft, editLine = null) {
  const server = joinHostPort(draft.host, draft.port);
  const testedSame =
    proxyTest &&
    proxyTest.ok &&
    proxyTest.server === server &&
    proxyTest.protocol === draft.protocol;
  const udp =
    draft.protocol === 'socks5'
      ? testedSame && typeof proxyTest.udpOk === 'boolean'
        ? proxyTest.udpOk
        : (editLine?.proxy?.udp ?? true)
      : false;
  const ipv6 =
    testedSame && typeof proxyTest.ipv6Ok === 'boolean'
      ? proxyTest.ipv6Ok
      : Boolean(editLine?.proxy?.ipv6);
  const payload = {
    protocol: draft.protocol,
    server,
    carrier: draft.carrier || 'local',
    udp,
    ipv6,
  };
  if (draft.protocol === 'https' && draft.serverName.trim()) {
    payload.serverName = draft.serverName.trim();
  }
  if (draft.auth) {
    payload.username = draft.username.trim();
    payload.password = draft.password;
    if (!draft.password && draft.hadAuth) payload.keepPassword = true;
  } else if (draft.hadAuth) {
    payload.clearAuth = true;
  }
  return payload;
}

function formatProxyTestError(res) {
  if (res.errorKind === 'auth') return 'Login failed. Check username and password.';
  if (res.errorKind === 'tls') return 'TLS check failed. Check server name and port.';
  if (res.errorKind === 'engineOff') return res.error || 'Turn on routing to test through another line.';
  if (res.error) return res.error;
  return 'Couldn’t reach this proxy.';
}

function proxyTestStatusNode(res) {
  if (!res) return h('div', { class: 'proxy-test-status', 'aria-live': 'polite' });
  if (!res.ok) {
    const msg = formatProxyTestError(res);
    return h(
      'div',
      { class: 'proxy-test-status', 'data-tone': 'down', 'aria-live': 'polite', title: msg },
      h('i', { class: 'dot', 'aria-hidden': 'true' }),
      h('span', { text: msg }),
    );
  }
  const caps = res.udpOk ? 'TCP + UDP' : 'TCP only';
  const latency = Number.isFinite(res.latencyMs) ? `${res.latencyMs} ms · ${caps}` : caps;
  return h(
    'div',
    { class: 'proxy-test-status', 'data-tone': 'ok', 'aria-live': 'polite' },
    h('i', { class: 'dot', 'aria-hidden': 'true' }),
    h('span', { text: latency }),
  );
}

async function runProxyTestFromDraft(editLine) {
  const check = validateProxyDraft(proxyDraft);
  if (check.error) {
    failField(check.action, check.error);
    return;
  }
  const proxy = buildProxyPayload(proxyDraft, editLine);
  await run('proxy-test', async () => {
    const res = await api('/api/lines/add', {
      test: true,
      ...(editLine ? { id: editLine.id } : {}),
      proxy,
    });
    proxyTest = { ...res, server: proxy.server, protocol: proxy.protocol, id: editLine?.id ?? null };
    return null;
  });
}

async function runProxyTestForLine(line) {
  await run(`proxy-test:${line.id}`, async () => {
    const res = await api('/api/lines/add', {
      test: true,
      id: line.id,
      proxy: {
        protocol: line.proxy.protocol,
        server: line.proxy.server,
        ...(line.proxy.serverName ? { serverName: line.proxy.serverName } : {}),
        carrier: line.proxy.carrier,
        udp: Boolean(line.proxy.udp),
        ipv6: Boolean(line.proxy.ipv6),
        username: line.proxy.username ?? '',
        keepPassword: Boolean(line.proxy.hasAuth),
      },
    });
    proxyTest = { ...res, id: line.id };
    return null;
  });
}

async function submitProxyForm(editLine) {
  const check = validateProxyDraft(proxyDraft);
  if (check.error) {
    failField(check.action, check.error);
    return;
  }
  const proxy = buildProxyPayload(proxyDraft, editLine);
  const label = proxyDraft.label.trim();
  const ok = await run('proxy-save', () =>
    editLine
      ? api('/api/lines/update', { id: editLine.id, ...(label ? { label } : {}), proxy })
      : api('/api/lines/add', { ...(label ? { label } : {}), proxy }),
  );
  if (ok) {
    if (editLine) openLinePanel(editLine.id);
    else closePanel();
  }
}

function buildProxyFormPanel() {
  const editLine = panel?.id ? lineById(panel.id) : null;
  if (!proxyDraft) openProxyForm(editLine?.id ?? null);
  const draft = proxyDraft;
  const busy = Boolean(busyAction);
  const colorIndex = editLine ? colorOf(editLine.id) : null;

  const carriers = [
    { value: 'local', label: 'This PC (127.0.0.1)', local: true },
    ...allLines()
      .filter((item) => !item.proxy && item.id !== editLine?.id)
      .map((item) => ({ value: item.id, label: item.label, color: colorOf(item.id) })),
    { value: 'main', label: 'Main line', color: colorOf(primaryPhysLine()?.id) },
  ];
  const chosenCarrier = carriers.find((item) => item.value === draft.carrier) ?? carriers[0];
  const carrierPick = h(
    'div',
    {
      class: 'pick',
      'data-look': chosenCarrier.local ? 'plain' : null,
      'data-color': chosenCarrier.local ? null : String(chosenCarrier.color ?? 0),
    },
    h(
      'select',
      {
        id: 'proxy-carrier',
        name: 'carrier',
        'data-focus': 'proxy-carrier',
        'aria-disabled': busy ? 'true' : null,
        onchange: (event) => {
          if (busy) return;
          draft.carrier = event.target.value;
          proxyTest = null;
          render();
        },
      },
      carriers.map((item) => h('option', { value: item.value, text: item.label, selected: item.value === chosenCarrier.value })),
    ),
  );

  const mainSection = h(
    'section',
    { class: 'panel-section' },
    h(
      'div',
      { class: 'proxy-col' },
      h('span', { class: 'field-label', text: 'Protocol' }),
      h(
        'div',
        { class: 'segmented', role: 'group', 'aria-label': 'Proxy protocol' },
        [
          ['socks5', 'SOCKS5'],
          ['http', 'HTTP'],
          ['https', 'HTTPS'],
        ].map(([value, label]) =>
          h('button', {
            class: 'seg',
            type: 'button',
            'data-focus': `proxy-proto:${value}`,
            'aria-pressed': String(draft.protocol === value),
            'aria-disabled': busy ? 'true' : null,
            text: label,
            onclick: () => {
              if (busyAction || draft.protocol === value) return;
              draft.protocol = value;
              if (!draft.touchedPort) draft.port = defaultProxyPort(value);
              proxyTest = null;
              render();
            },
          }),
        ),
      ),
    ),
    h(
      'div',
      { class: 'proxy-host-row' },
      h(
        'div',
        { class: 'proxy-col' },
        h('label', { class: 'field-label', for: 'proxy-host', text: 'Server' }),
        h('input', {
          id: 'proxy-host',
          class: 'input input-mono',
          type: 'text',
          name: 'host',
          placeholder: '127.0.0.1…',
          autocomplete: 'off',
          spellcheck: 'false',
          'data-focus': 'proxy-host',
          'aria-invalid': fieldFailed('proxy-host') ? 'true' : null,
          'aria-describedby': fieldFailed('proxy-host') ? 'proxy-host-error' : null,
          value: draft.host,
          oninput: (event) => {
            draft.host = event.target.value;
            if (actionError) {
              actionError = null;
              failedAction = null;
            }
          },
        }),
      ),
      h(
        'div',
        { class: 'proxy-col' },
        h('label', { class: 'field-label', for: 'proxy-port', text: 'Port' }),
        h('input', {
          id: 'proxy-port',
          class: 'input input-mono',
          type: 'text',
          inputmode: 'numeric',
          name: 'port',
          placeholder: `${defaultProxyPort(draft.protocol)}…`,
          autocomplete: 'off',
          spellcheck: 'false',
          'data-focus': 'proxy-port',
          'aria-invalid': fieldFailed('proxy-port') ? 'true' : null,
          'aria-describedby': fieldFailed('proxy-port') ? 'proxy-port-error' : null,
          value: draft.port,
          oninput: (event) => {
            draft.port = event.target.value;
            draft.touchedPort = true;
            if (actionError) {
              actionError = null;
              failedAction = null;
            }
          },
        }),
      ),
    ),
    fieldError('proxy-host'),
    fieldError('proxy-port'),
    draft.protocol === 'https'
      ? h(
          'div',
          { class: 'proxy-col' },
          h('label', { class: 'field-label', for: 'proxy-sni', text: 'TLS server name' }),
          h('input', {
            id: 'proxy-sni',
            class: 'input input-mono',
            type: 'text',
            name: 'serverName',
            placeholder: 'Optional when Server is a hostname…',
            autocomplete: 'off',
            spellcheck: 'false',
            'data-focus': 'proxy-sni',
            'aria-invalid': fieldFailed('proxy-sni') ? 'true' : null,
            'aria-describedby': fieldFailed('proxy-sni') ? 'proxy-sni-error' : null,
            value: draft.serverName,
            oninput: (event) => {
              draft.serverName = event.target.value;
            },
          }),
          fieldError('proxy-sni'),
        )
      : null,
    h(
      'div',
      { class: 'proxy-col' },
      h('label', { class: 'field-label', for: 'proxy-label', text: 'Name' }),
      h('input', {
        id: 'proxy-label',
        class: 'input',
        type: 'text',
        name: 'label',
        maxlength: '40',
        placeholder: 'NL proxy…',
        autocomplete: 'off',
        spellcheck: 'false',
        'data-focus': 'proxy-label',
        'aria-invalid': fieldFailed('proxy-label') ? 'true' : null,
        'aria-describedby': fieldFailed('proxy-label') ? 'proxy-label-error' : null,
        value: draft.label,
        oninput: (event) => {
          draft.label = event.target.value;
        },
      }),
      fieldError('proxy-label'),
    ),
    h(
      'div',
      { class: 'proxy-col' },
      h('label', { class: 'field-label', for: 'proxy-carrier', text: 'Send through' }),
      carrierPick,
    ),
  );

  const authSection = h(
    'section',
    { class: 'panel-section' },
    switchRow({
      id: 'proxy-auth',
      name: 'Login',
      help: null,
      checked: Boolean(draft.auth),
      busy: false,
      disabled: busy,
      onToggle: () => {
        draft.auth = !draft.auth;
        proxyTest = null;
        render();
      },
    }),
    draft.auth
      ? h(
          'div',
          { class: 'proxy-auth-row' },
          h('input', {
            id: 'proxy-username',
            class: 'input input-mono',
            type: 'text',
            name: 'username',
            placeholder: 'Username…',
            'aria-label': 'Proxy username',
            autocomplete: 'off',
            spellcheck: 'false',
            'data-focus': 'proxy-username',
            value: draft.username,
            oninput: (event) => {
              draft.username = event.target.value;
            },
          }),
          h('input', {
            id: 'proxy-password',
            class: 'input input-mono',
            type: 'password',
            name: 'password',
            placeholder: draft.hadAuth ? 'Saved…' : 'Password…',
            'aria-label': 'Proxy password',
            autocomplete: 'new-password',
            spellcheck: 'false',
            'data-focus': 'proxy-password',
            value: draft.password,
            oninput: (event) => {
              draft.password = event.target.value;
            },
          }),
        )
      : null,
    h(
      'div',
      { class: 'proxy-actions' },
      h('button', {
        class: 'button',
        type: 'button',
        'data-focus': 'proxy-test',
        text: busyAction === 'proxy-test' ? 'Testing…' : 'Test',
        'aria-disabled': busy ? 'true' : null,
        onclick: () => {
          if (!busyAction) runProxyTestFromDraft(editLine);
        },
      }),
      proxyTestStatusNode(proxyTest),
      h('button', {
        class: 'button button-primary',
        type: 'submit',
        'data-focus': 'proxy-submit',
        text: busyAction === 'proxy-save' ? 'Saving…' : editLine ? 'Save' : 'Add proxy',
        'aria-disabled': busy ? 'true' : null,
      }),
    ),
    h('p', { class: 'proxy-dns-note', text: 'DNS lookups use this PC’s normal connection.' }),
  );

  const form = h(
    'form',
    {
      class: 'panel-body',
      onsubmit: (event) => {
        event.preventDefault();
        if (!busyAction) submitProxyForm(editLine);
      },
    },
    panelError(),
    mainSection,
    authSection,
  );

  return [panelHead(editLine ? 'Edit proxy' : 'Add proxy', 'SOCKS5, HTTP or HTTPS', 'proxy', colorIndex), form];
}

function buildCapControls(line, busy, meteredHelp) {
  const data = [
    switchRow({
      id: 'line-metered',
      name: 'Metered',
      // Once it is on, the data cap row below says what it counted.
      help: line.metered ? null : meteredHelp,
      checked: Boolean(line.metered),
      busy: busyAction === 'line-metered',
      disabled: busy,
      onToggle: () => updateLine(line, { metered: !line.metered }, 'line-metered'),
    }),
  ];
  if (line.metered || line.cap) {
    const editing = Boolean(line.cap) || drafts.cap !== null;
    data.push(
      switchRow({
        id: 'line-cap',
        name: 'Data cap',
        // How much is used so far, kept current while the panel is open.
        help: line.cap
          ? capUsedText(line)
          : drafts.cap
            ? null
            : blocksOnDrop(line)
              ? 'Block the apps on this line for a while once it has used a set amount.'
              : line.main
                ? 'Use your other lines for a while once this one has used a set amount. If none of them works, this one keeps going.'
                : 'Stop using this line for a while once it has used a set amount.',
        checked: editing,
        busy: busyAction === 'line-cap-off',
        disabled: busy,
        onToggle: () => toggleCap(line),
        follow: true,
      }),
    );
    if (editing) {
      const period = drafts.cap?.period ?? line.cap?.period ?? 'month';
      const save = h('button', {
        class: 'button',
        type: 'submit',
        'data-focus': 'cap-save',
        text: busyAction === 'line-cap' ? 'Saving…' : 'Save',
        'aria-disabled': busy || (Boolean(line.cap) && drafts.cap === null) ? 'true' : null,
      });
      const markChanged = (next) => {
        drafts.cap = { ...(drafts.cap ?? {}), period: drafts.cap?.period ?? period, ...next };
      };
      data.push(
        h(
          'form',
          {
            class: 'cap-form',
            onsubmit: (event) => {
              event.preventDefault();
              saveCap(line, event.currentTarget);
            },
          },
          h(
            'div',
            { class: 'field-row' },
            h(
              'span',
              { class: 'input-unit' },
              h('input', {
                class: 'input',
                type: 'number',
                name: 'amount',
                min: '0.1',
                step: '0.1',
                inputmode: 'decimal',
                'aria-label': 'Data cap in GB',
                'aria-invalid': fieldFailed('cap') ? 'true' : null,
                'aria-describedby': fieldFailed('cap') ? 'cap-error' : null,
                'data-focus': 'cap-amount',
                value: drafts.cap?.amount ?? capAmountText(line),
                oninput: (event) => {
                  markChanged({ amount: event.target.value });
                  markUnavailable(save, busy);
                },
              }),
              h('span', { text: 'GB', 'aria-hidden': 'true' }),
            ),
            h(
              'div',
              { class: 'segmented', role: 'group', 'aria-label': 'Cap per' },
              ['day', 'month'].map((value) =>
                h('button', {
                  class: 'seg',
                  type: 'button',
                  'data-focus': `cap-${value}`,
                  'aria-pressed': String(period === value),
                  text: value === 'day' ? 'Per day' : 'Per month',
                  'aria-disabled': busy ? 'true' : null,
                  onclick: (event) => {
                    if (busyAction || period === value) return;
                    markChanged({ period: value, amount: event.currentTarget.form.elements.amount.value });
                    render();
                  },
                }),
              ),
            ),
            save,
          ),
          period === 'month'
            ? h(
                'label',
                { class: 'cap-reset' },
                'Starts over on day ',
                h(
                  'select',
                  {
                    class: 'input',
                    name: 'resetDay',
                    'data-focus': 'cap-reset',
                    'aria-disabled': busy ? 'true' : null,
                    onchange: (event) => {
                      markChanged({ resetDay: Number(event.target.value), amount: event.currentTarget.form.elements.amount.value });
                      markUnavailable(save, busy);
                    },
                  },
                  Array.from({ length: 28 }, (_, index) =>
                    h('option', {
                      value: String(index + 1),
                      text: String(index + 1),
                      selected: (drafts.cap?.resetDay ?? line.cap?.resetDay ?? 1) === index + 1,
                    }),
                  ),
                ),
                ' of each month',
              )
            : null,
          fieldError('cap'),
        ),
      );
    }
  }
  return data;
}

function buildRemoveConfirm(line, index, main, busy) {
  const nextDefault = line.id === main?.id ? (primaryPhysLine()?.id !== line.id ? primaryPhysLine() : allLines().find((item) => item.id !== line.id)) : main;
  const stillShared = combining() && sharingLines().filter((item) => item.id !== line.id).length > 1;
  const goes = nextDefault
    ? line.id === main?.id
      ? `The ${nextDefault.label} becomes the main line, and this line’s apps go to ${stillShared ? 'Shared' : 'it'}.`
      : `Its apps go to ${stillShared ? 'Shared' : `the ${nextDefault.label}`}.`
    : '';
  return h(
    'div',
    { class: 'confirm' },
    h('p', { text: `Stop using ${isVirtualLine(line) ? line.label : `the ${line.label}`}? ${goes}`.trim() }),
    h(
      'div',
      { class: 'confirm-actions' },
      h('button', {
        class: 'button button-destructive',
        type: 'button',
        'data-focus': 'remove-confirm',
        text: busyAction === 'line-remove' ? 'Removing…' : 'Remove line',
        'aria-disabled': busy ? 'true' : null,
        onclick: () => run('line-remove', () => api('/api/lines/remove', { id: line.id })),
      }),
      h('button', {
        class: 'button button-quiet',
        type: 'button',
        'data-focus': 'remove-cancel',
        text: 'Cancel',
        'aria-disabled': busyAction === 'line-remove' ? 'true' : null,
        onclick: () => {
          if (busyAction === 'line-remove') return;
          confirmingRemove = false;
          render();
          els.panel.querySelector('[data-focus="remove"]')?.focus();
        },
      }),
    ),
  );
}

function buildLinePanel(line) {
  const index = allLines().indexOf(line);
  const count = allLines().length;
  const main = mainLine();
  const phys = primaryPhysLine();
  const busy = Boolean(busyAction);
  const where = line.vpn
    ? `${line.alias} · ${lineUp(line) ? 'Connected' : 'Disconnected'}`
    : lineWhereText(line);
  const head = panelHead(line.label, where, lineIcon(line.kind, line), index % PALETTE_SIZE);
  // What the line is doing now; the numbers change in place (renderLiveStats).
  const sections = [
    h(
      'section',
      { class: 'panel-section' },
      h(
        'div',
        { class: 'stats' },
        ['Down', 'Up', 'Ping', 'Connections'].map((label) =>
          h('div', { class: 'stat' }, h('span', { class: 'stat-label', text: label }), h('span', { class: 'stat-value', 'data-stat': label.toLowerCase() })),
        ),
      ),
      h('p', { class: 'setting-help', 'data-live': 'note', hidden: true }),
    ),
  ];

  const nameField = h('input', {
    id: 'line-name',
    class: 'input',
    type: 'text',
    name: 'label',
    maxlength: '40',
    autocomplete: 'off',
    spellcheck: 'false',
    'data-focus': 'name',
    'aria-invalid': fieldFailed('name') ? 'true' : null,
    'aria-describedby': fieldFailed('name') ? 'name-error' : null,
    value: drafts.label ?? line.label,
    oninput: (event) => {
      drafts.label = event.target.value;
      markUnavailable(saveName, busy || drafts.label.trim() === line.label);
    },
  });
  // Saving an unchanged name does nothing, so the button only looks unavailable then.
  const saveName = h('button', {
    class: 'button',
    type: 'submit',
    'data-focus': 'name-save',
    text: busyAction === 'line-label' ? 'Saving…' : 'Save',
    'aria-disabled': busy || (drafts.label ?? line.label).trim() === line.label ? 'true' : null,
  });
  sections.push(
    h(
      'section',
      { class: 'panel-section' },
      h('label', { class: 'field-label', for: 'line-name', text: 'Name' }),
      h(
        'form',
        {
          class: 'field-row',
          onsubmit: (event) => {
            event.preventDefault();
            saveLabel(line);
          },
        },
        nameField,
        saveName,
      ),
      fieldError('name'),
    ),
  );

  if (line.vpn || line.proxy) {
    const onlyChosen = line.onlyChosen !== false;
    const blockDrops = !line.fallback;
    const otherName = phys && phys.id !== line.id ? phys.label : 'your main connection';

    if (line.proxy) {
      const summaryParts = [
        `via ${carrierLabel(line.proxy.carrier)}`,
        line.proxy.udp ? 'TCP + UDP' : 'TCP only',
      ];
      if (line.proxy.hasAuth) summaryParts.push('Login saved');
      const liveTest = proxyTest && proxyTest.id === line.id ? proxyTest : null;
      sections.push(
        h(
          'section',
          { class: 'panel-section' },
          h(
            'div',
            { class: 'setting' },
            h(
              'div',
              { class: 'setting-text' },
              h('span', { class: 'setting-name', text: 'Server' }),
              h('p', { class: 'setting-help', text: summaryParts.join(' · ') }),
            ),
            h(
              'div',
              { class: 'setting-actions' },
              h('button', {
                class: 'button',
                type: 'button',
                'data-focus': 'proxy-line-test',
                text: busyAction === `proxy-test:${line.id}` ? 'Testing…' : 'Test',
                'aria-disabled': busy ? 'true' : null,
                onclick: () => {
                  if (!busyAction) runProxyTestForLine(line);
                },
              }),
              h('button', {
                class: 'button',
                type: 'button',
                'data-focus': 'proxy-line-edit',
                text: 'Edit',
                'aria-disabled': busy ? 'true' : null,
                onclick: () => {
                  if (!busyAction) openProxyForm(line.id);
                },
              }),
            ),
          ),
          liveTest ? proxyTestStatusNode(liveTest) : null,
        ),
      );
    }

    sections.push(
      h(
        'section',
        { class: 'panel-section' },
        switchRow({
          id: 'line-only-chosen',
          name: 'Only apps I choose',
          help: `Other apps stay on ${otherName}.`,
          checked: onlyChosen,
          busy: busyAction === 'line-only-chosen',
          disabled: busy,
          onToggle: () => updateLine(line, { onlyChosen: !onlyChosen }, 'line-only-chosen'),
        }),
        switchRow({
          id: 'line-block-drops',
          name: 'Block apps if it drops',
          help: 'Turn off to use another line instead.',
          checked: blockDrops,
          busy: busyAction === 'line-block-drops',
          disabled: busy,
          onToggle: () => updateLine(line, { fallback: blockDrops }, 'line-block-drops'),
        }),
      ),
    );

    if (line.vpn) {
      sections.push(h('section', { class: 'panel-section' }, buildCapControls(line, busy, 'Count what this line uses.')));
      if (!lineUp(line) && count > 1) {
        sections.push(
          h(
            'section',
            { class: 'panel-section' },
            confirmingRemove
              ? buildRemoveConfirm(line, index, main, busy)
              : h(
                  'div',
                  { class: 'setting' },
                  h(
                    'div',
                    { class: 'setting-text' },
                    h('span', { class: 'setting-name', text: 'Remove line' }),
                    h('p', {
                      class: 'setting-help',
                      id: 'remove-help',
                      text: 'Stop keeping this disconnected VPN in Net Switch.',
                    }),
                  ),
                  h('button', {
                    class: 'button button-quiet button-danger',
                    type: 'button',
                    'data-focus': 'remove',
                    'aria-describedby': 'remove-help',
                    text: 'Remove…',
                    'aria-disabled': busy ? 'true' : null,
                    onclick: () => {
                      if (busyAction) return;
                      confirmingRemove = true;
                      render();
                      els.panel.querySelector('[data-focus="remove-confirm"]')?.focus();
                    },
                  }),
                ),
          ),
        );
      }
    } else {
      sections.push(
        h(
          'section',
          { class: 'panel-section' },
          confirmingRemove
            ? buildRemoveConfirm(line, index, main, busy)
            : h(
                'div',
                { class: 'setting' },
                h('p', { class: 'proxy-dns-note', id: 'remove-help', text: 'DNS lookups use this PC’s normal connection.' }),
                h('button', {
                  class: 'button button-danger',
                  type: 'button',
                  'data-focus': 'remove',
                  'aria-describedby': 'remove-help',
                  text: 'Remove',
                  disabled: count === 1,
                  'aria-disabled': busy ? 'true' : null,
                  onclick: () => {
                    if (busyAction) return;
                    confirmingRemove = true;
                    render();
                    els.panel.querySelector('[data-focus="remove-confirm"]')?.focus();
                  },
                }),
              ),
        ),
      );
    }

    return [head, h('div', { class: 'panel-body' }, panelError(), sections)];
  }

  const isPrimaryPhys = phys?.id === line.id;
  sections.push(
    h(
      'section',
      { class: 'panel-section' },
      line.id === main?.id
        ? h(
            'div',
            { class: 'setting' },
            h(
              'div',
              { class: 'setting-text' },
              h('span', { class: 'setting-name', text: 'Main line' }),
              h('p', { class: 'setting-help', text: 'Apps you haven’t put on a line use this one. If it drops, they move to the next line that works.' }),
            ),
          )
        : h(
            'div',
            { class: 'setting' },
            h(
              'div',
              { class: 'setting-text' },
              h('span', { class: 'setting-name', text: 'Main line' }),
              h('p', {
                class: 'setting-help',
                id: 'make-main-help',
                text: `Apps you haven’t put on a line use ${isVirtualLine(main) ? main.label : `the ${main.label}`} now.`,
              }),
            ),
            h('button', {
              class: 'button',
              type: 'button',
              'data-focus': 'make-main',
              'aria-describedby': 'make-main-help',
              text: busyAction === 'line-main' ? 'Changing…' : 'Make main line',
              'aria-disabled': busy ? 'true' : null,
              // By id: the panel was built from an earlier reading of the lines.
              onclick: () =>
                run('line-main', async () => {
                  if (main && isVirtualLine(main) && main.onlyChosen === false) {
                    await api('/api/lines/update', { id: main.id, onlyChosen: true });
                  }
                  return api('/api/lines/order', {
                    ids: [line.id, ...allLines().filter((item) => item.id !== line.id).map((item) => item.id)],
                  });
                }),
            }),
          ),
    ),
  );

  const data = buildCapControls(line, busy, 'Counts the data it uses, like a phone plan.');
  // Any physical line but the primary one, which carries every unpinned app when no VPN/proxy overrides it.
  if (!isPrimaryPhys) {
    data.unshift(
      switchRow({
        id: 'line-strict',
        name: 'Only apps I choose',
        help: 'Other apps never use it, even when another line drops.',
        checked: Boolean(line.strict),
        busy: busyAction === 'line-strict',
        disabled: busy,
        onToggle: () => updateLine(line, { strict: !line.strict }, 'line-strict'),
      }),
    );
  }
  sections.push(h('section', { class: 'panel-section' }, data));

  const remove = confirmingRemove
    ? buildRemoveConfirm(line, index, main, busy)
    : h(
        'div',
        { class: 'setting' },
        h(
          'div',
          { class: 'setting-text' },
          h('span', { class: 'setting-name', text: 'Remove line' }),
          // Only the disabled button needs a reason; the confirm step says what removing does.
          count === 1 ? h('p', { class: 'setting-help', id: 'remove-help', text: 'Net Switch needs at least one line.' }) : null,
        ),
        h('button', {
          class: 'button button-quiet button-danger',
          type: 'button',
          'data-focus': 'remove',
          'aria-describedby': count === 1 ? 'remove-help' : null,
          text: 'Remove…',
          disabled: count === 1,
          'aria-disabled': busy ? 'true' : null,
          onclick: () => {
            if (busyAction) return;
            confirmingRemove = true;
            render();
            els.panel.querySelector('[data-focus="remove-confirm"]')?.focus();
          },
        }),
      );
  sections.push(h('section', { class: 'panel-section' }, remove));

  return [head, h('div', { class: 'panel-body' }, panelError(), sections)];
}

// The line panel's numbers and note, every second, without redrawing the panel.
function renderLiveStats(dialog, line) {
  const rate = measuring() ? line.rate : null;
  const values = {
    down: rate ? formatRate(rate.down) : '—',
    up: rate ? formatRate(rate.up) : '—',
    ping: routingOn() && Number.isFinite(line.ping) && lineUp(line) ? `${line.ping} ms` : '—',
    connections: routingOn() && Number.isFinite(line.connections) ? String(line.connections) : '—',
  };
  for (const node of dialog.querySelectorAll('[data-stat]')) setText(node, values[node.dataset.stat] ?? '—');
  const note = dialog.querySelector('[data-live="note"]');
  if (note) {
    const text = lineNote(line);
    note.hidden = !text;
    setText(note, text);
  }
}

// "6.2 of 10 GB used this month".
function capUsedText(line) {
  return `${capShort(line)} used ${periodWord(line.cap)}`;
}

function parseTargets(text) {
  const items = text.split(/[\s,]+/).filter(Boolean);
  if (items.length === 0) return { error: 'Enter at least one test site, like 1.1.1.1:443.' };
  if (items.length > 4) return { error: 'Enter up to four test sites.' };
  for (const item of items) {
    // A number address, not a name: a name would be looked up through
    // whichever line Windows prefers, not the line being checked.
    const match = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(item);
    if (!match || match[1].split('.').some((part) => Number(part) > 255) || Number(match[2]) < 1 || Number(match[2]) > 65535) {
      return { error: `“${item}” isn’t written as a number address and port, like 1.1.1.1:443.` };
    }
  }
  return { targets: items };
}

async function saveTargets(form) {
  if (drafts.probeTargets === null) return;
  const { targets, error } = parseTargets(form.elements.targets.value);
  if (error) {
    failField('probe-targets', error);
    return;
  }
  if (await run('probe-targets', () => api('/api/settings', { probeTargets: targets }))) {
    drafts.probeTargets = null;
    render();
  } else if (fieldFailed('targets')) {
    focusField('targets');
  }
}

function updateChecksValue() {
  const value = state.settings?.checkForUpdates ?? state.updateChecks;
  return typeof value === 'boolean' ? value : null;
}

// "today at 14:32" or "on December 20".
function whenText(at) {
  const date = new Date(at);
  if (date.toDateString() === new Date().toDateString()) {
    return `today at ${date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`;
  }
  return `on ${date.toLocaleDateString([], { month: 'long', day: 'numeric' })}`;
}

// What is known about newer versions, and since when.
function updateCheckText() {
  const offer = state.update ?? state.skippedUpdate;
  const { at, result } = state.updateCheck ?? {};
  if (busyAction === 'update-check') return 'Checking…';
  if (updateBusy()) return 'Updating…';
  if (offer) {
    const how = offer.packageManager ? ' Update with your package manager.' : '';
    return `Net Switch ${offer.version} is out.${state.update ? '' : ' You chose Not now.'}${how}`;
  }
  if (result === 'failed') return 'Couldn’t reach GitHub. Check your connection and try again.';
  return result === 'latest' ? `Up to date, checked ${whenText(at)}` : 'Not checked yet';
}

// Check now, and what it found. A newer release can be installed right here;
// the notice in the window offers it too.
function updateCheckRow() {
  const checking = busyAction === 'update-check';
  const text = updateCheckText();
  const offer = state.update ?? state.skippedUpdate;
  const update = !checking && !updateBusy() && offer && !offer.packageManager ? availableUpdateAction(offer) : null;
  return h(
    'div',
    // What the last check found belongs to the switch above it.
    { class: 'setting setting-follow' },
    h('div', { class: 'setting-text' }, h('p', { class: 'setting-status', 'aria-live': 'polite', text })),
    h(
      'div',
      { class: 'setting-actions' },
      update,
      h('button', {
        class: update ? 'button button-quiet' : 'button',
        type: 'button',
        'data-focus': 'update-check',
        text: checking ? 'Checking…' : 'Check now',
        'aria-disabled': busyAction || updateBusy() ? 'true' : null,
        onclick: () => {
          if (busyAction || updateBusy()) return;
          run('update-check', () => api('/api/update/check', {}));
        },
      }),
    ),
  );
}

function buildSettingsPanel() {
  const settings = state.settings ?? {};
  const busy = Boolean(busyAction);
  const sections = [];
  if (typeof settings.autostart === 'boolean') {
    sections.push(
      h(
        'section',
        { class: 'panel-section' },
        switchRow({
          id: 'setting-autostart',
          name: onLinux() ? 'Start when you sign in' : 'Start with Windows',
          checked: settings.autostart,
          busy: busyAction === 'autostart',
          disabled: busy,
          onToggle: () => run('autostart', () => api('/api/settings', { autostart: !settings.autostart })),
        }),
      ),
    );
  }
  sections.push(h('section', { class: 'panel-section' }, themeRow(settings)));
  if (desktopChoices) {
    const choice = (name, label) =>
      switchRow({
        id: `setting-${name}`,
        name: label,
        checked: desktopChoices[name] === true,
        onToggle: () =>
          window.chrome.webview.postMessage(
            JSON.stringify({ type: 'netswitch-choice', name, on: desktopChoices[name] !== true }),
          ),
      });
    sections.push(
      h(
        'section',
        { class: 'panel-section' },
        choice('speedBar', 'Show speed on the taskbar'),
        choice('lineNotifications', 'Show line notifications'),
      ),
    );
  }
  // Test mode never checks for updates, so it offers no switch for it.
  const checks = updateChecksValue();
  if (checks !== null && state.mode !== 'proxy') {
    sections.push(
      h(
        'section',
        { class: 'panel-section' },
        switchRow({
          id: 'setting-updates',
          name: 'Check for updates',
          checked: checks,
          busy: busyAction === 'update-checks',
          disabled: busy,
          onToggle: () => run('update-checks', () => api('/api/settings', { checkForUpdates: !checks })),
        }),
        updateCheckRow(),
      ),
    );
  }

  const advice = windowsAdvice();
  if (advice.length) {
    sections.push(
      h(
        'section',
        { class: 'panel-section' },
        h('h3', { class: 'field-label', text: 'Windows settings' }),
        advice.map(({ text, action }) =>
          h('div', { class: 'setting' }, h('div', { class: 'setting-text' }, h('p', { class: 'setting-help', text })), action()),
        ),
      ),
    );
  }

  if (Array.isArray(settings.probeTargets)) {
    const save = h('button', {
      class: 'button',
      type: 'submit',
      'data-focus': 'targets-save',
      text: busyAction === 'probe-targets' ? 'Saving…' : 'Save',
      'aria-disabled': busy || drafts.probeTargets === null ? 'true' : null,
    });
    sections.push(
      h(
        'details',
        {
          class: 'panel-section advanced',
          open: advancedOpen,
          ontoggle: (event) => {
            advancedOpen = event.currentTarget.open;
          },
        },
        h('summary', { 'data-focus': 'advanced', text: 'Advanced' }),
        h(
          'div',
          { class: 'details-body' },
          h('label', { class: 'field-label', for: 'probe-targets', text: 'Test sites' }),
          h(
            'form',
            {
              class: 'field-row',
              onsubmit: (event) => {
                event.preventDefault();
                saveTargets(event.currentTarget);
              },
            },
            h('input', {
              id: 'probe-targets',
              class: 'input input-mono',
              type: 'text',
              name: 'targets',
              autocomplete: 'off',
              spellcheck: 'false',
              'aria-describedby': fieldFailed('targets') ? 'targets-error probe-targets-help' : 'probe-targets-help',
              'aria-invalid': fieldFailed('targets') ? 'true' : null,
              'data-focus': 'targets',
              value: drafts.probeTargets ?? settings.probeTargets.join(', '),
              oninput: (event) => {
                drafts.probeTargets = event.target.value;
                markUnavailable(save, busy);
              },
            }),
            save,
          ),
          fieldError('targets'),
          h('p', {
            class: 'field-help',
            id: 'probe-targets-help',
            text: 'address:port, comma-separated',
          }),
        ),
      ),
    );
  }

  // Quitting is the one way to turn routing off for good; closing the window keeps it on.
  sections.push(
    h(
      'section',
      { class: 'panel-section' },
      h(
        'div',
        { class: 'setting' },
        h(
          'div',
          { class: 'setting-text' },
          h('span', { class: 'setting-name', text: 'Quit Net Switch' }),
          h('p', { class: 'setting-help', id: 'quit-help', text: 'Turns routing off. Closing this window keeps it on.' }),
        ),
        h('button', {
          class: 'button button-danger',
          type: 'button',
          'data-focus': 'quit',
          'aria-describedby': 'quit-help',
          text: busyAction === 'quit' ? 'Quitting…' : 'Quit',
          'aria-disabled': busy ? 'true' : null,
          onclick: () => {
            if (!busyAction) quit();
          },
        }),
      ),
    ),
  );

  return [
    panelHead('Settings', state.version ? `Net Switch ${state.version}` : null, 'mark'),
    h('div', { class: 'panel-body' }, panelError(), sections),
  ];
}

// Dark, light, or whatever Windows uses. Saved with Net Switch when it can
// keep it, and in this window either way, so it shows before the first answer.
function themeRow(settings) {
  const chosen = settings.theme === 'dark' || settings.theme === 'light' ? settings.theme : 'system';
  const busy = Boolean(busyAction);
  const choices = [
    ['dark', 'Dark'],
    ['light', 'Light'],
    ['system', onLinux() ? 'Like your system' : 'Like Windows'],
  ];
  return h(
    'div',
    { class: 'setting' },
    h('div', { class: 'setting-text' }, h('span', { class: 'setting-name', id: 'theme-label', text: 'Theme' })),
    h(
      'div',
      { class: 'segmented', role: 'radiogroup', 'aria-labelledby': 'theme-label' },
      choices.map(([value, label]) =>
        h('button', {
          class: 'seg',
          type: 'button',
          role: 'radio',
          'data-focus': `theme:${value}`,
          'aria-checked': String(chosen === value),
          'aria-disabled': busy ? 'true' : null,
          text: label,
          onclick: () => chooseTheme(value),
        }),
      ),
    ),
  );
}

// Shown at once; if saving fails, the next reading puts the saved one back.
async function chooseTheme(value) {
  if (busyAction || !state) return;
  const settings = { ...state.settings };
  if (value === 'system') delete settings.theme;
  else settings.theme = value;
  state.settings = settings;
  render();
  await run('theme', () => api('/api/settings', { theme: value }));
}

// The open panel: a signature of everything it shows, so it is drawn again
// only when that changes, and how to draw it.
function panelView(line, app) {
  switch (panel.kind) {
    case 'app':
      return {
        signature: JSON.stringify([
          'app',
          app.key,
          app.name,
          app.hasIcon,
          app.switchable,
          app.reconnectable,
          Boolean(app.blocked),
          Boolean(app.hidden),
          canHide(app),
          choiceOf(app),
          chosenLineTrouble(app),
          pendingLine.get(app.key) ?? null,
          app.places ?? [],
          app.limit ?? null,
          drafts.limit !== null,
          lineOptions(),
          combining() ? sharingLines().map((item) => item.id) : null,
          placeDraft.line,
          busyAction,
          actionError,
          failedAction,
        ]),
        build: () => buildAppPanel(app),
      };
    case 'line':
      return {
        signature: JSON.stringify([
          'line',
          allLines().indexOf(line),
          allLines().length,
          line.label,
          line.alias,
          line.ssid,
          line.kind,
          Boolean(line.main),
          Boolean(line.vpn),
          line.onlyChosen,
          line.fallback,
          line.proxy,
          lineUp(line),
          line.metered,
          line.strict,
          line.cap,
          mainLine()?.id,
          mainLine()?.label,
          primaryPhysLine()?.label,
          proxyTest?.id === line.id ? proxyTest : null,
          routingOn(),
          busyAction,
          actionError,
          failedAction,
          confirmingRemove,
          !line.cap && drafts.cap !== null,
          drafts.cap?.period ?? null,
        ]),
        build: () => buildLinePanel(line),
      };
    case 'proxy-form':
      return {
        signature: JSON.stringify([
          'proxy-form',
          panel.id,
          proxyDraft?.protocol,
          proxyDraft?.carrier,
          proxyDraft?.auth,
          proxyDraft?.hadAuth,
          proxyTest,
          allLines().map((item) => [item.id, item.label, Boolean(item.proxy)]),
          busyAction,
          actionError,
          failedAction,
        ]),
        build: buildProxyFormPanel,
      };
    case 'apps':
      return {
        signature: JSON.stringify([
          'apps',
          installed?.map((app) => [app.identity ?? app.path, app.name, Boolean(app.hasIcon)]) ?? null,
          installedError,
          appQuery,
          pickedApp,
          allLines().map((item) => [item.id, item.label]),
          state.apps.filter((app) => app.line || app.blocked).map((app) => [app.key, app.identity ?? null, app.line, Boolean(app.blocked)]),
          busyAction,
          actionError,
        ]),
        build: buildAppsPanel,
      };
    case 'add-line':
      return {
        signature: JSON.stringify([
          'add-line',
          state.candidates ?? [],
          canAddProxy(),
          routingOn(),
          busyAction,
          actionError,
          failedAction,
        ]),
        build: buildAddLinePanel,
      };
    default:
      return {
        signature: JSON.stringify([
          'settings',
          state.settings,
          desktopChoices,
          state.updateChecks,
          state.mode,
          state.version,
          updateCheckText(),
          windowsAdvice().map((item) => item.text),
          busyAction,
          actionError,
          failedAction,
        ]),
        build: buildSettingsPanel,
      };
  }
}

function renderPanel() {
  const dialog = els.panel;
  const line = panel?.kind === 'line' ? lineById(panel.id) : null;
  const editProxyLine = panel?.kind === 'proxy-form' && panel.id ? lineById(panel.id) : null;
  // An app leaves the list once it has no traffic, line, places or limit left;
  // its panel stays open on what was last seen, without them. A limit that was
  // turned off keeps its numbers.
  let app = null;
  if (panel?.kind === 'app' && state) {
    app =
      state.apps.find((item) => item.key === panel.key) ??
      (panel.app ? {
        ...panel.app, unlisted: true, hidden: false, line: null, places: [],
        limit: panel.app.limit ? { ...panel.app.limit, on: false } : null,
      } : null);
    panel.app = app;
  }
  if (!panel || !state || (panel.kind === 'line' && !line) || (panel.kind === 'proxy-form' && panel.id && !editProxyLine) || (panel.kind === 'app' && !app)) {
    // The line was removed, or nothing is open.
    panel = null;
    if (dialog.open) dialog.close();
    return;
  }
  if (app && (!placeDraft || !lineById(placeDraft.line))) {
    placeDraft = { ...newPlaceDraft(app), ...(placeDraft ? { site: placeDraft.site, port: placeDraft.port } : {}) };
  }
  const view = panelView(line, app);
  if (dialog.dataset.signature !== view.signature) {
    rebuildKeepingFocus(dialog, () => [h('div', { class: 'panel' }, ...view.build())]);
    dialog.dataset.signature = view.signature;
  }
  // The numbers move every second; only their text changes.
  if (line) {
    const usage = line.cap ? dialog.querySelector('#line-cap-help') : null;
    if (usage) setText(usage, capUsedText(line));
    renderLiveStats(dialog, line);
  }
  if (app) {
    const detail = dialog.querySelector('[data-live="rate"]');
    if (detail) {
      const text = measuring() && !app.blocked ? appRateText(app) : '';
      detail.hidden = !text;
      setText(detail, text);
    }
    const note = dialog.querySelector('[data-live="line-note"]');
    if (note) {
      const text = appLineNote(app);
      note.hidden = !text;
      setText(note, text);
    }
  }
  if (!dialog.open) openDrawer();
}

// The panel slides in under the title bar, which stays in reach (the window's
// buttons live there); the page behind it dims and can't be used meanwhile.
let panelOpener = null;

function openDrawer() {
  hideTip();
  // The page turns inert below, so the browser can't hand the focus back on
  // close by itself: remember what opened the panel.
  panelOpener = document.activeElement === document.body ? null : document.activeElement;
  els.dim.hidden = false;
  els.page.inert = true;
  els.panel.show();
}

els.panel.addEventListener('close', () => {
  const opener = panelOpener;
  panelOpener = null;
  els.dim.hidden = true;
  els.page.inert = false;
  panel = null;
  confirmingRemove = false;
  drafts.label = null;
  drafts.cap = null;
  drafts.probeTargets = null;
  drafts.limit = null;
  proxyDraft = null;
  proxyTest = null;
  appQuery = '';
  pickedApp = null;
  placeDraft = null;
  // An error shown in the panel was seen there.
  actionError = null;
  failedAction = null;
  els.panel.dataset.signature = '';
  render();
  // The panel hands the focus back to what opened it; when that is gone (the
  // line was removed), the first line's card takes it rather than the page.
  // While the panel slides away its Close button still holds the focus.
  const focused = document.activeElement;
  if (!focused || focused === document.body || els.panel.contains(focused)) {
    const fallback = opener?.closest('.row') && hiddenGroup.node.isConnected ? hiddenGroup.button : els.lines.querySelector('.card');
    (opener?.isConnected ? opener : fallback)?.focus();
  }
});

// A click on the dimmed page, or Escape, closes the panel.
els.dim.addEventListener('click', closePanel);
document.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.isComposing) return;
  if (event.key === 'Escape' && els.panel.open) {
    event.preventDefault();
    closePanel();
  } else if (event.ctrlKey && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'f') {
    const field = els.panel.open ? els.panel.querySelector('#app-search') : !els.listSearch.hidden && els.filter;
    if (!field) return;
    event.preventDefault();
    field.focus();
    field.select();
  } else if (event.key === 'Escape' && !els.listSearch.hidden && els.filter.value) {
    event.preventDefault();
    clearFilter();
  }
});

// ------------------------------------------------------------ main loop

function render() {
  // Closing Settings after Quit would otherwise redraw over the closed screen.
  if (closed) return;
  syncTheme();
  renderTopbar();
  renderNotices();
  if (!state) return;
  els.appsSection.hidden = false;
  paintSharedMark();
  renderLines();
  renderCombine();
  renderApps();
  renderPanel();
  markReady();
}

// The page's own transitions wait for data-ready, set once the first screen
// has its styles, so nothing on it slides open as the window appears.
function markReady() {
  if (ready) return;
  ready = true;
  void document.body.offsetHeight;
  document.documentElement.dataset.ready = '';
}

async function poll() {
  if (closed) return;
  const version = stateVersion;
  try {
    const reading = await api('/api/state');
    if (version === stateVersion) state = reading;
    unreachable = false;
    outdated = false;
    clearResolvedActionError();
  } catch (error) {
    if (error.outdated) outdated = true;
    else unreachable = true;
  }
  // A reading that was under way when Net Switch quit must not redraw over the closed screen.
  if (closed) return;
  render();
  openWantedApp();
  openWantedSettings();
  if (!outdated) {
    pollTimer = setTimeout(poll, 1000);
    return;
  }
  // Net Switch restarted, so the key no longer works. Its own window can ask
  // for the new one; a browser tab needs reopening from Net Switch.
  if (window.chrome?.webview && !webViewRefreshSent) {
    webViewRefreshSent = true;
    window.chrome.webview.postMessage(JSON.stringify({ type: 'netswitch-refresh-token' }));
  }
}

els.toggle.addEventListener('click', toggleRouting);
els.openSettings.addEventListener('click', openSettingsPanel);
els.addApp.addEventListener('click', () => openAppsPanel());
els.filter.addEventListener('input', filterApps);
els.clearFilter.addEventListener('click', clearFilter);
for (const breakpoint of [narrowWindow, compactWindow]) {
  breakpoint.addEventListener('change', () => { if (state) render(); });
}
// "Like Windows" follows Windows' own switch as it changes.
systemLight.addEventListener('change', () => syncTheme());
startTips();
startChoiceKeys();
startListHold();
window.addEventListener('hashchange', () => {
  const next = readToken();
  if (!next || next === token) return;
  token = next;
  outdated = false;
  clearTimeout(pollTimer);
  poll();
});

// ------------------------------------------------------------ the window's own title bar

// Inside Net Switch's own window the top bar is the title bar, with the window
// buttons at its end. Windows learns where the maximize button is from here,
// to offer its snap layouts there; the mouse over that button belongs to the
// window, which says when it hovers or presses it (frame_windows.go). In a
// browser, and when the window keeps Windows' own caption, none of this shows.
function startWindowFrame() {
  const wv = window.chrome && window.chrome.webview;
  const buttons = document.getElementById('window-buttons');
  const maximize = document.getElementById('window-maximize');
  if (!wv || !buttons || !maximize) return;
  const send = (message) => wv.postMessage(JSON.stringify(message));
  document.body.dataset.frame = 'custom';
  buttons.hidden = false;
  buttons.addEventListener('click', (event) => {
    const button = event.target.closest('[data-window]');
    if (button) send({ type: 'netswitch-window', action: button.dataset.window });
  });
  // Like Windows' own, they leave the keyboard where it was.
  buttons.addEventListener('mousedown', (event) => event.preventDefault());
  // Minimizing takes the window from under the pointer without the page
  // hearing that it left, so the button would still be lit when it comes back.
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) return;
    buttons.dataset.left = '';
    window.addEventListener('pointermove', () => delete buttons.dataset.left, { once: true });
  });

  let reported = '';
  // Physical pixels from the window's top left, each edge rounded by the window.
  const reportMaximize = () => {
    const scale = devicePixelRatio;
    const box = maximize.getBoundingClientRect();
    const rect = buttons.hidden || box.width === 0
      ? { x: 0, y: 0, width: 0, height: 0 }
      : { x: box.left * scale, y: box.top * scale, width: box.width * scale, height: box.height * scale };
    const key = JSON.stringify(rect);
    if (key === reported) return;
    reported = key;
    send({ type: 'netswitch-window', action: 'max-button', rect });
  };
  new ResizeObserver(reportMaximize).observe(maximize);
  window.addEventListener('resize', reportMaximize);
  // Moving to a screen with another scale changes the pixels without a resize.
  const watchScale = () => {
    matchMedia(`(resolution: ${devicePixelRatio}dppx)`).addEventListener('change', () => {
      reportMaximize();
      watchScale();
    }, { once: true });
  };
  watchScale();

  wv.addEventListener('message', (event) => {
    let message = event.data;
    if (typeof message === 'string') {
      try { message = JSON.parse(message); } catch { return; }
    }
    if (!message || message.type !== 'netswitch-window') return;
    const native = message.frame === 'native';
    document.body.dataset.frame = native ? 'native' : 'custom';
    buttons.hidden = native;
    document.body.toggleAttribute('data-maximized', Boolean(message.maximized));
    maximize.setAttribute('aria-label', message.maximized ? 'Restore' : 'Maximize');
    maximize.classList.toggle('is-hover', Boolean(message.maxHover));
    maximize.classList.toggle('is-pressed', Boolean(message.maxPressed));
    reportMaximize();
  });
  send({ type: 'netswitch-window', action: 'ready' });
  reportMaximize();
}
startWindowFrame();

// Inside Net Switch's own window, ask for the key; without an answer in a few
// seconds the window is no longer paired, and pairing starts over.
if (initWebViewSession()) {
  if (!token) {
    webViewFallback = setTimeout(() => {
      if (!token) location.replace('/pair');
    }, 3000);
  }
  window.chrome.webview.postMessage(JSON.stringify({ type: 'netswitch-ready' }));
}
if (token) poll();
else if (!webViewFallback) render();
