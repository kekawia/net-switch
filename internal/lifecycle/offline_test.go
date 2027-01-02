package lifecycle

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	assets "github.com/kekawia/net-switch"
	"github.com/kekawia/net-switch/internal/localipc"
)

func TestRPCStopAcknowledgementBeforeEOF(t *testing.T) {
	server, client := net.Pipe()
	rpc := NewRPC(client)
	defer rpc.Close()
	go func() {
		defer server.Close()
		scan := bufio.NewScanner(server)
		if !scan.Scan() {
			return
		}
		var request map[string]any
		_ = json.Unmarshal(scan.Bytes(), &request)
		_ = json.NewEncoder(server).Encode(map[string]any{"id": request["id"], "result": true})
	}()
	var stopped bool
	if err := rpc.Call(context.Background(), map[string]any{"method": "stop"}, &stopped); err != nil || !stopped {
		t.Fatal(stopped, err)
	}
}
func TestOwnerIsNeverFirstClient(t *testing.T) {
	for _, owner := range []Owner{{}, {User: "owner", Name: "Owner"}} {
		a := &Access{Owner: owner, Tokens: NewTokens()}
		for _, method := range []string{"session", "pair", "revoke", "routing", "signin", "desktop-connect", "desktop-result", "diagnostics"} {
			if _, err := a.request(context.Background(), localipc.Peer{User: "stranger"}, false, "connection", controlRequest{Method: method}); err == nil {
				t.Fatalf("%s granted to stranger", method)
			}
		}
		if a.Owner != owner {
			t.Fatal("first client enrolled itself")
		}
	}
	a := &Access{Owner: Owner{User: "owner"}, Tokens: NewTokens()}
	if _, err := a.request(context.Background(), localipc.Peer{User: "owner"}, true, "connection", controlRequest{Method: "session"}); err == nil {
		t.Fatal("status pipe issued a token")
	}
}
func TestServiceAssetsDoNotPutCredentialsInURLs(t *testing.T) {
	source, err := assets.UI.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	result := string(ServiceAsset("app.js", source))
	for _, bad := range []string{"&token=", "location.hash.slice(1)"} {
		if strings.Contains(result, bad) {
			t.Fatalf("service asset retained %s", bad)
		}
	}
	if !strings.Contains(result, "credentials: 'omit'") {
		t.Fatal("browser still sends ambient credentials")
	}
	if !strings.Contains(string(source), "location.hash.slice(1)") {
		t.Fatal("test did not exercise the address handoff")
	}
	for _, want := range []string{
		"function pinTarget(app) {\n  return app.identity ?? app.path;\n}",
		"api('/api/app-line', { path: pinTarget(app), line })",
		"api('/api/app-line', { path: pinTarget(app), block })",
		"api('/api/app-line', { path: appTarget, ...change })",
		"const appTarget = app.identity ?? app.path;",
		"item.identity === path || item.key === path",
		"map((app) => [app.key, app.identity ?? null, app.line, Boolean(app.blocked)])",
		"headers: { 'X-Token': token }",
		"Saved data use was damaged and reset.",
		"Can\u2019t save data use right now.",
		"netswitch-session",
		"netswitch-ready",
		"netswitch-quit",
		"netswitch-refresh-token",
	} {
		if !strings.Contains(result, want) {
			t.Fatalf("service asset missing %q", want)
		}
	}
}
func TestDurableStorePrimaryAndBackup(t *testing.T) {
	if runtime.GOOS == "windows" && (os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted") {
		t.Skip("explicit Windows service-file ownership is tested on hosted runners")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	want := map[string]string{"engineInstanceId": "instance", "sha256": "hash"}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, path + ".bak"} {
		var got map[string]string
		if err := Read(file, &got); err != nil || got["engineInstanceId"] != "instance" {
			t.Fatal(got, err)
		}
	}
}
func TestRemoteSnapshotRetainsFailureBeforeFirstAttachment(t *testing.T) {
	remote := NewRemote(context.Background(), func(string) {})
	remote.failInstance(errors.New("service could not start"))
	state := remote.Snapshot()
	if state.FailureID == "" || state.Status != "error" || state.Error == nil {
		t.Fatal("failed-start identity was lost", state)
	}
}

func TestRPCTimeoutDoesNotDisconnectOtherRequests(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	rpc := NewRPC(client)
	defer rpc.Close()
	go func() {
		scan := bufio.NewScanner(server)
		for scan.Scan() {
			var request map[string]any
			_ = json.Unmarshal(scan.Bytes(), &request)
			if request["method"] == "renew" {
				_ = json.NewEncoder(server).Encode(map[string]any{"id": request["id"], "result": true})
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := rpc.Call(ctx, map[string]any{"method": "slow-stats"}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := rpc.Call(ctx, map[string]any{"method": "renew"}, nil); err != nil {
		t.Fatal("a timed-out stats request broke the independent lease renewal:", err)
	}
}

type failedListener struct {
	conn *localipc.Conn
	err  error
}

func (l *failedListener) Accept(context.Context) (*localipc.Conn, error) {
	if l.conn != nil {
		c := l.conn
		l.conn = nil
		return c, nil
	}
	return nil, l.err
}
func (*failedListener) Close() error { return nil }

func TestListenerFailureReleasesIdleClients(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	failure := errors.New("listener failed")
	listener := &failedListener{conn: &localipc.Conn{ReadWriteCloser: server}, err: failure}
	done := make(chan error, 1)
	go func() {
		done <- accept(context.Background(), listener, func(c *localipc.Conn) {
			defer c.Close()
			var b [1]byte
			_, _ = c.Read(b[:])
		}, func(string) {})
	}()
	select {
	case err := <-done:
		if !errors.Is(err, failure) {
			t.Fatal("listener failure was hidden:", err)
		}
	case <-time.After(time.Second):
		client.Close()
		<-done
		t.Fatal("idle client hid the listener failure from service recovery")
	}
}

func TestServiceAppJSWebView2AndUsageErrorRuntime(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	source, err := assets.UI.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	transformed := ServiceAsset("app.js", source)
	harness := `
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const appCode = fs.readFileSync(0, 'utf8');

// What a real window gives every element that the title bar uses.
class Node {
  getBoundingClientRect() { return { left: 0, top: 0, width: 0, height: 0 }; }
  toggleAttribute(k, on) { if (on) this.setAttribute(k, ''); else this.removeAttribute(k); }
}
// A node is in one list at a time, and remove() takes it out, as in a page.
function leave(node) {
  const list = node.parentNode?.children;
  const at = list ? list.indexOf(node) : -1;
  if (at >= 0) list.splice(at, 1);
  node.parentNode = null;
}
function adopt(parent, node) {
  if (node && typeof node === 'object') {
    leave(node);
    node.parentNode = parent;
  }
  return node;
}
function matchesSimple(el, sel) {
  if (!el || !el.attributes) return false;
  const parts = sel.split(/\s+/).filter(Boolean);
  const last = parts[parts.length - 1];
  const tagMatch = /^[a-z0-9-]+/i.exec(last);
  if (tagMatch && el.tagName !== tagMatch[0].toUpperCase()) return false;
  for (const m of last.matchAll(/\.([a-z0-9_-]+)/gi)) {
    const classes = String(el.className || '').split(/\s+/);
    if (!classes.includes(m[1])) return false;
  }
  for (const m of last.matchAll(/\[([^\]=]+)(?:=['"]?([^\]'"]*)['"]?)?\]/g)) {
    if (m[2] !== undefined) {
      if (String(el.attributes[m[1]] ?? '') !== m[2]) return false;
    } else if (!(m[1] in el.attributes)) {
      return false;
    }
  }
  return true;
}
function findAll(root, sel, out = []) {
  for (const child of root.children || []) {
    if (matchesSimple(child, sel)) out.push(child);
    findAll(child, sel, out);
  }
  return out;
}
function makeElement(tag) {
  const listeners = new Map();
  const children = [];
  const dataset = {};
  const attrs = {};
  let text = '';
  const el = Object.assign(new Node(), {
    tagName: tag.toUpperCase(),
    dataset,
    attributes: attrs,
    children,
    style: (() => {
      const props = {};
      return { setProperty(k, v) { props[k] = String(v); }, getPropertyValue(k) { return props[k] ?? ''; }, removeProperty(k) { delete props[k]; } };
    })(),
    show() { el.open = true; },
    select() {},
    matches() { return false; },
    isConnected: true,
    className: '',
    hidden: false,
    disabled: false,
    open: false,
    innerHTML: '',
    classList: {
      toggle(c, force) {
        const set = new Set(String(el.className || '').split(/\s+/).filter(Boolean));
        const on = force === undefined ? !set.has(c) : Boolean(force);
        if (on) set.add(c); else set.delete(c);
        el.className = [...set].join(' ');
      },
      add(...cs) { cs.forEach((c) => el.classList.toggle(c, true)); },
      remove(...cs) { cs.forEach((c) => el.classList.toggle(c, false)); },
      contains(c) { return String(el.className || '').split(/\s+/).includes(c); },
    },
    setAttribute(k, v) {
      attrs[k] = String(v);
      if (k === 'data-kind') dataset.kind = String(v);
      if (k === 'class') el.className = String(v);
    },
    removeAttribute(k) {
      delete attrs[k];
      if (k === 'data-kind') delete dataset.kind;
    },
    hasAttribute(k) { return k in attrs; },
    hasChildNodes() { return children.length > 0; },
    getAttribute(k) { return attrs[k] ?? null; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of listeners.get(type) ?? []) fn(ev);
    },
    insertBefore(node, ref) {
      adopt(el, node);
      if (!ref) { children.push(node); return node; }
      const refIdx = children.indexOf(ref);
      if (refIdx >= 0) children.splice(refIdx, 0, node);
      else children.push(node);
      return node;
    },
    append(...items) {
      for (const item of items) children.push(adopt(el, item));
    },
    appendChild(child) { children.push(adopt(el, child)); return child; },
    replaceChildren(...items) { children.splice(0, children.length, ...items.map((item) => adopt(el, item))); },
    remove() { leave(el); },
    focus() {},
    contains() { return false; },
    closest() { return null; },
    showModal() { el.open = true; },
    close() { el.open = false; },
    querySelector(sel) { return findAll(el, sel)[0] || null; },
    querySelectorAll(sel) { return findAll(el, sel); },
  });
  Object.defineProperty(el, 'textContent', {
    get() {
      return children.length ? children.map((c) => c.textContent || '').join('') : text;
    },
    set(v) {
      children.length = 0;
      text = String(v ?? '');
    },
  });
  return el;
}

const byId = new Map();
for (const id of ['routing-status','mode-tag','routing-toggle','open-settings','page','lines','notices','apps-section','combine','toolbar-divider','add-app','shares','list-message','apps','empty','dim','panel','tip']) {
  const e = makeElement('div');
  e.id = id;
  byId.set(id, e);
}
byId.set('app-filter', makeElement('input'));
byId.set('clear-filter', makeElement('button'));
const toggleLabel = makeElement('span');
toggleLabel.className = 'label';
byId.get('routing-toggle').append(toggleLabel);
const document = {
  title: '',
  body: makeElement('body'),
  documentElement: makeElement('html'),
  activeElement: null,
  hasFocus() { return true; },
  getElementById(id) { return byId.get(id) || makeElement('div'); },
  querySelector() { return makeElement('div'); },
  createElement(tag) { return makeElement(tag); },
  createElementNS(_ns, tag) { return makeElement(tag); },
  createDocumentFragment() { return makeElement('#fragment'); },
  createTextNode(t) { return Object.assign(new Node(), { nodeType: 3, textContent: String(t) }); },
  addEventListener() {},
};

const posted = [];
const wvListeners = [];
const windowListeners = new Map();
const storage = new Map();
let replacedUrl = null;
const timers = new Map();
let nextTimer = 1;

const windowObj = {
  chrome: {
    webview: {
      postMessage(msg) { posted.push(JSON.parse(msg)); },
      addEventListener(type, fn) { if (type === 'message') wvListeners.push(fn); },
    },
  },
  addEventListener(type, fn) {
    if (!windowListeners.has(type)) windowListeners.set(type, []);
    windowListeners.get(type).push(fn);
  },
  matchMedia() { return { matches: false, addEventListener() {} }; },
};
windowObj.window = windowObj;

let stateCall = 0;
const setupState = { wifiBlocked: false, cableNotDefault: false, keepBothConnected: false, changed: { cableDefault: false, keepBoth: false } };
const sampleLine = {
  id: 'l1', alias: 'Ethernet', label: 'Fiber', kind: 'wired', main: true,
  connected: true, problem: null, ping: 12, connections: 1, carrying: true,
  target: 'l1', rate: { down: 1024, up: 512 }, ssid: null, metered: false,
  strict: false, cap: null, usage: { bytes: 0, periodStart: '2026-11-01T00:00:00.000Z' },
  exhausted: false, weight: 1, share: null,
};
function makeState(usageError) {
  return {
    mode: 'tun', version: '1.0.0', routing: { status: 'on', wanted: true, measuring: true },
    lines: [sampleLine], combine: { on: false, active: false, mode: 'auto', shares: {} },
    setup: setupState, settings: { checkForUpdates: false, ipv6: 'off' },
    apps: [], outside: [], events: [], usageError,
  };
}

function collectText(node) {
  if (!node) return '';
  if (typeof node.textContent === 'string' && (!node.children || node.children.length === 0)) return node.textContent;
  return (node.children || []).map(collectText).join(' ');
}

const sandbox = {
  Node,
  window: windowObj,
  document,
  sessionStorage: {
    getItem(k) { return storage.has(k) ? storage.get(k) : null; },
    setItem(k, v) { storage.set(k, String(v)); },
    removeItem(k) { storage.delete(k); },
  },
  location: { hash: '', pathname: '/', replace(u) { replacedUrl = u; } },
  history: { replaceState() {} },
  matchMedia: windowObj.matchMedia,
  URL: { createObjectURL() { return 'blob:1'; }, revokeObjectURL() {} },
  setTimeout(fn) { const id = nextTimer++; timers.set(id, fn); return id; },
  clearTimeout(id) { timers.delete(id); },
  Map, Set, Date, Math, Number, String, Boolean, Array, Object, JSON, Error, RegExp, Promise, console,
  ResizeObserver: class { observe() {} }, devicePixelRatio: 1,
  localStorage: (() => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; })(),
  fetch: async (path, opts = {}) => {
    assert.equal(opts.credentials, 'omit');
    if (path === '/api/quit') {
      assert.equal(opts.headers['X-Token'], 'tok2');
      return { ok: true, status: 200, async json() { return { ok: true }; } };
    }
    stateCall++;
    if (stateCall === 1) {
      assert.equal(opts.headers['X-Token'], 'tok1');
      return {
        ok: true, status: 200,
        async json() {
          return makeState('Corrupt usage history preserved as usage.corrupt-123; accounting continues: bad json');
        },
      };
    }
    if (stateCall === 2) {
      assert.equal(opts.headers['X-Token'], 'tok1');
      return {
        ok: true, status: 200,
        async json() {
          return makeState('Usage history unavailable; routing continues: access denied');
        },
      };
    }
    if (stateCall === 3) {
      return { ok: false, status: 401, async json() { return { error: 'Unauthorized' }; } };
    }
    assert.equal(opts.headers['X-Token'], 'tok2');
    return {
      ok: true, status: 200,
      async json() {
        return makeState(null);
      },
    };
  },
};

vm.runInNewContext(appCode, sandbox);

(async () => {
  assert.equal(replacedUrl, null, 'WebView2 must not redirect to /pair immediately');
  // The page first draws its title bar, telling the window where Maximize
  // is (nowhere yet here), then asks for its session.
  assert.deepEqual(posted, [
    { type: 'netswitch-window', action: 'ready' },
    { type: 'netswitch-window', action: 'max-button', rect: { x: 0, y: 0, width: 0, height: 0 } },
    { type: 'netswitch-ready' },
  ]);
  assert.equal(document.body.dataset.frame, 'custom');
  for (const fn of wvListeners) fn({ data: JSON.stringify({ type: 'netswitch-session', token: 'tok1' }) });
  await new Promise((r) => setTimeout(r, 20));
  // The window paints its own frame in the page's theme: Windows' dark here.
  assert(posted.some((m) => m.type === 'netswitch-theme' && m.theme === 'dark'), 'theme sent to the window');
  const noticesEl = byId.get('notices');
  assert.equal(noticesEl.children.length, 1);
  // Each notice sits in a slot that opens and closes around it.
  assert.equal(noticesEl.children[0].children[0].children[0].dataset.kind, 'status');
  const txt1 = collectText(noticesEl.children[0]);
  assert.match(txt1, /Saved data use was damaged and reset\./);
  assert.doesNotMatch(txt1, /corrupt-123/);

  const pollFn = Array.from(timers.values()).pop();
  assert(pollFn, 'poll timer scheduled');
  timers.clear();
  pollFn();
  await new Promise((r) => setTimeout(r, 20));
  assert.match(collectText(noticesEl.children[0]), /Can’t save data use right now\./);

  const pollFn2 = Array.from(timers.values()).pop();
  assert(pollFn2, 'second poll timer scheduled');
  timers.clear();
  pollFn2();
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(posted.slice(-1)[0], { type: 'netswitch-refresh-token' });

  for (const fn of wvListeners) fn({ data: { type: 'netswitch-session', token: 'tok2' } });
  await new Promise((r) => setTimeout(r, 20));

  // A hidden app remains reachable when it is the only app. The metered
  // amount counts only the part that used that line, including uploads.
  const example = makeState(null);
  example.lines = [{ ...sampleLine, label: 'Phone', metered: true }];
  const edge = {
    key: 'edge', name: 'Microsoft Edge', path: 'C:\\Apps\\msedge.exe', switchable: true, hidden: true,
    rate: { down: 8192, up: 3072 }, lineDown: { l1: 2048, l2: 6144 }, lineUp: { l1: 1024, l2: 2048 },
  };
  example.apps = [edge];
  sandbox.takeState(example);
  sandbox.render();
  const list = byId.get('apps');
  const filter = byId.get('app-filter');
  assert.equal(list.hidden, false);
  assert.equal(byId.get('empty').hidden, true);
  assert.equal(list.querySelector('.hidden-title').textContent, '1 hidden app');
  assert.equal(list.querySelector('.hidden-meter').textContent, 'Phone · 3 KB/s');
  assert.equal(list.querySelector('.row'), null);
  filter.value = ' MsEDGE.exe ';
  filter.dispatchEvent('input');
  assert.equal(list.querySelector('.row-open').textContent, 'Microsoft Edge');
  assert.equal(list.querySelector('.row-eye').getAttribute('aria-label'), 'Show Microsoft Edge in the list');
  assert.equal(list.querySelector('.hidden-group'), null);
  filter.value = 'other';
  filter.dispatchEvent('input');
  assert.equal(list.hidden, true);
  assert.match(collectText(byId.get('empty')), /No app matches/);
  byId.get('clear-filter').dispatchEvent('click');
  assert.equal(filter.value, '');
  assert.equal(list.querySelector('.hidden-toggle').getAttribute('aria-expanded'), 'false');
  filter.value = 'edge';
  filter.dispatchEvent('input');
  assert.equal(list.querySelector('.row-open').textContent, 'Microsoft Edge');
  for (const fn of wvListeners) fn({ data: { type: 'netswitch-reopened' } });
  assert.equal(filter.value, '');
  assert.equal(list.querySelector('.hidden-title').textContent, '1 hidden app');

  // The switches for the Windows program show what it says, and ask it.
  for (const fn of wvListeners) fn({ data: { type: 'netswitch-choices', choices: { speedBar: false, lineNotifications: true } } });
  for (const fn of wvListeners) fn({ data: { type: 'netswitch-open-settings' } });
  const choice = (name) => byId.get('panel').querySelector('[data-focus=setting-' + name + ']');
  assert.equal(choice('lineNotifications').getAttribute('aria-checked'), 'true');
  choice('speedBar').dispatchEvent('click');
  assert.deepEqual(posted.slice(-1)[0], { type: 'netswitch-choice', name: 'speedBar', on: true });
  for (const fn of wvListeners) fn({ data: { type: 'netswitch-choices', choices: { speedBar: true, lineNotifications: true } } });
  assert.equal(choice('speedBar').getAttribute('aria-checked'), 'true');

  // Quit lives in Settings.
  byId.get('open-settings').dispatchEvent('click');
  const quitButton = byId.get('panel').querySelector('[data-focus=quit]');
  assert(quitButton, 'Settings offers Quit');
  quitButton.dispatchEvent('click');
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(posted.slice(-1)[0], { type: 'netswitch-quit' });
  assert.match(collectText(byId.get('page')), /Net Switch is closed/);
})().catch((err) => { console.error(err); process.exit(1); });
`
	cmd := exec.Command("node", "--max-old-space-size=2048", "-e", harness)
	cmd.Stdin = strings.NewReader(string(transformed))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node runtime check failed: %v\n%s", err, out)
	}
}

func TestServiceAppJSClearsResolvedRoutingActionError(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	source, err := assets.UI.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	transformed := ServiceAsset("app.js", source)
	harness := `
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const appCode = fs.readFileSync(0, 'utf8');

// What a real window gives every element that the title bar uses.
class Node {
  getBoundingClientRect() { return { left: 0, top: 0, width: 0, height: 0 }; }
  toggleAttribute(k, on) { if (on) this.setAttribute(k, ''); else this.removeAttribute(k); }
}
// A node is in one list at a time, and remove() takes it out, as in a page.
function leave(node) {
  const list = node.parentNode?.children;
  const at = list ? list.indexOf(node) : -1;
  if (at >= 0) list.splice(at, 1);
  node.parentNode = null;
}
function adopt(parent, node) {
  if (node && typeof node === 'object') {
    leave(node);
    node.parentNode = parent;
  }
  return node;
}
function matchesSimple(el, sel) {
  if (!el || !el.attributes) return false;
  const parts = sel.split(/\s+/).filter(Boolean);
  const last = parts[parts.length - 1];
  const tagMatch = /^[a-z0-9-]+/i.exec(last);
  if (tagMatch && el.tagName !== tagMatch[0].toUpperCase()) return false;
  for (const m of last.matchAll(/\.([a-z0-9_-]+)/gi)) {
    const classes = String(el.className || '').split(/\s+/);
    if (!classes.includes(m[1])) return false;
  }
  for (const m of last.matchAll(/\[([^\]=]+)(?:=['"]?([^\]'"]*)['"]?)?\]/g)) {
    if (m[2] !== undefined) {
      if (String(el.attributes[m[1]] ?? '') !== m[2]) return false;
    } else if (!(m[1] in el.attributes)) {
      return false;
    }
  }
  return true;
}
function findAll(root, sel, out = []) {
  for (const child of root.children || []) {
    if (matchesSimple(child, sel)) out.push(child);
    findAll(child, sel, out);
  }
  return out;
}
function makeElement(tag) {
  const listeners = new Map();
  const children = [];
  const dataset = {};
  const attrs = {};
  let text = '';
  const el = Object.assign(new Node(), {
    tagName: tag.toUpperCase(),
    dataset,
    attributes: attrs,
    children,
    style: (() => {
      const props = {};
      return { setProperty(k, v) { props[k] = String(v); }, getPropertyValue(k) { return props[k] ?? ''; }, removeProperty(k) { delete props[k]; } };
    })(),
    show() { el.open = true; },
    select() {},
    matches() { return false; },
    isConnected: true,
    className: '',
    hidden: false,
    disabled: false,
    open: false,
    innerHTML: '',
    classList: {
      toggle(c, force) {
        const set = new Set(String(el.className || '').split(/\s+/).filter(Boolean));
        const on = force === undefined ? !set.has(c) : Boolean(force);
        if (on) set.add(c); else set.delete(c);
        el.className = [...set].join(' ');
      },
      add(...cs) { cs.forEach((c) => el.classList.toggle(c, true)); },
      remove(...cs) { cs.forEach((c) => el.classList.toggle(c, false)); },
      contains(c) { return String(el.className || '').split(/\s+/).includes(c); },
    },
    setAttribute(k, v) {
      attrs[k] = String(v);
      if (k === 'data-kind') dataset.kind = String(v);
      if (k === 'class') el.className = String(v);
    },
    removeAttribute(k) {
      delete attrs[k];
      if (k === 'data-kind') delete dataset.kind;
    },
    hasAttribute(k) { return k in attrs; },
    hasChildNodes() { return children.length > 0; },
    getAttribute(k) { return attrs[k] ?? null; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of listeners.get(type) ?? []) fn(ev);
    },
    insertBefore(node, ref) {
      adopt(el, node);
      if (!ref) { children.push(node); return node; }
      const refIdx = children.indexOf(ref);
      if (refIdx >= 0) children.splice(refIdx, 0, node);
      else children.push(node);
      return node;
    },
    append(...items) { for (const item of items) children.push(adopt(el, item)); },
    appendChild(child) { children.push(adopt(el, child)); return child; },
    replaceChildren(...items) { children.splice(0, children.length, ...items.map((item) => adopt(el, item))); },
    remove() { leave(el); },
    focus() {},
    contains() { return false; },
    closest() { return null; },
    showModal() { el.open = true; },
    close() { el.open = false; },
    querySelector(sel) { return findAll(el, sel)[0] || null; },
    querySelectorAll(sel) { return findAll(el, sel); },
  });
  Object.defineProperty(el, 'textContent', {
    get() { return children.length ? children.map((c) => c.textContent || '').join('') : text; },
    set(v) { children.length = 0; text = String(v ?? ''); },
  });
  return el;
}

const byId = new Map();
for (const id of ['routing-status','mode-tag','routing-toggle','open-settings','page','lines','notices','apps-section','combine','toolbar-divider','add-app','shares','list-message','apps','empty','dim','panel','tip']) {
  const e = makeElement('div');
  e.id = id;
  byId.set(id, e);
}
const toggleLabel = makeElement('span');
toggleLabel.className = 'label';
byId.get('routing-toggle').append(toggleLabel);
const document = {
  title: '',
  body: makeElement('body'),
  documentElement: makeElement('html'),
  activeElement: null,
  hasFocus() { return true; },
  getElementById(id) { return byId.get(id) || makeElement('div'); },
  querySelector() { return makeElement('div'); },
  createElement(tag) { return makeElement(tag); },
  createElementNS(_ns, tag) { return makeElement(tag); },
  createDocumentFragment() { return makeElement('#fragment'); },
  createTextNode(t) { return Object.assign(new Node(), { nodeType: 3, textContent: String(t) }); },
  addEventListener() {},
};

const wvListeners = [];
const storage = new Map([['token', 'tok1']]);
const timers = new Map();
let nextTimer = 1;
const windowObj = {
  chrome: { webview: { postMessage() {}, addEventListener(type, fn) { if (type === 'message') wvListeners.push(fn); } } },
  addEventListener() {},
  matchMedia() { return { matches: false, addEventListener() {} }; },
};
windowObj.window = windowObj;

const setupState = { wifiBlocked: false, cableNotDefault: false, keepBothConnected: false, changed: { cableDefault: false, keepBoth: false } };
const sampleLine = {
  id: 'l1', alias: 'Ethernet', label: 'Cable', kind: 'wired', main: true,
  connected: true, problem: null, ping: 12, connections: 1, carrying: true,
  target: 'l1', rate: { down: 1024, up: 512 }, ssid: null, metered: false,
  strict: false, cap: null, usage: { bytes: 0, periodStart: '2026-11-01T00:00:00.000Z' },
  exhausted: false, weight: 1, share: null,
};
let currentRouting = { status: 'off', wanted: false, measuring: false, error: null, retryAt: null };
function makeState() {
  return {
    mode: 'tun', version: '1.0.0', elevated: true, routing: currentRouting,
    lines: [sampleLine], combine: { on: false, active: false, mode: 'auto', shares: {} },
    setup: setupState, settings: { checkForUpdates: false, ipv6: 'off' },
    apps: [], outside: [], events: [], usageError: null,
  };
}
function noticeTexts() {
  return byId.get('notices').children.map((c) => c.textContent);
}
async function tickPoll() {
  const fn = Array.from(timers.values()).pop();
  assert(fn, 'expected scheduled poll timer');
  timers.clear();
  fn();
  await new Promise((r) => setTimeout(r, 20));
}

const sandbox = {
  Node, window: windowObj, document,
  sessionStorage: {
    getItem(k) { return storage.has(k) ? storage.get(k) : null; },
    setItem(k, v) { storage.set(k, String(v)); },
    removeItem(k) { storage.delete(k); },
  },
  location: { hash: '', pathname: '/', replace() {} },
  history: { replaceState() {} },
  matchMedia: windowObj.matchMedia,
  URL: { createObjectURL() { return 'blob:1'; }, revokeObjectURL() {} },
  setTimeout(fn) { const id = nextTimer++; timers.set(id, fn); return id; },
  clearTimeout(id) { timers.delete(id); },
  Map, Set, Date, Math, Number, String, Boolean, Array, Object, JSON, Error, RegExp, Promise, console,
  ResizeObserver: class { observe() {} }, devicePixelRatio: 1,
  localStorage: (() => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; })(),
  fetch: async (path) => {
    if (path === '/api/routing') {
      return { ok: false, status: 500, async json() { return { error: 'Something went wrong. Try again.' }; } };
    }
    return { ok: true, status: 200, async json() { return makeState(); } };
  },
};

vm.runInNewContext(appCode, sandbox);

(async () => {
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(noticeTexts(), []);

  // Attempt 1 of turning routing on fails with HTTP 500.
  byId.get('routing-toggle').dispatchEvent('click');
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(noticeTexts(), ['Something went wrong. Try again.']);

  // While Control shows its own routing error notice, do not duplicate the generic actionError underneath.
  currentRouting = { status: 'error', wanted: true, measuring: false, error: 'Routing failed to start.', retryAt: Date.now() + 2000 };
  await tickPoll();
  assert.equal(noticeTexts().length, 1);
  assert.match(noticeTexts()[0], /Routing failed to start\./);

  // Automatic retry succeeds: routing reaches "on", clearing the stale actionError completely.
  currentRouting = { status: 'on', wanted: true, measuring: true, error: null, retryAt: null };
  await tickPoll();
  assert.deepEqual(noticeTexts(), []);

  // Same recovery check for a transient routing-off error once routing reaches "off".
  byId.get('routing-toggle').dispatchEvent('click');
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(noticeTexts(), ['Something went wrong. Try again.']);
  currentRouting = { status: 'off', wanted: false, measuring: false, error: null, retryAt: null };
  await tickPoll();
  assert.deepEqual(noticeTexts(), []);
})().catch((err) => { console.error(err); process.exit(1); });
`
	cmd := exec.Command("node", "--max-old-space-size=2048", "-e", harness)
	cmd.Stdin = strings.NewReader(string(transformed))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node runtime check failed: %v\n%s", err, out)
	}
}

func TestServiceAppJSCombineAutoHidesFixedShareBars(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	source, err := assets.UI.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	transformed := ServiceAsset("app.js", source)
	harness := `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const appCode = fs.readFileSync(0, 'utf8');

// What a real window gives every element that the title bar uses.
class Node {
  getBoundingClientRect() { return { left: 0, top: 0, width: 0, height: 0 }; }
  toggleAttribute(k, on) { if (on) this.setAttribute(k, ''); else this.removeAttribute(k); }
}
// A node is in one list at a time, and remove() takes it out, as in a page.
function leave(node) {
  const list = node.parentNode?.children;
  const at = list ? list.indexOf(node) : -1;
  if (at >= 0) list.splice(at, 1);
  node.parentNode = null;
}
function adopt(parent, node) {
  if (node && typeof node === 'object') {
    leave(node);
    node.parentNode = parent;
  }
  return node;
}
function matchesSelector(el, sel) {
  const attrMatch = sel.match(/^([^\[]+)\[([^\]]+)\]$/);
  if (attrMatch) {
    return matchesSelector(el, attrMatch[1]) && el.hasAttribute(attrMatch[2]);
  }
  if (sel.startsWith('.')) return (el.className || '').split(/\s+/).includes(sel.slice(1));
  if (sel.startsWith('#')) return el.id === sel.slice(1);
  return el.tagName === sel.toUpperCase();
}
function findAll(root, sel, out = []) {
  for (const child of root.children || []) {
    if (matchesSelector(child, sel)) out.push(child);
    findAll(child, sel, out);
  }
  return out;
}
function makeElement(tag) {
  const attrs = {};
  const dataset = {};
  const children = [];
  const listeners = new Map();
  let text = '';
  const el = Object.assign(new Node(), {
    nodeType: 1,
    tagName: String(tag).toUpperCase(),
    id: '',
    className: '',
    hidden: false,
    disabled: false,
    open: false,
    value: '',
    dataset,
    children,
    style: (() => {
      const props = {};
      return { setProperty(k, v) { props[k] = String(v); }, getPropertyValue(k) { return props[k] ?? ''; }, removeProperty(k) { delete props[k]; } };
    })(),
    show() { el.open = true; },
    select() {},
    matches() { return false; },
    isConnected: true,
    classList: { toggle() {}, add() {}, remove() {}, contains() { return false; } },
    get childElementCount() { return children.length; },
    get firstChild() { return children[0] || null; },
    setAttribute(k, v) {
      attrs[k] = String(v);
      if (k.startsWith('data-')) dataset[k.slice(5)] = String(v);
      if (k === 'class') el.className = String(v);
    },
    removeAttribute(k) {
      delete attrs[k];
      if (k.startsWith('data-')) delete dataset[k.slice(5)];
    },
    hasAttribute(k) { return k in attrs; },
    hasChildNodes() { return children.length > 0; },
    getAttribute(k) { return attrs[k] ?? null; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of listeners.get(type) ?? []) fn(ev);
    },
    insertBefore(node, ref) {
      adopt(el, node);
      if (!ref) { children.push(node); return node; }
      const refIdx = children.indexOf(ref);
      if (refIdx >= 0) children.splice(refIdx, 0, node);
      else children.push(node);
      return node;
    },
    append(...items) { for (const item of items) children.push(adopt(el, item)); },
    appendChild(child) { children.push(adopt(el, child)); return child; },
    replaceChildren(...items) { children.splice(0, children.length, ...items.map((item) => adopt(el, item))); },
    remove() { leave(el); },
    focus() {},
    contains() { return false; },
    closest() { return null; },
    showModal() { el.open = true; },
    close() { el.open = false; },
    querySelector(sel) { return findAll(el, sel)[0] || null; },
    querySelectorAll(sel) { return findAll(el, sel); },
  });
  Object.defineProperty(el, 'textContent', {
    get() { return children.length ? children.map((c) => c.textContent || '').join('') : text; },
    set(v) { children.length = 0; text = String(v ?? ''); },
  });
  return el;
}

const byId = new Map();
for (const id of ['routing-status','mode-tag','routing-toggle','open-settings','page','lines','notices','apps-section','combine','toolbar-divider','add-app','shares','list-message','apps','empty','dim','panel','tip']) {
  const e = makeElement('div');
  e.id = id;
  byId.set(id, e);
}
const toggleLabel = makeElement('span');
toggleLabel.className = 'label';
byId.get('routing-toggle').append(toggleLabel);
const document = {
  title: '',
  body: makeElement('body'),
  documentElement: makeElement('html'),
  activeElement: null,
  hasFocus() { return true; },
  getElementById(id) { return byId.get(id) || makeElement('div'); },
  querySelector() { return makeElement('div'); },
  createElement(tag) { return makeElement(tag); },
  createElementNS(_ns, tag) { return makeElement(tag); },
  createDocumentFragment() { return makeElement('#fragment'); },
  createTextNode(t) { return Object.assign(new Node(), { nodeType: 3, textContent: String(t) }); },
  addEventListener() {},
};

const storage = new Map([['token', 'tok1']]);
const timers = new Map();
let nextTimer = 1;
const windowObj = {
  chrome: { webview: { postMessage() {}, addEventListener() {} } },
  addEventListener() {},
  matchMedia() { return { matches: false, addEventListener() {} }; },
};
windowObj.window = windowObj;

const cable = {
  id: 'l1', alias: 'Ethernet', label: 'Cable', kind: 'wired', main: true,
  connected: true, problem: null, ping: 12, connections: 5, carrying: true,
  target: 'l1', rate: { down: 900000, up: 12000 }, ssid: null, metered: false,
  strict: false, cap: null, usage: { bytes: 0, periodStart: '2026-11-01T00:00:00.000Z' },
  exhausted: false, weight: 1, share: 0.5,
};
const wifi = {
  id: 'l2', alias: 'Wi-Fi', label: 'Wi-Fi stick', kind: 'wifi', main: false,
  connected: true, problem: null, ping: 35, connections: 3, carrying: true,
  target: 'l2', rate: { down: 400000, up: 10000 }, ssid: 'HomeWiFi', metered: false,
  strict: false, cap: null, usage: { bytes: 0, periodStart: '2026-11-01T00:00:00.000Z' },
  exhausted: false, weight: 1, share: 0.5,
};
const vpn = {
  id: 'v1', alias: 'WireGuard', label: 'Work VPN', kind: 'vpn', vpn: true, main: false,
  connected: true, problem: null, ping: 40, connections: 0, carrying: false,
  target: 'v1', rate: { down: 0, up: 0 }, ssid: null, metered: false,
  strict: true, onlyChosen: true, cap: null, usage: { bytes: 0, periodStart: '2026-11-01T00:00:00.000Z' },
  exhausted: false, weight: 1, share: null,
};

let currentLines = [cable, wifi];
let currentCombine = { on: true, active: true, mode: 'auto', shares: { l1: 0.5, l2: 0.5 } };
function makeState() {
  return {
    mode: 'tun', version: '1.0.0', elevated: true,
    routing: { status: 'on', wanted: true, measuring: true, error: null, retryAt: null },
    lines: currentLines,
    combine: currentCombine,
    setup: { wifiBlocked: false, cableNotDefault: false, keepBothConnected: false, changed: { cableDefault: false, keepBoth: false } },
    settings: { checkForUpdates: false, ipv6: 'off' },
    apps: [], outside: [], events: [], usageError: null,
  };
}
async function tickPoll() {
  const fn = Array.from(timers.values()).pop();
  assert(fn, 'expected scheduled poll timer');
  timers.clear();
  fn();
  await new Promise((r) => setTimeout(r, 20));
}

const sandbox = {
  Node, window: windowObj, document,
  sessionStorage: {
    getItem(k) { return storage.has(k) ? storage.get(k) : null; },
    setItem(k, v) { storage.set(k, String(v)); },
    removeItem(k) { storage.delete(k); },
  },
  location: { hash: '', pathname: '/', replace() {} },
  history: { replaceState() {} },
  matchMedia: windowObj.matchMedia,
  URL: { createObjectURL() { return 'blob:1'; }, revokeObjectURL() {} },
  setTimeout(fn) { const id = nextTimer++; timers.set(id, fn); return id; },
  clearTimeout(id) { timers.delete(id); },
  Map, Set, Date, Math, Number, String, Boolean, Array, Object, JSON, Error, RegExp, Promise, console,
  ResizeObserver: class { observe() {} }, devicePixelRatio: 1,
  localStorage: (() => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; })(),
  fetch: async () => ({ ok: true, status: 200, async json() { return makeState(); } }),
};

vm.runInNewContext(appCode, sandbox);

(async () => {
  await new Promise((r) => setTimeout(r, 20));
  const combine = byId.get('combine');
  const text = combine.querySelector('.feature-text');
  const shares = byId.get('shares');
  const shareValues = () => shares.querySelectorAll('.share-input').map((input) => input.value);

  // 1. Auto mode with two sharing lines: live free-speed copy, no fixed 50% share bars.
  assert.equal(text.textContent, 'Apps set to Shared use whichever line has free speed.');
  assert.equal(shares.hidden, true);
  assert.equal(shares.querySelectorAll('.share').length, 0);

  // 2. Auto mode with a VPN line present: still no share bars; the explanation names what is left out.
  currentLines = [cable, wifi, vpn];
  await tickPoll();
  assert.equal(text.textContent, 'Apps set to Shared use whichever line has free speed. The Work VPN is left out.');
  assert.equal(shares.hidden, true);
  assert.equal(shares.querySelectorAll('.share-range').length, 0);

  // 3. Manual mode: manual copy, a slider and a typed percentage per line.
  currentLines = [{ ...cable, weight: 70 }, { ...wifi, weight: 30 }];
  currentCombine = { on: true, active: true, mode: 'manual', shares: { l1: 0.7, l2: 0.3 } };
  await tickPoll();
  assert.equal(text.textContent, 'Apps set to Shared split new connections by your shares below.');
  assert.equal(shares.hidden, false);
  assert.equal(shares.querySelectorAll('.share-range').length, 2);
  assert.deepEqual(shareValues(), ['70', '30']);

  // 4. Manual with a strict 3rd physical line: it shows beside the shares, left out, with why.
  const strictLine = { ...wifi, id: 'l3', alias: 'Cellular', label: 'Phone hotspot', strict: true, share: null };
  currentLines = [{ ...cable, weight: 70 }, { ...wifi, weight: 30 }, strictLine];
  await tickPoll();
  assert.equal(shares.hidden, false);
  assert.equal(shares.querySelectorAll('.share-range').length, 2);
  assert.match(shares.textContent, /Phone hotspot/);
  assert.match(shares.textContent, /Chosen apps only/);

  // 5. Back to Auto with that line: no share bars; the explanation names it instead.
  currentLines = [cable, wifi, strictLine];
  currentCombine = { on: true, active: true, mode: 'auto', shares: { l1: 0.5, l2: 0.5 } };
  await tickPoll();
  assert.equal(text.textContent, 'Apps set to Shared use whichever line has free speed. The Phone hotspot is left out.');
  assert.equal(shares.hidden, true);
})().catch((err) => { console.error(err); process.exit(1); });
`
	cmd := exec.Command("node", "--max-old-space-size=2048", "-e", harness)
	cmd.Stdin = strings.NewReader(string(transformed))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node runtime check failed: %v\n%s", err, out)
	}
}
