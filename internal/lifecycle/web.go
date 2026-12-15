package lifecycle

import (
	"embed"
	"fmt"
	"net/http"
	"strings"
)

//go:embed web/*
var browser embed.FS

func servePair(w http.ResponseWriter, r *http.Request, port int) {
	origin := fmt.Sprintf("127.0.0.1:%d", port)
	if r.Host != origin && r.Host != fmt.Sprintf("localhost:%d", port) {
		http.Error(w, "Forbidden", 403)
		return
	}
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", 405)
		return
	}
	name, content := "pair.html", "text/html; charset=utf-8"
	if r.URL.Path == "/pair.js" {
		name, content = "pair.js", "text/javascript; charset=utf-8"
	}
	if r.URL.Path == "/pair.css" {
		name, content = "pair.css", "text/css; charset=utf-8"
	}
	b, err := browser.ReadFile("web/" + name)
	if err != nil {
		http.Error(w, "Pairing page unavailable", 500)
		return
	}
	w.Header().Set("Content-Type", content)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}

// ServiceAsset serves the window's script without the address handoff. The
// demo and the Node server pass the key in the address (#token=); Net Switch's
// own service never does: its window hands the key over in a message, and a
// browser without one is sent to pairing. Everything else in ui/app.js is
// served as written.
func ServiceAsset(name string, b []byte) []byte {
	if name != "app.js" {
		return b
	}
	source := string(b)
	const head = "function readToken() {"
	start := strings.Index(source, head)
	if start < 0 || strings.Count(source, head) != 1 {
		panic("embedded UI readToken contract changed")
	}
	end := strings.Index(source[start:], "\n}\n")
	if end < 0 {
		panic("embedded UI readToken contract changed")
	}
	return []byte(source[:start] + `function readToken() {
  const current = sessionStorage.getItem('token');
  const hasWebView = Boolean(window.chrome && window.chrome.webview);
  if (!current) {
    if (!hasWebView) location.replace('/pair');
    return null;
  }
  return current;
}` + source[start+end+2:])
}
