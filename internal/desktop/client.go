package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	PollInterval          = time.Second
	RequestTimeout        = 2500 * time.Millisecond
	ActionRequestTimeout  = 10 * time.Second
	RoutingRequestTimeout = 35 * time.Second
	QuitRequestTimeout    = 35 * time.Second
	QuitDeadline          = 45 * time.Second
	FailureLimit          = 3
	OpenDebounce          = 1500 * time.Millisecond
)

// ErrUnauthorized indicates Control rejected the current session token.
var ErrUnauthorized = errors.New("unauthorized session token")

// RequestError is Control's answer to a request it refused. Message is the
// reason in the words the window shows, or "" when it gave none.
type RequestError struct {
	Status  int
	Message string
}

func (e *RequestError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

// Client talks to Control's local loopback HTTP API.
type Client struct {
	http *http.Client

	mu             sync.RWMutex
	baseURL        string
	token          string
	onUnauthorized func(context.Context) (string, bool)
}

// NewClient constructs a loopback-only Client. baseURL may be empty initially
// and supplied later via SetEndpoint once Control is connected.
func NewClient(baseURL, token string) (*Client, error) {
	c := &Client{
		http: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			},
		},
	}
	if baseURL != "" || token != "" {
		if err := c.SetEndpoint(baseURL, token); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// SetUnauthorizedHook sets a callback invoked on HTTP 401 to refresh the
// session token over IPC and retry the request once.
func (c *Client) SetUnauthorizedHook(fn func(context.Context) (string, bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onUnauthorized = fn
}

// SetEndpoint updates the validated loopback base URL and X-Token.
func (c *Client) SetEndpoint(baseURL, token string) error {
	cleanURL := ""
	if baseURL != "" {
		u, err := validateLoopbackURL(baseURL)
		if err != nil {
			return err
		}
		cleanURL = strings.TrimRight(u.String(), "/")
	}
	c.mu.Lock()
	c.baseURL = cleanURL
	c.token = token
	c.mu.Unlock()
	return nil
}

// Endpoint returns the current validated base URL and token.
func (c *Client) Endpoint() (string, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.baseURL, c.token
}

func validateLoopbackURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid control URL: %w", err)
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("refusing non-http control URL scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return nil, fmt.Errorf("refusing non-loopback control host %q", host)
	}
	return u, nil
}

func (c *Client) FetchState(ctx context.Context) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodGet, "/api/state", nil, RequestTimeout)
}

func (c *Client) SetRouting(ctx context.Context, on bool) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/api/routing", map[string]any{"on": on}, RoutingRequestTimeout)
	return err
}

func (c *Client) SetCombine(ctx context.Context, on bool) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/api/combine", map[string]any{"on": on}, ActionRequestTimeout)
	return err
}

func (c *Client) SetAppLine(ctx context.Context, path string, line *string) error {
	var target any
	if line != nil {
		target = *line
	}
	_, err := c.doJSON(ctx, http.MethodPost, "/api/app-line", map[string]any{
		"path": path,
		"line": target,
	}, ActionRequestTimeout)
	return err
}

func (c *Client) DismissUpdate(ctx context.Context, version string) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/api/update/dismiss", map[string]any{"version": version}, ActionRequestTimeout)
	return err
}

func (c *Client) CheckForUpdate(ctx context.Context) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, "/api/update/check", map[string]any{}, 20*time.Second)
}

func (c *Client) ApplyUpdateState(ctx context.Context, version string) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, "/api/update/apply", map[string]any{"version": version}, ActionRequestTimeout)
}

func (c *Client) ApplyUpdate(ctx context.Context, version string) error {
	_, err := c.ApplyUpdateState(ctx, version)
	return err
}

func (c *Client) Quit(ctx context.Context) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/api/quit", map[string]any{}, QuitRequestTimeout)
	return err
}

// FetchIcon returns an app's icon as Control serves it for the window: a PNG
// on Windows. key is the app's "key" in the state.
func (c *Client) FetchIcon(ctx context.Context, key string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, "/api/icon?key="+url.QueryEscape(key), nil, RequestTimeout)
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, timeout time.Duration) (map[string]any, error) {
	raw, err := c.do(ctx, method, path, body, timeout)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

// do sends one request, and once more with a fresh token when Control turned
// the old one away.
func (c *Client) do(ctx context.Context, method, path string, body any, timeout time.Duration) ([]byte, error) {
	raw, err := c.doOnce(ctx, method, path, body, timeout)
	if errors.Is(err, ErrUnauthorized) {
		c.mu.RLock()
		hook := c.onUnauthorized
		c.mu.RUnlock()
		if hook != nil {
			if nextTok, ok := hook(ctx); ok && nextTok != "" {
				c.mu.Lock()
				c.token = nextTok
				c.mu.Unlock()
				return c.doOnce(ctx, method, path, body, timeout)
			}
		}
	}
	return raw, err
}

// doOnce returns a successful response's body.
func (c *Client) doOnce(ctx context.Context, method, path string, body any, timeout time.Duration) ([]byte, error) {
	baseURL, token := c.Endpoint()
	if baseURL == "" || token == "" {
		return nil, errors.New("control session not connected")
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Token", token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		refused := &RequestError{Status: resp.StatusCode}
		var errObj map[string]any
		if json.Unmarshal(raw, &errObj) == nil {
			refused.Message = textVal(errObj, "error")
		}
		return nil, refused
	}
	return raw, nil
}
