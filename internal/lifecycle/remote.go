package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/kekawia/net-switch/internal/buildinfo"
	ce "github.com/kekawia/net-switch/internal/control/engine"
	"github.com/kekawia/net-switch/internal/engine/host"
	"github.com/kekawia/net-switch/internal/engine/protocol"
	"github.com/kekawia/net-switch/internal/engine/proxy"
	"github.com/kekawia/net-switch/internal/localipc"
	"github.com/kekawia/net-switch/internal/service"
)

// isRPCRejection tells an engine's explicit refusal (a reply with an error)
// from a transport failure. A refused start keeps the connection: the engine
// is alive and its status tells Control what happened.
func isRPCRejection(err error) bool {
	var rejection rpcError
	return errors.As(err, &rejection)
}

// Remote implements Control's existing engine boundary over the native engine
// control protocol.
type Remote struct {
	mu                   sync.Mutex
	connect              sync.Mutex
	stop                 sync.Mutex
	stopFlight           *stopResult
	stopAcknowledged     string // instance whose stop completed before service exit
	rpc                  *RPC
	instance             string
	epoch                uint64
	snapshot             ce.Snapshot
	desired              *ce.Revision
	endpoint             localipc.Endpoint
	ctx                  context.Context
	log                  func(string)
	recovering, stopping bool
	recovery             uint64
	unownedRecovery      uint64
	attempt              uint64
	// beforeLoad runs between fixing the attempt's session and sending the
	// start; nil in production, a test hook for the reattach race.
	beforeLoad   func()
	dial         func(context.Context, localipc.Endpoint) (*localipc.Conn, error)
	startService func(context.Context, string) error
	queryService func(string) (service.Status, error)
	waitStopped  func(context.Context, string) error
	forceStop    func(context.Context, string) error
	wakeGrace    time.Time
	// outcome reads a stopped native instance's cleanup result (host.ReadOutcome).
	outcome       func(string) (host.Outcome, error)
	Credentials   func() (map[string]proxy.Credentials, error)
	credsInstance string
	// renewal is the lease renewal timing; zero fields use the defaults below.
	renewal renewalTiming
}

// Lease renewal. The engine's lease lasts protocol.Lease (30 s) and Control
// renews it every 5 s. A renewal that is only slow, because the PC is
// overloaded rather than the engine gone, must not end a working connection:
// tearing it down forces a reattach whose durable epoch write is the slowest
// thing to do on a busy PC, and the lease runs out while it waits. That turned
// one Android build into ten routing drops on 2026-11-23. A request deadline
// is not a transport failure (rpc.go), so one renewal at a time waits for its
// answer for as long as the lease budget allows: until 20 s after the last
// renewal that landed, which still leaves 10 s of the lease for a reattach.
// While the PC is overloaded there is nothing to leave them for: a reattach
// waits behind the same programs, needs more answers than one, and gave up on
// each after 5 s until the lease was over (2026-12-25, an engine kept off the
// processors). The renewal then has the whole lease.
// Resending instead would not help: the RPC writer drops a request whose
// deadline passed before it was written. A renewal slower than timeout is
// logged with the PC's load.
type renewalTiming struct {
	every, timeout, giveUp, lease time.Duration
	load                          func() pcLoad
}

func (t renewalTiming) withDefaults() renewalTiming {
	if t.every <= 0 {
		t.every = 5 * time.Second
	}
	if t.timeout <= 0 {
		t.timeout = 4 * time.Second
	}
	if t.giveUp <= 0 {
		t.giveUp = 20 * time.Second
	}
	if t.lease <= 0 {
		t.lease = protocol.Lease
	}
	if t.load == nil {
		t.load = readLoad
	}
	return t
}

func NewRemote(ctx context.Context, log func(string)) *Remote {
	return &Remote{ctx: ctx, log: log, endpoint: localipc.Endpoint{Path: localipc.DefaultPath("engine"), Kind: "engine", Service: service.Engine}, snapshot: ce.Snapshot{Status: "off"}, dial: localipc.DialNativeEngine, startService: service.Start, queryService: service.Query, waitStopped: service.WaitStopped}
}
func (r *Remote) Snapshot() ce.Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Policy contains slices/maps read by Control outside its state lock.
	b, _ := json.Marshal(r.snapshot)
	var s ce.Snapshot
	_ = json.Unmarshal(b, &s)
	if s.Status == "on" && r.rpc != nil {
		select {
		case <-r.rpc.Done():
			s.Status = "starting"
			if r.stopAcknowledged != "" && r.stopAcknowledged == r.instance {
				s.Status = "stopping"
			}
		default:
		}
	}
	return s
}

// Fail shows an error Control itself decided (the five-failure latch, missing
// administrator rights). Nothing ended, so it mints no FailureID: an existing
// instance-ending identity stays, and a shown refusal stays uncountable.
// Minting one here made the fifth refusal's latch display count as a sixth
// failure on the next status read.
func (r *Remote) Fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	message := err.Error()
	r.snapshot.Status = "error"
	r.snapshot.Error = &message
}

// failInstance publishes an instance-ending outcome Remote itself observed.
func (r *Remote) failInstance(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failLocked(err)
}
func (r *Remote) failLocked(err error) { r.failWithReasonLocked(err, "") }

// failWithReasonLocked publishes an instance-ending outcome: an error with a
// FailureID Control counts once. A start the engine refused while its instance
// kept running is not published this way; it goes back to Control in Start's
// result (ce.StartRefused), and the status shown meanwhile carries no FailureID.
func (r *Remote) failWithReasonLocked(err error, reason string) {
	message := err.Error()
	if r.snapshot.Status != "error" || r.snapshot.FailureID == "" {
		r.snapshot.FailureID = r.instance
		if r.snapshot.FailureID == "" {
			r.snapshot.FailureID = randomID()
		}
	}
	r.snapshot.Status = "error"
	r.snapshot.Error = &message
	r.snapshot.Reason = reason
	r.snapshot.VPNFirewall = nil // its watch over the kill switch ended with it
}
func (r *Remote) disconnect(rpc *RPC, err error) {
	r.mu.Lock()
	if r.rpc != rpc || r.ctx.Err() != nil {
		r.mu.Unlock()
		return
	}
	if r.stopping {
		r.mu.Unlock()
		r.log("engine transport interrupted during stop; deferring recovery: " + err.Error())
		return
	}
	r.rpc = nil
	// Until recovery has classified this instance's outcome, Control must not
	// be able to restart: a shown refusal (an error with no FailureID) would
	// otherwise count as restartable once its backoff passed, a replacement
	// could attach first, and the death would never be reported. An
	// instance-ending error already classified keeps its status and identity.
	if r.snapshot.Status != "error" || r.snapshot.FailureID == "" {
		r.snapshot.Status = "starting"
		if r.stopAcknowledged != "" && r.stopAcknowledged == r.instance {
			r.snapshot.Status = "stopping"
		}
	}
	already := r.recovering
	if !already {
		r.recovering = true
		r.recovery++
	}
	id := r.recovery
	r.mu.Unlock()
	if rpc != nil {
		rpc.Close()
	}
	r.log("engine transport interrupted; checking the existing service before counting a failure: " + err.Error())
	if !already {
		go r.recoverConnection(err, id)
	}
}
func (r *Remote) recoverConnection(cause error, id uint64) {
	defer func() {
		r.mu.Lock()
		if r.recovery == id {
			r.recovering = false
		}
		r.mu.Unlock()
	}()
	var pendingSince time.Time
	for r.ctx.Err() == nil {
		r.mu.Lock()
		stopping := r.stopping
		r.mu.Unlock()
		if stopping {
			return
		}
		ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
		err := r.Attach(ctx, false)
		cancel()
		if err == nil {
			r.mu.Lock()
			live := r.rpc != nil
			if live {
				select {
				case <-r.rpc.Done():
					live = false
				default:
				}
			}
			if live {
				r.recovering = false
			}
			r.mu.Unlock()
			if live {
				r.log("reattached to engine after transport interruption")
				return
			}
			continue
		}
		r.mu.Lock()
		instance, attempt := r.instance, r.attempt
		r.mu.Unlock()
		status, queryErr := r.queryService(service.Engine)
		if queryErr == nil && status.Stopped {
			class, readErr := r.classifyExit(instance, status)
			if readErr != nil {
				r.log("cannot read engine exit classification: " + readErr.Error())
			}
			if class.pending {
				// The manager stopped the service but its recovery command or
				// ExecStopPost has not published the cleanup result yet.
				if pendingSince.IsZero() {
					pendingSince = time.Now()
				}
				if time.Since(pendingSince) < adapterLostPendingBound {
					if localipc.Pause(r.ctx, 500*time.Millisecond) != nil {
						return
					}
					continue
				}
				r.log(fmt.Sprintf("engine cleanup result still pending after %s (%s); counting the exit as a failure", adapterLostPendingBound, describeExit(status)))
				class = exitClass{}
			}
			r.mu.Lock()
			stopping = r.stopping
			grace := time.Now().Before(r.wakeGrace)
			current := r.recovery == id && r.rpc == nil && r.instance == instance && r.attempt == attempt
			if current && !stopping && !grace {
				if instance == "" && r.unownedRecovery == id {
					// A service observed running without an authenticated session
					// is not an instance whose crash we can count.
					r.snapshot = ce.Snapshot{Status: "off"}
				} else {
					switch class.reason {
					case "lease-expired", exitStopped:
						// Routing is off; the supervisor restarts it if still wanted.
						r.snapshot = ce.Snapshot{Status: "off"}
					case ce.ReasonAdapterLost:
						r.failWithReasonLocked(fmt.Errorf("adapter lost; the engine cleaned up and exited (%s)", describeExit(status)), ce.ReasonAdapterLost)
					default:
						r.failLocked(fmt.Errorf("engine instance exited: %w", cause))
					}
				}
			}
			r.mu.Unlock()
			if !current {
				// Starts and stops can invalidate a query while it is in flight.
				// A stale result must not turn recovery into an unbounded retry loop.
				if localipc.Pause(r.ctx, time.Second) != nil {
					return
				}
				continue
			}
			if grace {
				if localipc.Pause(r.ctx, time.Second) != nil {
					return
				}
				continue
			}
			return
		}
		if localipc.Pause(r.ctx, time.Second) != nil {
			return
		}
	}
}
func (r *Remote) Wake() {
	r.mu.Lock()
	r.wakeGrace = time.Now().Add(10 * time.Second)
	rpc := r.rpc
	r.mu.Unlock()
	if rpc != nil {
		go func() {
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			defer cancel()
			if err := r.call(ctx, "renew", nil, "", nil); err != nil {
				r.disconnect(rpc, err)
			}
		}()
	}
}
func (r *Remote) Attach(ctx context.Context, start bool) error {
	r.connect.Lock()
	defer r.connect.Unlock()
	r.mu.Lock()
	connected, stopping := r.rpc != nil, r.stopping
	r.mu.Unlock()
	if connected {
		return nil
	}
	if stopping {
		return errors.New("engine stop in progress")
	}
	c, err := r.dial(ctx, r.endpoint)
	if err != nil && start {
		if err = r.startService(ctx, service.Engine); err != nil {
			return err
		}
		c, err = r.dial(ctx, r.endpoint)
	}
	if err != nil {
		return err
	}
	rpc := NewRPCWithEvents(c, r.acknowledgeTerminal)
	ok := false
	defer func() {
		if !ok {
			rpc.Close()
		}
	}()
	var hello struct {
		Version      string   `json:"version"`
		Instance     string   `json:"engineInstanceId"`
		Capabilities []string `json:"capabilities"`
	}
	if err = rpc.Call(ctx, map[string]any{"method": "hello"}, &hello); err != nil {
		return err
	}
	if hello.Version != buildinfo.String() {
		return fmt.Errorf("engine version %q is incompatible with Control %q", hello.Version, buildinfo.String())
	}
	if _, err := nativeDialect(hello.Capabilities); err != nil {
		return err
	}
	var attach struct {
		Epoch  uint64          `json:"epoch"`
		Status protocol.Status `json:"status"`
	}
	if err = rpc.Call(ctx, map[string]any{"method": "attach", "engineInstanceId": hello.Instance, "epoch": 0}, &attach); err != nil {
		return err
	}
	if attach.Epoch == 0 {
		return errors.New("engine returned a zero epoch")
	}
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return errors.New("engine stop in progress")
	}
	r.rpc = rpc
	r.instance = hello.Instance
	r.epoch = attach.Epoch
	r.snapshot = r.nativeSnapshotLocked(attach.Status)
	r.snapshot.Instance = hello.Instance
	// An error status of a running instance (a start it refused) is shown,
	// not counted: it carries no FailureID. Only instance-ending outcomes do.
	if start && r.snapshot.Status != "on" {
		r.snapshot.Status = "starting"
		r.snapshot.Error = nil
	}
	r.mu.Unlock()
	ok = true
	go r.renew(rpc)
	go r.pollStats(rpc)
	return nil
}
func (r *Remote) renew(rpc *RPC) {
	timing := r.renewal.withDefaults()
	tick := time.NewTicker(timing.every)
	defer tick.Stop()
	renewed := time.Now()
	for {
		select {
		case <-r.ctx.Done():
			rpc.Close()
			return
		case <-rpc.Done():
			r.disconnect(rpc, errors.New("engine connection closed"))
			return
		case <-tick.C:
			started, load := time.Now(), timing.load()
			left := func(budget time.Duration) time.Duration {
				return max(timing.timeout, budget-started.Sub(renewed))
			}
			slow := time.AfterFunc(timing.timeout, func() {
				r.log(fmt.Sprintf("engine lease renewal is slow (no answer within %s); waiting for it while the lease lasts (%s)", timing.timeout, systemLoad()))
			})
			ctx, cancel := context.WithTimeout(r.ctx, left(timing.lease))
			giveUp := time.AfterFunc(left(timing.giveUp), func() {
				if !load.overloadedUntil(timing.load()) {
					cancel()
				}
			})
			err := r.call(ctx, "renew", nil, "", nil)
			unanswered := ctx.Err() != nil
			giveUp.Stop()
			cancel()
			if !slow.Stop() && err == nil {
				r.log(fmt.Sprintf("engine lease renewed after %s", time.Since(started).Round(100*time.Millisecond)))
			}
			if err == nil {
				renewed = time.Now()
				continue
			}
			if unanswered {
				err = fmt.Errorf("no lease renewal for %s", time.Since(renewed).Round(100*time.Millisecond))
			}
			r.disconnect(rpc, err)
			return
		}
	}
}
func (r *Remote) pollStats(rpc *RPC) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-rpc.Done():
			return
		case <-tick.C:
			ctx, cancel := context.WithTimeout(r.ctx, 4*time.Second)
			err := r.refresh(ctx)
			cancel()
			if err != nil {
				r.log("engine stats unavailable (lease renewal remains independent): " + err.Error())
			}
		}
	}
}

// call sends one fenced request.
func (r *Remote) call(ctx context.Context, method string, payload any, opID string, out any) error {
	return r.request(ctx, method, payload, opID, "", out)
}
func (r *Remote) request(ctx context.Context, method string, payload any, opID, cursor string, out any) error {
	return r.fencedRequest(ctx, "", method, payload, opID, cursor, out)
}

// fencedRequest sends on the session captured under the lock. When fence names
// an engine instance, the request is refused unless that is still the attached
// instance, and the request itself carries that instance and epoch, so a
// replacement attached in between is rejected by the engine, never by luck.
func (r *Remote) fencedRequest(ctx context.Context, fence, method string, payload any, opID, cursor string, out any) error {
	r.mu.Lock()
	rpc, instance, epoch := r.rpc, r.instance, r.epoch
	r.mu.Unlock()
	if fence != "" && fence != instance {
		return fmt.Errorf("%s belongs to engine instance %s; the attached instance is %s", method, fence, instance)
	}
	return r.sendOn(ctx, rpc, instance, epoch, method, payload, opID, cursor, out)
}

// sendOn sends one request on a session fixed by the caller, addressed to the
// instance and epoch that session attached, so a reattach between the
// caller's capture and the send can neither redirect the request nor let its
// answer be taken for another session's.
func (r *Remote) sendOn(ctx context.Context, rpc *RPC, instance string, epoch uint64, method string, payload any, opID, cursor string, out any) error {
	limit := 25 * time.Second
	if method == "start" {
		limit = startPatience
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if rpc == nil {
		return errors.New("engine service is not attached")
	}
	request := map[string]any{"method": method, "engineInstanceId": instance, "epoch": epoch}
	if fields, ok := payload.(map[string]any); ok {
		for k, v := range fields {
			request[k] = v
		}
	}
	if opID != "" {
		request["opId"] = opID
	}
	if cursor != "" {
		request["cursor"] = cursor
	}
	return rpc.Call(ctx, request, out)
}
func (r *Remote) refresh(ctx context.Context) error {
	return r.nativeRefresh(ctx)
}

// startPatience is how long the engine may take to turn routing on, counted
// from when it is asked. Its own host ends a start after nativeStartBound and
// says why, so Control only waits a little longer than that. On 2026-12-24 it
// gave up after 25 s in all, four seconds before the card was ready, and the
// start that would have worked was undone and done again.
const startPatience = nativeStartBound + 5*time.Second

// Start brings up the engine's service if needed and turns routing on. When
// ctx ends, because the owner turned routing off meanwhile, the engine undoes
// the start; the service still comes up first, as only an attached engine can
// be stopped cleanly.
func (r *Remote) Start(ctx context.Context, p ce.Policy) error {
	r.mu.Lock()
	r.stopping = false
	r.stopAcknowledged = ""
	r.attempt++
	attempt := r.attempt
	// Failures before an instance exists belong to this one start attempt.
	if r.rpc == nil && !r.recovering {
		r.instance = ""
		r.snapshot.FailureID = ""
	}
	if r.snapshot.Status != "on" {
		r.snapshot.Status = "starting"
		r.snapshot.Error = nil
	}
	r.mu.Unlock()
	attach, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	if err := r.Attach(attach, true); err != nil {
		status, queryErr := r.queryService(service.Engine)
		if queryErr == nil && status.Stopped {
			r.failInstance(err)
		} else {
			// SCM may still be bringing up the instance after our wait timed
			// out. Keep following it; do not leave a permanent "starting".
			r.disconnect(nil, err)
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The session, instance and attempt this request belongs to are fixed
	// before it is sent, the request goes out on that very session, and its
	// outcome is published only if that session is still the attached one.
	r.mu.Lock()
	revision, running := r.desired, r.snapshot.Status == "on"
	rpc, instance, epoch := r.rpc, r.instance, r.epoch
	r.mu.Unlock()
	if revision == nil || !reflect.DeepEqual(revision.Policy, p) {
		return errors.New("start requires a durable complete desired revision")
	}
	if r.beforeLoad != nil {
		r.beforeLoad()
	}
	if _, err := r.nativeLoad(ctx, rpc, instance, epoch, *revision, running); err != nil {
		if isRPCRejection(err) {
			// The engine answered and stays attached, so this attempt
			// failed while the instance lives on. That is a failed start
			// (spec §2), and it is counted exactly once by Control from
			// this call's own result; the status shown meanwhile carries no
			// FailureID, so no poll, reattach or retry can count it again.
			// A transport error takes the other branch; its outcome is
			// published once by connection recovery, never here as well.
			// A refused apply on an engine that was already on is not a
			// failed start: forwarding continues on the loaded revision and
			// Control resolves the conflict by raising its number (§3.3).
			if running {
				return err
			}
			r.mu.Lock()
			if r.rpc == rpc && rpc != nil && r.instance == instance && !r.stopping {
				message := err.Error()
				r.snapshot.Status, r.snapshot.Error, r.snapshot.Reason, r.snapshot.FailureID = "error", &message, "", ""
			}
			r.mu.Unlock()
			// The answer is only a sentence. The engine's status says whether a
			// VPN's kill switch was the reason, which is no failure.
			if err := r.refresh(ctx); err != nil {
				r.log("engine status after a refused start: " + err.Error())
			}
			return &ce.StartRefused{Instance: instance, Attempt: attempt, Err: err}
		} else if rpc != nil {
			r.disconnect(rpc, err)
		}
		return err
	}
	return r.refresh(ctx)
}
func (r *Remote) Restore(revision *ce.Revision) { r.mu.Lock(); r.desired = revision; r.mu.Unlock() }
func (r *Remote) Apply(ctx context.Context, revision ce.Revision) (ce.Acknowledgement, error) {
	r.Restore(&revision)
	r.mu.Lock()
	rpc, instance, epoch := r.rpc, r.instance, r.epoch
	s := r.snapshot
	r.mu.Unlock()
	if rpc == nil || s.Status != "on" {
		// A policy may be edited while routing is off. It is not represented
		// as loaded in the remote snapshot; start will send the complete record.
		return ce.Acknowledgement{Number: revision.Number, Hash: revision.Hash, Instance: s.Instance}, nil
	}
	ack, err := r.nativeLoad(ctx, rpc, instance, epoch, revision, true)
	if err == nil {
		err = r.refresh(ctx)
	}
	return ack, err
}

type stopResult struct {
	done  chan struct{}
	err   error
	owner context.Context
}

func (r *Remote) Stop(ctx context.Context) (err error) {
	for retried := false; ; {
		r.stop.Lock()
		if flight := r.stopFlight; flight != nil {
			r.stop.Unlock()
			select {
			case <-flight.done:
				if !retried && ctx.Err() == nil && flight.owner.Err() != nil && (errors.Is(flight.err, context.Canceled) || errors.Is(flight.err, context.DeadlineExceeded)) {
					retried = true
					continue
				}
				return flight.err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		flight := &stopResult{done: make(chan struct{}), owner: ctx}
		r.stopFlight = flight
		r.stop.Unlock()
		defer func() {
			panicked := recover()
			if panicked != nil {
				err = fmt.Errorf("engine stop panicked: %v", panicked)
			}
			r.stop.Lock()
			flight.err = err
			r.stopFlight = nil
			close(flight.done)
			r.stop.Unlock()
			if panicked != nil {
				panic(panicked)
			}
		}()
		return r.stopOnce(ctx)
	}
}

func (r *Remote) stopOnce(ctx context.Context) error {
	observedRunning := false
	stopCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := r.stopGracefullyObserved(stopCtx, &observedRunning)
	cancel()
	if err == nil {
		return nil
	}
	r.log("engine stop did not complete within its bound; terminating its service to fail open: " + err.Error())
	killCtx, killCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer killCancel()
	force := r.forceStop
	if force == nil {
		force = service.ForceStop
	}
	if killErr := force(killCtx, service.Engine); killErr != nil {
		// Neither service shutdown nor forced cleanup completed. Let transport
		// recovery resume instead of leaving it suppressed by a failed stop.
		r.mu.Lock()
		r.stopping = false
		rpc := r.rpc
		r.mu.Unlock()
		joined := errors.Join(err, fmt.Errorf("forced engine cleanup failed: %w", killErr))
		// Renew may already have observed transport loss and exited while
		// stopping suppressed disconnect. Always hand this session back.
		if rpc != nil {
			r.disconnect(rpc, joined)
		} else if observedRunning {
			r.mu.Lock()
			start := r.rpc == nil && !r.recovering && r.ctx.Err() == nil
			if start {
				r.recovering = true
				r.recovery++
				r.unownedRecovery = r.recovery
				r.snapshot.Status = "stopping"
			}
			id := r.recovery
			r.mu.Unlock()
			if start {
				go r.recoverConnection(joined, id)
			}
		}
		return joined
	}
	r.mu.Lock()
	rpc := r.rpc
	r.rpc = nil
	r.stopping = true
	r.snapshot = ce.Snapshot{Status: "off"}
	r.instance = ""
	r.mu.Unlock()
	if rpc != nil {
		rpc.Close()
	}
	return nil
}

func (r *Remote) stopGracefully(ctx context.Context) error {
	var observed bool
	return r.stopGracefullyObserved(ctx, &observed)
}

func (r *Remote) stopGracefullyObserved(ctx context.Context, observedRunning *bool) error {
	r.mu.Lock()
	rpc := r.rpc
	r.mu.Unlock()
	if rpc == nil {
		status, err := r.queryService(service.Engine)
		if err != nil || status.Stopped {
			r.mu.Lock()
			r.snapshot = ce.Snapshot{Status: "off"}
			if err == nil {
				// Recovery may still wait to say how that engine ended. Routing
				// is off because somebody turned it off: that is what stays.
				r.instance, r.unownedRecovery = "", r.recovery
			}
			r.mu.Unlock()
			return err
		}
		*observedRunning = status.Running
		if err := r.Attach(ctx, false); err != nil {
			return err
		}
		r.mu.Lock()
		rpc = r.rpc
		r.mu.Unlock()
	}
	r.mu.Lock()
	r.stopping = true
	instance := r.instance
	r.mu.Unlock()
	if err := r.call(ctx, "stop", nil, "", nil); err != nil {
		r.mu.Lock()
		r.stopping = false
		r.mu.Unlock()
		return fmt.Errorf("engine stop was not acknowledged: %w", err)
	}
	// The acknowledgement precedes the engine's final journal append and
	// SCM transition. Do not start a replacement until both have completed.
	r.mu.Lock()
	if r.instance == instance {
		r.stopAcknowledged = instance
		r.snapshot.Status = "stopping"
	}
	r.mu.Unlock()
	if err := r.waitStopped(ctx, service.Engine); err != nil {
		return err
	}
	r.mu.Lock()
	if r.rpc == rpc {
		r.rpc = nil
		r.snapshot = ce.Snapshot{Status: "off"}
		r.instance = ""
	}
	r.mu.Unlock()
	rpc.Close()
	return nil
}
func (r *Remote) Connections(ctx context.Context) ([]ce.Connection, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return r.nativeConnections(ctx)
}
func (r *Remote) CloseFlows(ctx context.Context, request ce.CloseRequest) (ce.CloseResult, error) {
	return r.nativeClose(ctx, request)
}
func (r *Remote) Probe(ctx context.Context, request ce.ProbeRequest) ce.ProbeResult {
	return r.nativeProbe(ctx, request)
}
func (r *Remote) ForgetLane(string) {}
