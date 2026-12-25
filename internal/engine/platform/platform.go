// Package platform defines the OS boundary. Implementations must honor context
// cancellation and never retry an egress socket without its line binding.
package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var ErrNotYet = errors.New("platform support not yet implemented")
var ErrAmbiguous = errors.New("socket has ambiguous owners")

type TunDevice interface {
	// One ordered reader only. Linux devices must not use IFF_MULTI_QUEUE;
	// implementations splitting GSO batches preserve their wire order.
	ReadPacket(context.Context, []byte) (int, error)
	WritePacket(context.Context, []byte) error
	MTU() int
	Close() error
}

// TunIOContext optionally installs a single cancellation hook for the forwarding
// lifetime. Call once before starting I/O. Per-call contexts still work normally;
// implementations may avoid per-packet hooks only for this same Done channel.
type TunIOContext interface{ BindIOContext(context.Context) }

// TunCloseStarter optionally interrupts I/O and begins native teardown without
// waiting. Close must still join teardown and return its result. The engine
// overlaps this work with route cleanup, and joins before acknowledging stop.
type TunCloseStarter interface{ BeginClose() }

// RouteQuiescer stops and joins background route repair before teardown can
// remove the TUN. Cancelling sibling contexts alone does not order their work.
type RouteQuiescer interface{ Quiesce() }

// BatchReader reads packets already available in the TUN receive path without
// waiting to fill a batch. It preserves wire order and returns the count read.
type BatchReader interface {
	ReadBatch(context.Context, [][]byte, []int) (int, error)
}

// BatchWriter accepts packets already available in the link queue, without
// waiting to fill a batch. The return count excludes packets dropped under load.
type BatchWriter interface {
	WriteBatch([][]byte) (int, error)
}

// ChecksumVerifier describes only packets returned by this device's reader.
// Fragments and protocols it did not verify must return false.
type ChecksumVerifier interface {
	RXChecksumVerified([]byte) bool
}

// TunProvenanceReader optionally binds the single ordered TUN read pump to its
// OS thread and returns packet-bound provenance alongside each packet.
type TunProvenanceReader interface {
	BindPumpThread() (func(), error)
	ReadPacketWithProvenance(context.Context, []byte) (int, any, error)
}

// TunUnwrapper exposes an underlying TunDevice through diagnostic or fault
// wrappers so platform provenance controllers can bind directly to the native TUN.
type TunUnwrapper interface {
	UnwrapTun() TunDevice
}

// ProvenanceController optionally coordinates packet-provenance attachment and
// quiesced teardown around TUN pump registration and route capture. Returning
// active=false selects the existing non-provenance TUN pump path.
type ProvenanceController interface {
	AttachProvenance(context.Context, TunDevice) (bool, error)
	EnableProvenance() error
	StopProvenance() error
	CloseProvenance() error
}

// ProvenanceOwnerLookup resolves TCP and UDP flow attribution from packet-bound
// provenance without repairing incomplete eBPF envelopes via live tuple scans.
type ProvenanceOwnerLookup interface {
	TCPWithProvenance(context.Context, Tuple, any) (Owner, error)
	UDPWithProvenance(context.Context, Tuple, any) (Owner, error)
}

type DatagramValidation uint8

const (
	DatagramValid DatagramValidation = iota
	DatagramDrop
	DatagramInvalidateOwner
)

// ProvenanceDatagramValidator checks queued UDP datagram provenance at the send
// linearization point before transmitting under an established session owner.
type ProvenanceDatagramValidator interface {
	ValidateUDPDatagram(sessionOwner Owner, provenance any) DatagramValidation
}

// ProvenanceLookupCostProvider optionally reports packet-provenance acquisition
// latency accrued before forwarding admission (such as TUN bridge read, actor
// enrichment drain, and envelope construction) so flow lookup histograms and
// counters record end-to-end attribution latency rather than only in-memory
// slot validation.
type ProvenanceLookupCostProvider interface {
	ProvenanceLookupCost() time.Duration
}

func ProvenanceLookupDuration(provenance any) time.Duration {
	if p, ok := provenance.(ProvenanceLookupCostProvider); ok && p != nil {
		return p.ProvenanceLookupCost()
	}
	return 0
}

type Tuple struct {
	Source      netip.AddrPort `json:"source"`
	Destination netip.AddrPort `json:"destination"`
}

// Owner's generation identifies the native socket independently of app
// identity: Linux's cookie; Windows' owning PID and endpoint creation time.
type Owner struct {
	PID        uint32 `json:"pid"`
	StartTime  uint64 `json:"startTime"`
	Path       string `json:"path"`
	AppID      string `json:"id"`
	Generation string `json:"socketGeneration"`
	// A complete Windows snapshot proved PID:created, but process identity
	// could not be read. This is validation evidence, never an admission ID.
	IdentityUnavailable bool `json:"-"`
	// Ambiguous marks a conflicting multi-app socket so policy routes it to the
	// main line's lane even while combining, rather than taking a share pick.
	Ambiguous bool `json:"-"`
	// Tunnel marks a VPN's own encrypted packets, on their way to its server.
	Tunnel bool `json:"tunnel,omitempty"`
}

type OwnerLookup interface {
	TCP(context.Context, Tuple) (Owner, error)
	UDP(context.Context, netip.AddrPort) (Owner, error)
}

// DatagramOwnerLookup supplies the first remote endpoint for Linux's exact
// sock_diag query. Source-only lookup remains available for other adapters.
type DatagramOwnerLookup interface {
	UDPFor(context.Context, Tuple) (Owner, error)
}

// TunnelLookup is for a system where a VPN driver's own packets come to us.
// It tells whether an address is the server of such a VPN.
type TunnelLookup interface {
	TunnelServer(netip.AddrPort) bool
}

// A complete snapshot includes every requested endpoint, including absence.
// On an incomplete dump return an error; never mark it as a fresh validation.
type UDPIdentity interface {
	Snapshot(context.Context, []netip.AddrPort) (map[netip.AddrPort]Owner, error)
}

// UDPIdentityAt supplies the beginning of session enumeration, so a cache
// can retain lookups that completed after that list was collected. The list
// includes pending sessions; only ready sessions consume its validation.
type UDPIdentityAt interface {
	SnapshotAt(context.Context, []netip.AddrPort, time.Time) (map[netip.AddrPort]Owner, error)
}

type TCPConn interface {
	net.Conn
	CloseRead() error
	CloseWrite() error
	// SetLinger(0) followed by Close aborts the remote connection with RST.
	SetLinger(int) error
}

// ReadyTCP optionally transfers a connection to the nonblocking relay. Arm
// replaces its one-shot interest; readiness invokes wake without doing I/O.
// Detach removes the registration before the socket can be closed or reused.
// TryRead/TryWrite report ErrWouldBlock without waiting or changing deadlines.
// A successful Watch transfers exclusive I/O ownership: callers then use only
// TryRead/TryWrite, addresses, shutdown, linger and Close, not blocking I/O or
// deadlines. An adapter may release its original Go poll descriptor at transfer.
var ErrWouldBlock = errors.New("socket would block")

// ErrPortExhausted marks a final native port-allocation refusal, not a retry
// or an arbitrary socket error. Wrapping preserves the original OS errno.
var ErrPortExhausted = errors.New("native port exhaustion")

// ErrDatagramDropped is a local resource drop or an asynchronous error already
// handled using its original destination. Count it without inventing an ICMP
// unreachable for the datagram currently being sent.
var ErrDatagramDropped = errors.New("datagram dropped")

// ErrUnsupportedUDP reports that a line (such as an HTTP CONNECT proxy or a
// SOCKS5 proxy without UDP ASSOCIATE) cannot carry UDP datagrams. Callers
// reject the datagram with ICMP unreachable without penalizing line health.
var ErrUnsupportedUDP = errors.New("line does not support UDP")

type ReadyTCP interface {
	TCPConn
	TryRead([]byte) (int, error)
	// TryPeek leaves bytes in the source socket. TryDiscard consumes at most
	// len(scratch) bytes already peeked and accepted by the destination. Both
	// are nonblocking; the relay exclusively owns reads between these calls.
	// Linux can discard with MSG_TRUNC; Windows may read into scratch.
	TryPeek([]byte) (int, error)
	TryDiscard(scratch []byte) (int, error)
	TryWrite([]byte) (int, error)
	Watch(func()) (Readiness, error)
}
type Readiness interface {
	// Re-arm is level triggered: already-ready data, EOF, or write space
	// must wake the caller again without requiring a new edge. Watch and Arm
	// must not wait for I/O or worker progress; callbacks only enqueue work.
	Arm(read, write bool) error
	Detach()
}

// ReadFrom errors describe individual datagrams unless errors.Is(net.ErrClosed).
// Translate EMSGSIZE/WSAEMSGSIZE to TooBig; other receive errors remain
// recoverable. Close unblocks ReadFrom. The NAT keeps the same public port
// across oversized or otherwise failed receives, until closure/cancellation.
type UDPConn interface {
	// WaitReadable must not consume a datagram. Close interrupts the wait.
	// The NAT borrows receive storage only after this reports readiness.
	WaitReadable(context.Context) error
	ReadFrom([]byte) (int, netip.AddrPort, error)
	WriteTo([]byte, netip.AddrPort, bool) (int, error)
	LocalAddr() netip.AddrPort
	Close() error
}

// ReadyUDP runs datagram I/O without parking a goroutine for each mapping.
// Watch and Detach have the same lifetime rules as ReadyTCP. A datagram write
// either succeeds whole or returns an error; ErrWouldBlock consumes nothing.
// An empty datagram returns zero bytes with a valid source and nil error.
// Asynchronous error records use UDPErrorHandler during Try operations; the
// blocking UDPErrorQueue interface is only used by the legacy UDPConn path.
type ReadyUDP interface {
	UDPConn
	// Watch installs bounded readiness bookkeeping without waiting for I/O or
	// a worker. It may run under the session lock also used by packet ingress.
	Watch(func()) (Readiness, error)
	TryReadFrom([]byte) (int, netip.AddrPort, error)
	TryWriteTo([]byte, netip.AddrPort, bool) (int, error)
}

// TooBig carries the path MTU from a synchronous write or an OS error queue.
type TooBig struct{ MTU uint32 }

func (e *TooBig) Error() string { return "datagram exceeds path MTU" }

// IsTooBig also recognizes native socket errors before adapter translation.
func IsTooBig(err error) bool {
	var big *TooBig
	return errors.As(err, &big) || errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.Errno(10040)) // WSAEMSGSIZE
}

type DatagramError struct {
	Destination netip.AddrPort
	Payload     []byte
	MTU         uint32
	Unreachable bool
}

type UDPErrorQueue interface {
	ReadError(context.Context) (DatagramError, error)
}

// UDPErrorHandler lets an adapter deliver errors from its existing I/O paths.
// Install the handler before the first read or write. It must not block or
// call back into the socket. Error-queue state is unlocked before invocation.
type UDPErrorHandler interface {
	SetErrorHandler(func(DatagramError))
}

type LineDialer interface {
	DialTCP(context.Context, string, netip.AddrPort) (TCPConn, error)
	OpenUDP(context.Context, string, bool) (UDPConn, error)
}

// FlowIdentity is the flow an outbound socket serves: its owner, the app's
// own endpoint and its first destination. A platform records it with a
// refused open, so the refusal can be traced to the flow it hit.
type FlowIdentity struct {
	Owner       Owner
	Source      netip.AddrPort
	Destination netip.AddrPort
}

// ReceiveSizer is an optional extension of TCPConn and UDPConn. For a UDP
// socket 0 is the system's own size; a TCP socket that was given a size never
// goes back to the system's. Only the socket's reader may call it.
type ReceiveSizer interface{ SetReceiveBuffer(bytes int) error }

// TCPReceiveSizer is for a system that lets the sender on only once the whole
// receive buffer was read, and then for all of it at once: what the buffer
// holds arrives in one burst. ReceiveBuffer is the size the system grew it to.
type TCPReceiveSizer interface {
	ReceiveSizer
	ReceiveBuffer() (int, error)
}

// FlowDialer is an optional LineDialer extension that is told which flow a
// socket is for. Dialers without it get the plain calls.
type FlowDialer interface {
	DialFlowTCP(context.Context, string, netip.AddrPort, FlowIdentity) (TCPConn, error)
	OpenFlowUDP(context.Context, string, bool, FlowIdentity) (UDPConn, error)
}

// BlockingDialer optionally opens a line-bound TCP connection that supports
// blocking Read/Write/SetDeadline calls. Outbound proxy tunnels use it on
// platforms whose primary relay DialTCP returns a readiness-only socket.
type BlockingDialer interface {
	DialBlockingTCP(context.Context, string, netip.AddrPort) (TCPConn, error)
}

// DestinationDialer lets an adapter ask the OS to choose a source address for
// the first datagram, then bind it for the lifetime of an unconnected mapping.
// This preserves endpoint-independent mapping on interfaces with many addresses.
type DestinationDialer interface {
	OpenUDPTo(context.Context, string, netip.AddrPort) (UDPConn, error)
}

// Prepare must use the ownership journal. Capture is enabled only after all
// policy and routes are ready. Cleanup is idempotent and fingerprint checked.
type RouteManager interface {
	Prepare(context.Context, []Line) error
	Capture(context.Context) error
	Cleanup(context.Context) error
}

type ProxyLine struct {
	Protocol       string `json:"protocol"`                 // "socks5", "http", "https"
	Server         string `json:"server"`                   // host:port or ip:port
	ServerName     string `json:"serverName,omitempty"`     // optional TLS SNI override for "https"
	Carrier        string `json:"carrier"`                  // "local" (127.0.0.1/::1) or another line ID
	UDP            bool   `json:"udp,omitempty"`            // true when SOCKS5 UDP ASSOCIATE is enabled
	CredentialsRef string `json:"credentialsRef,omitempty"` // opaque key in secret store; never raw credentials
	CredentialsRev uint64 `json:"credentialsRev,omitempty"` // increments on secret rotation so policy.Hash updates
}

type Line struct {
	ID        string       `json:"id"`
	Interface string       `json:"interface,omitempty"`
	Addresses []netip.Addr `json:"addresses"`
	VPN       bool         `json:"vpn,omitempty"`
	Proxy     *ProxyLine   `json:"proxy,omitempty"`
	// LeftOut is what the route list of a VPN that takes all traffic leaves
	// out, such as its server's address.
	LeftOut []netip.Prefix `json:"leftOut,omitempty"`
}

// UDPNotifications is optional. Cancellation must stop the listener before
// the NAT is destroyed. A lost notification requests an immediate full dump.
type UDPNotifications interface {
	WatchUDP(context.Context, func(netip.AddrPort, string), func())
}

type ProbeResult struct {
	OK        bool     `json:"ok"`
	Kind      string   `json:"kind"` // quick TCP or full HTTPS; never interchangeable
	Outcome   string   `json:"outcome,omitempty"`
	LatencyMS *float64 `json:"latencyMs,omitempty"`
	UDPOK     *bool    `json:"udpOk,omitempty"`
	IPv6OK    *bool    `json:"ipv6Ok,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type Prober interface {
	Probe(context.Context, string, string) (ProbeResult, error)
}

type ProbeRequest struct {
	Operator      string
	Target        string
	Quick, Custom bool
}

type ConfiguredProber interface {
	ProbeConfigured(context.Context, string, ProbeRequest) (ProbeResult, error)
}

type Echoer interface {
	Echo(context.Context, string, netip.Addr, []byte) ([]byte, error)
}

// VPNFirewall reports a foreign VPN firewall or kill switch affecting engine capture or lines.
type VPNFirewall struct {
	Blocked    bool   `json:"blocked"`
	SteppedOut bool   `json:"steppedOut,omitempty"`
	Blocker    string `json:"blocker,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// ProxyTestResult summarizes a one-shot candidate proxy connectivity check.
type ProxyTestResult struct {
	OK        bool     `json:"ok"`
	LatencyMS *float64 `json:"latencyMs,omitempty"`
	UDPOK     *bool    `json:"udpOk,omitempty"`
	IPv6OK    *bool    `json:"ipv6Ok,omitempty"`
	ErrorKind string   `json:"errorKind,omitempty"`
	Error     string   `json:"error,omitempty"`
}
