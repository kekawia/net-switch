# Windows packet sessions

This package uses the unmodified, hash-pinned Wintun 0.14.1 DLL only for adapter
management. `Create` owns an adapter; `Open` borrows one after checking its GUID.
The engine configures addresses, interface MTUs and routes separately. TestISP
can use the same package with a different name and GUID.

`StartSession` registers two rings in one unnamed, pagefile-backed section. Each ring
has a 12-byte header, a power-of-two capacity (128 KiB–64 MiB), and 65536 bytes
of wrap space. A packet has a four-byte length and four-byte alignment. Go's
sequentially consistent atomics cover publication and consumption on x64 and
ARM64. The native registration structures use the platform's pointer alignment.

Writes never wait for ring space, another writer or recovery. They copy a batch,
publish its tail, and signal the auto-reset receive event **unconditionally**.
There is one signal per nonempty accepted batch. This avoids the 0.14.1 receive
wake-up race without changing the signed driver. The driver's send side already
signals unconditionally; there is no send-side Alertable handshake in this ABI.

One ordered reader copies packets before releasing their space. Entry cursors,
alignment, lengths and available bytes are checked before any slice is formed.
Sized, all-zero placeholders from the driver's low-memory path are dropped and
counted. Packets larger than the caller's buffer are dropped and counted too,
so neither blocks later traffic. IPv4 fragments still require a valid IP header
checksum. Corruption wakes a maintenance goroutine that replaces the rings on
the same adapter. Repeated faults back off from 10 to 250 ms; a transient
registration-lock conflict retries with bounded backoff. Recovery failures are
terminal. Adapter removal returns `ErrAdapterRemoved`, logs once and does not
count as failed recovery. Events are bounded hints; counters are authoritative.

### Rejection evidence

Send entry-size and packet-content failures capture evidence before releasing
the rejected slot or requesting recovery. The error retains the original size,
the failing reread, the acquired Tail and another Tail load. Two private copies
are compared across at most 65,535 published bytes; each log includes at most
256 bytes of hex per copy. Framing captures start at the entry header; content
captures start at the packet. `CopyOffset` and `CopyLength` make that explicit.
An invalid framing size is never used as a slice bound.

For content failures, a failure-only explanation follows `validIP`'s predicate
order and checksum helpers. A separate offset parser calculates checksums using
its own byte-wise sum and pseudo-header construction. The recorded sums include
the received checksum (65,535 is valid; -1 means not evaluated). Neither parser
nor the second copy can accept a rejected packet. The ordinary `validIP` path
is unchanged, and successful reads perform no additional capture work.

A content rejection also takes up to eight further private copies while Head is
still held, stopping when two in a row agree. `Later` is the diagnosis of the
last one, `LaterCopies` their number and `Settled` whether they agreed. An empty
`Later.Predicate` means the slot held a valid packet moments after it was
rejected: the driver published the entry before its bytes had arrived. This is
evidence for a later decision about recovery. It delivers nothing.

Every rejection is logged before the ten-second recovery-warning throttle.
`Stats.FirstRejection` also retains the first capture across recovery and close;
`Stats.SessionID` identifies the counter lifetime. Session starts log the loaded
kernel driver's raw version from `WintunGetRunningDriverVersion`, separately
from the pinned DLL hash. A version-query failure is reported as unavailable.

The integrity summary separates framing rejection, content rejection, delivered
mismatch and timeout. Counter-only causes remain unknown. Recovery totals sum
the maximum counter per session, rather than counting warnings or repeated
snapshots. The signed DLL's `ERROR_INVALID_DATA` is framing evidence, never a
delivered-byte mismatch.

The integrity check's normal `wintun_integrity` build includes this failure-path
capture; it does not need `wintun_boundaries`. A manual `rejection_capture=true`
dispatch runs two full-sequence ARM64 jobs with concurrency capped at two. Only
dispatch this small capture after the PR checks pass; it is an investigation,
not a replacement for the full check.

### The integrity check

`wintun-integrity.yml` runs on a merge to `main` that changes this package, its
test tools, or the pinned driver and Go, and by hand on any branch. Run it by
hand before merging a risky change here.

The owner approved its rules on 2026-11-10, after choosing to harden our own
session over shipping a self-signed driver. The signed 0.14.1 driver has
defects no signed build fixes, so the check judges what our session makes of
them, and treats the official library as a reference.

Until 2026-12-15 it ran every night and a release needed the last 14 nights
without a finding. The owner dropped both: in the 35 recorded nights our own
engine delivered no wrong byte and failed no recovery, and most of those nights
tested code that had not changed. The nights that failed did so on the tests
themselves: overhead noise, a handle race in a test, lost uploads, DLL faults
charged to us.

A run has a finding when, in our own session mode on x64 or ARM64:

1. a delivered byte differs from what was sent, for TCP or UDP;
2. a ring rejection is not followed by a successful recovery;
3. rejections number more than 400, ten times the usual (a regression).

What a run could not show is a warning, printed and never the verdict: a job
that did not report or reported twice, a test that failed or did not finish
(including a transfer of ours that did not finish, which looks the same as a
harness that broke), and instrumentation too slow to qualify. A run without
one clean transfer shows nothing and does not pass.

How the check applies them:

- Each job's summary (`scripts/wintun-integrity-summary.mjs`) fails on a
  delivered mismatch in `ours` or `inprocess`, on a session whose
  `RecoveryFailures` is not zero, and on any transfer of ours that did not
  finish; an unexplained session loss shows as the last. Recovered rejections
  give the verdict `recovered_rejections`, which passes. Rejection and
  recovery counters are reported but not compared with each other, because a
  snapshot can fall between a rejection and the end of its recovery.
- The in-process mode is our own reader and writer under a different
  registration owner, so it is judged like ours.
- What the signed DLL delivers wrong, what its reader rejects
  (`ERROR_INVALID_DATA`) and what it then leaves unfinished are listed as
  driver evidence under `reference_evidence` and never change a verdict. The
  reference may fall short of its share of transfers; it may not exceed it.
  Evidence is charged to the mode its record names (its own, its sample's, or
  its connection's transfer) before the test it was logged in, and a DLL
  fixture's TCP oracle logs the DLL's wrong bytes at teardown instead of
  failing the test. Night 11-25 failed two jobs as ours on DLL mismatches
  logged in gathered samples and at teardown.
- `TestWintunPerformance` leaves a pair out of its ratio when the DLL sample
  failed that way, and needs nine valid pairs of twelve for a ratio. The
  instrumented run has no ratio to defend and only asks that every sample of
  ours ran.
- An isolated or full job measures one boundary, so its overhead median for a
  mode rests on three pairs, which a shared hosted runner's speed swings move
  by 10-20% on their own. Boundaries also cost differently: ARM64 isolated
  ingress pooled at 0.84, 0.86, 0.80 and 0.86 over nine pairs on 11-23 to
  11-26, against 0.87-1.0 for the other boundaries. A job under the 0.80 bound
  earns no clean transfers and is a warning; the `Verdict` job prints the
  pooled medians per runner, scenario, boundary and mode, never pooling
  boundaries together, so a slowdown at one boundary shows.
- Each job uploads its verdict; the `Verdict` job
  (`scripts/wintun-verdict.mjs`) fails on a finding or a run without clean
  transfers. The artifact client gives up at once on a network error
  (`ETIMEDOUT`, actions/upload-artifact#569), so a job's verdict is uploaded
  once more after 30 seconds; a second failure fails the job. Rule 3 counts
  the rejections in our own session over all 72 jobs. The 35 recorded nights
  had 11 to 118 of them, median 39.
- The writer guard's counters travel with it: `IgnoredHeads` is the number of
  late `Receive.Head` stores the driver made in that run and our writer refused.

### Receive.Head race in 0.14.1

The signed driver hands each packet to Windows by reference into the Receive
ring, and publishes Head only after it has dropped its lock. Two threads
returning packets can therefore publish out of order, and Head steps backwards.
A writer that computes free space from that Head then overwrites packets Windows
has verified but not yet copied to the application. Upstream moved the write
under the lock in dd050927 (2026-02-20); no signed build contains it.

The writer therefore keeps its own account of the ring
(`receive_guard_windows.go`) and takes its room from that, never from the raw
word:

- It records the end of every entry it writes. A published Head is accepted
  only if it is the end of an entry still outstanding. Every late store is the
  end of an entry that really was released, so one that lies ahead of the
  accepted Head is safe to take; anything else is ignored (`IgnoredHeads`) and
  the accepted Head stands.
- An entry never ends where an entry of the lap before ended, or a late store
  of the older end could pass for the new one. When it would, the packet gets
  four zero bytes after it inside the entry (`ShiftedEntries`). In 0.14.1 the
  driver hands the whole entry to Windows, which reads the length from the IP
  header and ignores the rest; upstream's own unreleased work lets the driver
  trim an oversized entry itself (47b16dc8, "Allow packet over-allocation on
  send"). With mixed packet sizes about one entry in 300 is shifted.
- One case could otherwise stop the tunnel: the ring drains while nothing is
  being written, and the last word left in place is a late store older than
  the accepted Head. The account then says full, and nothing outstanding is
  left to publish a newer Head. Reading cannot tell that from a ring that
  really is full. So the first time a batch is dropped for room while the raw
  Head is one the account refused, the writer puts one entry Windows drops (an
  IPv4 header with a wrong checksum) into 64 bytes it keeps in reserve
  (`HeadProbes`). On an empty ring it comes straight back and the driver
  publishes its end; on a full ring nothing changes.

The guard covers late stores up to one lap of writes old. A return thread
stalled for longer than that is outside it.

`receive_head_model_windows_test.go` models the driver's release order against
the real `rings.write` and needs no adapter. Each case also runs through the
writer as it was before the guard, kept in the tests as a control. With releases
published in order nothing is damaged either way. With the 0.14.1 order the
old writer delivers wrong bytes in every traffic mix and loses nearly every
session; the guarded writer delivers every packet intact.

`wintun-head-race.yml` runs two hosted tests. `TestWintunEntryShiftProbe` asks
whether Windows accepts four bytes after the IP packet inside an entry, or a
spacer entry it drops, for UDP over IPv4 and IPv6 and for every packet of a TCP
transfer. It reports and does not gate; on 2026-11-10 both methods were
accepted on x64 and ARM64.

`TestWintunStaleReceiveHead` shows what one late Head store costs on a real
adapter. Waiting for the race does not work: on 2026-11-10 small rings kept
full carried 1,920 streams (3.8 GiB) on the two hosted runners without one
wrong byte, for the signed DLL and for us. So the test puts
an older Head in place itself, for one write batch, at a moment the ring is
full. That is sound because the driver reads Receive.Head once, when its
receive thread starts, and only writes it afterwards: the value reaches our
writer and nothing in the driver. It is a value the driver published earlier in
the same lap, placed only while the word still holds the newest one, and taken
out again unless the driver has published in between. Control rounds without a
replay come first and must be clean. The readers start late, so that Windows
holds packets and the ring fills; a replay needs a batch that does not fit, and
on a fast runner one ring size may never get there, so each result must show at
one size at least. Each size runs twice. Through the old writer the test
asserts the defect: an overrun must show as wrong delivered bytes or as the
driver ending the session (2026-11-10, before the guard: on x64 233 of 240
streams received another stream's bytes; on ARM64 the driver ended the session
six times out of six). Through the session's own writer it asserts the guard:
every replayed Head is refused, nothing is overrun, no stream is damaged and
the session stays up.

The harness also reports any Head no release could have produced with nothing
replayed (`natural_events`); it can only tell such a Head apart while the ring
has room. The first one was recorded on x64 on 2026-11-10 (run 42815757447, a
control round): Head read 779044 and then 768768, seven entries back, for 38
write batches in a row while the readers were stalled. The ring was four fifths
empty, so the stale value only made it look fuller and no stream was damaged.
That is the driver's own late store. The same harness runs against the model
in `TestRingReceiveHeadReplay`, and `TestRingReceiveHeadAccountFollowsTheRing`
checks that its account of the ring never drifts on healthy traffic. Neither
hosted test is part of the integrity sequence.

### Unread data holds the ring

The driver hands packets to Windows by reference, and the ring's space comes
back strictly in order. Windows keeps a TCP packet in the ring until the app
reads it, or for one to two seconds. So one app that leaves a hundred bytes
unread blocks all space behind them. Once the other connections have received
4 MiB more, which takes about a second at 34 Mbit/s, nothing fits any more:
their packets are dropped and everything stands still for one to four and a
half seconds. Every release from 1.0.0 to 1.1.0 did this.

Where Microsoft Defender's network inspection (`WdNisSvc`) runs, the data is
copied on arrival and the space comes back at once. Measured on 2026-12-17 on
the same hosted Server 2022 and Server 2025 machines, with one app not reading
while another received 25 MiB/s: with the inspection off the other connection
stopped for 1.4 to 2.5 seconds in every round, with it on never for more than
22 ms. GitHub's servers have it off; its Windows 11 ARM64 machines never showed
the fault. Unread UDP never held the ring.

Windows joins the fragments of a packet in memory of its own, which frees the
ring. So `SplitData` makes the writer put each TCP packet that carries data
into the ring as two fragments (`split_windows.go`, counted in
`SplitPackets`). It costs 6 to 14% of the speed at 1 to 1.5 Gbit/s on the
hosted machines, and some PCs never deliver fragments: with Windows'
reassembly limit set to zero, or behind a firewall that blocks them. So the
engine asks first (`internal/engine/windows/delivery_windows.go`). Before
capture it has its own stack send a few bytes over the TUN, leaves them unread,
and looks whether the ring entry comes back within 200 ms. If it does, data
goes over whole, as always. If not, it turns splitting on for each IP version
whose fragments demonstrably arrive. It asks again when the ring has dropped
packets, because the inspection can be switched off while routing is on.

`unread-data-holds-up-no-other-app` in the native service suite reproduces the
fault with the whole product, and `data-arrives-where-windows-joins-nothing`
runs it with the reassembly limit at zero.

## Registration owner

During removal the 0.14.1 driver itself closes the registering handle to its
device, by numeric value in the holding process, before writing
Receive.Head and then Send.Tail. A process that also opens and closes other
handles cannot prove which object such a value names at that moment. A forced
hosted reproduction showed the former in-process close destroying another
owner's object that had received the same number; that ordering now survives
only as a test-only negative control and comparison baseline.

So the engine never holds a device handle. `StartSession` starts a **registrar**:
the same executable in the hidden `RegistrarMode`, created suspended, assigned
to its own unnamed kill-on-close job, then resumed. Exactly five handles are
inherited through an explicit list: the control pipe (stdin), the reply pipe
(stdout/stderr), the section and the two ring events. No kernel object is
named. The engine passes the device interface path it already verified against
the adapter GUID, so the registrar loads no SetupAPI. The registrar refuses to
run unless both standard handles are pipes, the configuration matches, the path
is a Wintun interface, and the inherited handles are a `Section` and two
`Event`s. It maps its own view, opens the device once, registers that view and
replies with its PID and footprint. It then waits for the control pipe's EOF.
It never closes, reuses or touches the device value: process teardown owns it.

It is created in its own unnamed kill-on-close job **atomically at
CreateProcess** (the `PROC_THREAD_ATTRIBUTE_JOB_LIST` attribute), while still
suspended, before it runs any instruction. So even a parent crash in the old
create-then-assign window cannot orphan it: only the engine holds the job
handle, and closing it (or the engine dying) kills the registrar, suspended or
running. A registrar that ends for any reason wakes a parked reader through its
process handle. Every engine program that starts sessions dispatches
`RegistrarMode` first: the engine, TestISP and this package's tests.
The registrar runs with `GOMAXPROCS=1`, `GOGC=50` and `GOMEMLIMIT=8MiB`.
`Stats.Registrar` reports its start time, private bytes, heap, stacks and
handles, with `FootprintMeasured` false when the registrar could not read its
own counters (never a fabricated zero).

Close wakes readers, closes the control pipe and waits up to 2 s for the
registrar to exit (then terminates its job and waits up to 5 s). The engine and
the registrar hold **separate** mapped references to the same section, and the
driver only ever locked the registrar's reference. Once the registrar process
has exited, that reference is gone, so the engine always unmaps its own view
and closes its section handle unconditionally — it never needs to retain memory
and does not wait for the ring markers to protect its own view. The markers
(Receive.Head then Send.Tail) are awaited only as a logged confirmation that
the driver released the registration; a missing marker is reported, not fatal
to the engine's teardown. Every value the engine closes is one it alone owns,
and every close attempt consumes that ownership even on failure. Closing the
owning adapter also calls the DLL's adapter removal.

A lost registration — real adapter removal **or** the registrar exiting on its
own — stops the session with `ErrAdapterRemoved` and never triggers an
automatic rebuild. A confirmed owner loss takes precedence even over a queued
ring-corruption cause, so a dead owner is never rebuilt in place. Maintenance
also samples the driver's loss markers **before** stopping the registrar:
either marker already present prevents reopening even if the helper then exits
zero. Markers first published by our own stop do not prevent corruption recovery.
Receive.Head alone can also mean the driver rejected a damaged receive ring;
it remains a session loss, matching the existing writer's disconnected result.
Owner death
is classified from the registrar's **completed** exit during teardown, not a
pre-close sample: it is owner death if the process was already gone before our
stop, or ended non-zero without our own escalation; a clean EOF stop exits
zero. That exit is then joined with `ErrRegistrarExited`, while real removal
carries `ErrAdapterRemoved` alone. The distinction is a diagnostic — both are
adapter-lost — and is best-effort, not a hard guarantee under every race.
On a disconnected write, a zero-time process wait adds `ErrRegistrarExited` if
the owner is already signalled. If its markers precede that signal, the first
write reports only `ErrAdapterRemoved`; reads and later writes use maintenance's
completed-exit classification. Healthy writes gain no native process poll.
Reporting the distinct "adapter lost" reason to the controller, and any restart
budget, belong to the engine/controller, not this package. Only ring
**corruption** reopens the rings (and thereby starts a fresh registrar).
Process death makes the driver unregister its rings;
the service manager calls `RecoverAfterCrash` with the journaled name and GUID
under its ownership lock, as in system design section 2. Hosted tests confirmed
that process death alone leaves a phantom node: the cleanup hook removes only
the non-present Wintun device with the journaled GUID through SetupAPI. It does
nothing on a clean system and refuses a present adapter. It never loads the DLL,
so its asynchronous orphan sweeper cannot do this hook's work. `DeleteDriver` is an explicit installer operation only;
ordinary cleanup never removes a shared driver.

The DLL is loaded from beside the executable, verified before loading and
held open without write/delete sharing. Dependencies load from System32 only.
Only successful loads are cached; a failed load can be retried. It stays loaded
because its adapter API queues asynchronous cleanup callbacks.

The engine drains output packets already queued into batches of up to 64, with
no wait to fill a batch. It also passes verified TCP/UDP checksum metadata to
gVisor, retaining stack checks for fragments and unverified protocols.

## References, not incorporated source

The implementation was written for Net Switch from these ABI and lifecycle
contracts. No Wintun or wireguard-go source was copied or adapted.

- [0.14.1 driver ABI](https://git.zx2c4.com/wintun/tree/driver/wintun.c?h=0.14.1)
- [0.14.1 session API](https://git.zx2c4.com/wintun/tree/api/session.c?h=0.14.1)
- [0.14.1 adapter API](https://git.zx2c4.com/wintun/tree/api/adapter.c?h=0.14.1)
- [Missed wake-up fix ec0a6b98](https://git.zx2c4.com/wintun/commit/?id=ec0a6b98456fe1ba52567bb2add4bbf5f64315a1)
- [Head ordering fix dd050927](https://git.zx2c4.com/wintun/commit/?id=dd050927f42081dce7c2ae262be55ffd8210c11a)
- [CM_Get_Device_Interface_List](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_device_interface_listw)

The existing distribution already includes the prebuilt binary license. Adding
this package does not incorporate or relicense the GPL driver/API sources.

## Hosted tests

All adapter tests require both the explicit test opt-in and a GitHub-hosted
runner. They never run in ordinary `go test`. x64 also runs real recovery and
lifetime tests under the race detector; ARM64 has no Go race detector.

The long test sends 200,000 UDP requests per implementation, one at a time, with
quiet periods from 0–200 microseconds spanning the driver's spin-to-sleep
boundary. QueryPerformanceCounter measures each round trip. A 250 ms timeout is
recorded, then one retry releases the DLL's queued packet; the slow attempt stays
in the distribution. Our path must have zero missed-wake rescues, without
exceptions. Every round trip over 50 ms is classified after the run. A 1 ms
QPC heartbeat on a locked OS thread uses a native high-resolution timer; an
independent Go timer sampler detects pauses across the process. Both timestamp
their observations with QPC. A gap longer than two sampling periods (2 ms)
means a sample was missed; ordinary 1 ms intervals do not count as pauses.
The gap retention cutoff is separate from the classification allowance. Only shared
pause coverage leaving at most five sampling periods (5 ms) unexplained, without
a rescue, counts as an environment pause. A delayed sampler alone or more than
5 ms unexplained still fails our session. Coverage is the union of the intersections of
both samplers' gaps, clipped to the reply: multiple pauses count, but overlapping
or split observations cannot count the same time twice. This identifies process/host scheduling pauses,
not whether the Go runtime, OS or hypervisor caused them; the old uninstrumented
failure cannot be classified retroactively.

Every slow reply logs both sets of overlapping QPC intervals, every sampler
timestamp inside and bracketing the reply, the unexplained duration, our session's
read waits/wakes, write wakeups and atomic ring head/tail observations at the
gap endpoints and reply. The native sampler also retains observations during
in-flight replies older than 25 ms, so unexplained stalls have evidence from
inside the delay. Observations never block on a session lock. A hosted
test suspends only its own child process to prove both samplers detect a real
process pause, and verifies that an idle caller alone is not exempted. Another
hosted test holds the real session's reader lock, proves a packet is queued
behind it, then releases it after 80 ms while both samplers continue running.
That completed reply must still classify as a session stall.

### ARM64 borderline trace

[Job 118761509687](https://github.com/kekawia/net-switch/actions/runs/39461404208/job/118761509687)
recorded sequence 174468 at QPC frequency 10 MHz:
the trip was `[3786091692, 3786734914]`, the heartbeat gap was
`[3786075803, 3786730140]`, and the two scheduler gaps were
`[3786075928, 3786320714]` and `[3786366941, 3786733534]`.
Their intersections explain 59.2221 ms of 64.3222 ms. The remaining 5.1001 ms
consists of a 4.6227 ms hole between scheduler gaps and 0.4774 ms after the
heartbeat resumed. Adding the two scheduler durations directly would ignore
clipping to the trip and the heartbeat.

The old monitor discarded every interval of 5 ms or less. It therefore cannot
tell us whether that hole contained one late sample or several ordinary samples.
Both histories produce the same old log. The regression replays both possible
histories: a recorded 4.6227 ms missed sample explains 63.8448 ms and classifies as
an environment pause; four ordinary samples leave 5.1001 ms unexplained and
still classify as a session stall. With only the original evidence, the
classification stays `session_stall`. Nearby gaps are never joined across
unobserved time.

This is a demonstrated measurement blind spot, not proof that the historical
trip had no session delay. At the last heartbeat, the send ring still held one
96-byte entry and one read wait had not returned; at reply that entry was read
and its echo written. No rescue, drop, corruption or recovery was recorded.
These snapshots cannot distinguish a descheduled reader from a delayed wake.
No production session code changes on that evidence.

The pinned Go 1.27.2 ARM64 runtime's `nanotime1` and `time.now` read Windows'
shared interrupt/system time; `time.Sleep` uses that clock to schedule the Go
sampler. Socket deadlines also use Go time. Neither provides the timestamps for
the trip, samples or intersections: those already use QPC throughout. Changing
the timestamp clock would therefore not repair this trace.

### Performance and lifetime

Throughput uses delivered UDP bytes over a fixed interval and complete, hashed
TCP transfers, with one and eight streams. The UDP load generator is a separate
process, so it does not compete with only the Go session for Go scheduler slots
while the DLL executes outside that limit. Twelve matched pairs alternate
implementation order, starting with ours. Within each pair, each metric runs
back to back through the two sessions on the same adapter before proceeding to
the next metric. Each TCP stack first runs two fixed, logged warm-up transfers: CPU profiles
show both implementations' initial connections warming from roughly 320–450 to
540–600 MB/s on the same x64 runner. The measured pairs compare the steady
state of a long-lived engine. All measured samples and errors are reported:
a failed DLL measurement also fails the comparison instead of supplying a
favorable denominator. No failed sample is retried into a pass.
The 10% regression gate applies to **per-pair** ours/DLL ratios, not the ratio
of separately pooled medians. It takes one median over the pairs that measured
ours first, one over those that measured the DLL first, and the middle between
the two (their geometric mean). On GitHub's faster ARM64 machines whoever is
measured second is 15 to 20% slower, and one median over all twelve pairs fell
into either group by chance: on 2026-12-24 our own session against itself scored
0.84 that way, and 1.00 this way. Throughput must
reach 0.90; latency must stay at or below 1.10. This design decision controls
for changing runner conditions without changing the regression allowance.
Both implementations report read packets per successful native read wake-up
and written packets per accepted nonempty write batch for every sample.
The DLL hides its conditional write-event signals, so its batch count is
explicitly not a signal count. Our actual write signals are reported too.
Isolated batch copy, publication and SetEvent cost (1, 8 and 64 packets) are
reported separately.
Packet corruption in delivered data,
unknown reference errors and failures of our session fail CI.
The report retains raw pair order and all sample values. A
sustained regression still fails the same 10% gate.

TCP failures report session counters and ring cursors before socket or stack
teardown, along with transferred byte counts and one goroutine snapshot.
Both comparison paths use the engine's TCP stack: a TCP timeout is not evidence
of a DLL missed wake. A deterministic stack test loses an entire TCP window and
requires ACK-driven recovery after one timeout, including a new SACK and a
real reordering-timer expiry during recovery. In the
[round-2 mutation proof](https://github.com/kekawia/net-switch/actions/runs/39439354881/job/118684802958),
the fixed stack passed all four cases 25 times each; removing each of the
three guards independently failed its targeted case all ten times. The SACK
control passed in every mutation. The temporary switches were removed after
this proof. No TCP deadline or session gate is relaxed for the DLL comparison.

Parallel senders verify every test payload. Deterministic malformed-entry tests
independently prove recovery, even if the driver corruption does not occur in a
particular stress sample. Lifetime tests count process handles and their kernel
object types after warming Go's OS-thread cache (six handles per Windows thread),
measure private memory after GC/scavenging, and enumerate PnP
records without filtering out non-present devices. A separate recovery test
measures these across 32 injected recoveries after eight warm-ups. Both tests
warm the runtime thread cache before measuring handles; recovery reports also
include thread counts and kernel object types when an assertion fails. The
recovery leak fault uses the reader-owned Send.Head, so driver discovery traffic
cannot overwrite it before detection. Removal runs
with a busy reader and writer; close-failure tests force GC with retained memory.
Crash cleanup runs in a fresh process, asserts the phantom existed, and removes
it without loading the DLL.

Registrar tests: `TestRingRemovalBetweenMarkerCheckAndClose` keeps the legacy
ordering as a negative control (it must destroy the witnessed replacement, or
the handlecheck tripwire must stop it) and applies the same injection to the
production teardown with a device-less fixture registrar, which must close
only its own objects. `TestRegistrarRefusesWithoutInheritedCapabilities` needs
no adapter. Hosted: `TestWintunRegistrarSession` (4 MiB rings; no non-pipe file
handle added to the engine, including the DLL's adapter creation),
`TestWintunRegistrarLoss` (registrar termination, job termination,
query-remove, creator death; a parked reader with no write traffic must wake and
32 unrelated engine events must survive) and `TestWintunRegistrarEngineCrash`.
`NETSWITCH_WINTUN_REFERENCE=inprocess` runs the unchanged performance gate
against the test-only in-process registration.

### TCP integrity investigation (hosted CI only)

Ordinary TCP performance runs also compare each existing 32 KiB receive read
against the shared deterministic sender slice using `bytes.Equal`. They retain
only the first difference, with stream/transfer ID, implementation, pair,
warm-up/measurement label, received length, byte offset and up to 64 bytes
before and after it (clipped to that read). Reading and SHA-256 continue
unchanged. `tcp_payload_difference` emits the excerpt and both hashes before
teardown, including partial reads. No 512 MiB receive body is retained.
The expected slice is shared with the sender; SHA-256 remains the independent
check if that slice itself changes. The opt-in diagnostic uses separate oracles.

The small proof first runs `TestWintunCaptureProof` in an **ordinary untagged
binary**: eight fixed alternating-order SHA-only/capture pairs per implementation,
same shared payload and two warm-ups. It logs every matched rate and ratio;
the per-mode median must retain 95% of SHA-only throughput. Timing-only failures
of this separate guard are reported as `capture_invalid` within a nonfatal
`diagnostic_invalid` mode, with zero clean exposure credit for that mode.
The only capture bypass is a fixture field set by this hosted proof's baseline;
normal CI has no environment switch that can silently disable the comparison.

In `wintun-integrity.yml`, eighteen shards per architecture/scenario, two cycles
each, produce 72 jobs under one `max-parallel: 10` cap. Each boundary gets three
shards per variant. A run takes about 2 hours 20 minutes with available runner
slots; queue contention can extend this. It shares the workflow-level
`wintun-integrity-hunts` group with the manual integrity dispatches of `ci.yml`,
with `queue: max` and no cancellation. Only one diagnostic matrix runs at a time across either entry
point, so at most ten diagnostic runners are active. GitHub queues up to 100
pending workflows; submissions beyond that provider limit can be rejected.
It runs only in `kekawia/net-switch`, not in forks.

The owner chose independent qualification **per implementation**: DLL, ours,
and (in full jobs) inprocess each need a median paired diagnostic/clean ratio
of at least 0.80. Boundaries are pooled within each mode, never across modes.
The proof reports 18 pairs per mode. The final `mode_results` includes count,
minimum, P25, median, P75, maximum, verdict and clean credit for each mode.
Quartiles use linear interpolation; the pooled job statistic is informational.

A mode below the bound is `diagnostic_invalid`, exits successfully and gets
**zero clean exposure credit for that mode**. Other qualifying modes still count.
Payload/hash/integrity corruption in ANY protocol or test fails the job; UDP,
latency, ping-pong, recovery replies and registrar traffic share a stable marker.
Natural ring corruption is evidence too; deliberate recovery fault injections
are not confused with naturally damaged traffic. Genuinely incomplete
diagnostics (including missing calibration, missing pairs or timeouts) fail.
Other test failures are reported as nonfatal `test_failed`, also with zero clean
credit. Original errors and child exit codes remain visible. No failing sample
is discarded or used as a zero-valued rate. A passing Actions check alone does
not mean valid exposure: use `INTEGRITY_SUMMARY.clean_exposure_connections`.
This investigation never closes the release blocker or changes ordinary CI gates.

First dispatch `ci.yml` with `wintun_integrity=true`,
`wintun_integrity_arch=both`, `wintun_integrity_shards=2`, and
`wintun_integrity_scenario=proof`: **four jobs total**. Both architectures share
one matrix with `max-parallel: 10`; it is not a separate cap per architecture.
The defaults select a two-shard proof. Do not widen exposure until it passes.
Only diagnostic jobs run unless `regular_jobs` is explicitly set.
It builds with `-tags=wintun_integrity` and opts in at runtime with
`NETSWITCH_WINTUN_INTEGRITY=1`. Normal binaries compile out the ring observers;
normal performance runs keep the original payload, warm-ups and gate.

The proof measures each of six boundary choices on both implementations using
three fixed matched clean/instrumented pairs, alternating which runs first.
Clean means the original workload in the same binary with observers disabled.
The 18 ratios from each implementation enter its own median. Failed/incomplete samples stay in place and prevent qualification;
there are no retries. Wall time and heap allocation/reservation are also logged.
Precomputing independent payload oracles happens before the transfer timer,
and adds up to 512 MiB for eight streams in addition to sender buffers. Thus a
passing transfer-throughput check is not a claim of identical setup/memory cost.

After qualification, `isolated` and `full` scenarios support `1`, `2`, `5`,
`10` or `20` shards per selected architecture. Select `hunt` to put **both
scenarios in the same matrix** with the same shared ten-job cap; do not launch
two separate ten-concurrency dispatches. Matrix order interleaves architectures
and scenarios for each shard so every kind starts in the first wave.
`wintun_integrity_boundary` selects
`receive` (default), `ingress`, `echo`, `output`, `send`, or `host`. Host SHA-256
and first-difference checks always remain enabled. The explicitly expensive
`all` option is for follow-up localization, not a qualified low-overhead mode.
`rotate` assigns the six qualified single-boundary choices by shard, repeating
receive/ingress/echo/output/send/host. With 20 shards, receive and ingress each
get four jobs per architecture/scenario; each other boundary gets three.
The chosen boundary is fixed within a job and included in its exposure summary.
No individual sampled run claims to have checked its unselected boundaries;
do not combine different transfers into a single causal trace.

An isolated repeat runs all 12 positions of `tcp_8_MBps`: two serial 64 MiB
warm-ups, then eight 64 MiB streams, for both the signed DLL and our session,
alternating which mode runs first. A full repeat replays the normal Wintun
job: ring/recovery tests, registrar tests, supervisor containment, ping-pong,
the **entire five-metric performance test**, its in-process-reference comparison, lifetime/crash,
both CPU profiles, fuzzing, and x64 race/handle checks. The manifest is checked
against the normal job's selectors and ordering. Its normal failure-dependent
steps remain failure-dependent; later `!cancelled()` phases still execute.

Each phase gets a fresh process, as in the original job. Each performance
pair shares one adapter across all metrics and modes; each fixture starts a
fresh session and stack. TCP warm-ups and measurement share that fixture's
stack. This restores UDP and single-stream TCP activity before eight-stream
TCP without inventing adapter reuse across unrelated tests. Kernel/host state
can carry across phases and repeats on the same runner; the runner adds no
driver reset or extra GC. The release registrar remains uninstrumented.

There is a 45-minute execution budget inside each 75-minute job. A deadline
starts before setup and a wrapper watchdog stops its own process tree by minute
65 (or 48 minutes after the wrapper starts, whichever is sooner), leaving time
to write an incomplete verdict and upload profiles. The step summary begins as
incomplete with zero credit and is replaced only by a final complete assessment;
a hard runner loss with no final verdict must never be credited as clean.
A new repeat
starts only with room for a complete case; native process-tree deadlines also
bound builds/tools. A case that overruns fails explicitly as incomplete. The
full performance timeout is 20 minutes for diagnostic overhead; the original
per-transfer deadlines, sizes and warm-up counts stay unchanged. Profile
phases use their original 24 transfers with payload diagnostics off.
`INTEGRITY_OBSERVED_EXPOSURE` reports provisional completed-cycle counts.
Every exposure job then calibrates its selected boundary after the original
sequence, using three clean/diagnostic pairs per implementation: six pairs in
isolated jobs, nine in full jobs (including inprocess). These are the paired
diagnostic/clean ratios for that job; ours/DLL performance comparisons are not
overhead ratios. Calibration reserves three minutes of the 45-minute budget
(20 minutes for the explicitly expensive `all` boundary), so it does not add
traffic or resets before the state-dependent sequence. A failed cycle still
stops exposure; calibration is not a retry of its failed samples.
The final summary verifies completed TCP pairs and host connection records,
including mode attribution, keeps calibration transfers separate, and credits
only qualifying modes in an otherwise complete clean job. Any corruption or
incompleteness removes all clean credit. Other-test-failed jobs receive no credit.
Distorted modes cannot borrow another mode's speed or exposure.

The read-only runner/rotation plans now execute with `pwsh` on normal Ubuntu PR
CI rather than skipping outside Windows; summary tests run there too. Release
registrar builds check their actual build metadata for the diagnostic tag and
an unstripped engine's `go tool nm` output for `integrityRingHook`. Stripped
release binaries cannot be cleared from an empty symbol listing.
An unsuccessful cycle stops repetition; no sample or pair is retried, dropped
or replaced. Instrumented rates never enter the clean performance gate.

Opt-in lifecycle records identify process, phase, shard, repeat, test path,
adapter GUID and session. They record adapter creation/close and session
start, joined pumps and close. Our session stats include ring cursors,
registrar identity and recovery counters; the DLL exposes counters only.
These observations do not assert that unobservable kernel caches were reset.

The host registers each tested tuple and its independent oracle before sending
payload. Observed SYN/SYNACKs provide sequence bases; a SYNACK can recover a
missed SYN. If observation starts mid-flight, a unique 32-byte oracle match can
recover a sequence base without assuming the first offset is zero. Inferred
bases are labelled `payload_oracle`; unseen earlier traffic is not certified.
Late unbound SYN hints cannot evict bound transfers. Payload for an unregistered
tuple is counted separately: round 2 demonstrated late payload from a previous
fixture, rather than a missing SYN for a current transfer. A bound stream whose
sequence/coverage cannot be resolved is **diagnostic incomplete**, not a byte
integrity failure. Actual byte/hash mismatches take priority if both occur.

The diagnostic records each client tuple, server address and known ISNs.
SYN consumes one sequence number; modular offsets tolerate wrap,
retransmissions and reordering. The payload encodes a transfer/stream identity
and block offset over the original deterministic pattern. Warm-up identities
remain distinct. An unknown payload identity, ambiguous reused sequence range,
fragment or malformed TCP header invalidates the diagnostic rather than
pretending the unobserved boundary was clean. Empty late ACK/RST packets from
previous fixtures are counted separately.

The selected `WINTUN_RESULT` boundary is native receive/copy before release,
stack ingress after packet-buffer creation, echo reads, stack output, native
send/source before publication, or host reads. Clean data uses fast exact byte
equality against an immutable precomputed oracle; the sender gets separate
storage. The native copy equality check avoids rechecking identical payload
twice. Host equality runs without the global packet-tracking lock. Pattern
regeneration and IP/TCP checksum calculation happen only on mismatch; packet
records explicitly say whether their checksums were checked.
Each connection/stage retains only its first failure (offset and up to 16
expected/actual bytes), its preceding 64 packet records, and a rolling last 64.
There are at most 16 connection records per fixture. Successful connections
emit identities, byte/packet counts and host hashes; failed connections also
emit bounded history immediately on separate JSON lines, so a later timeout
cannot erase the first bad boundary. Byte counts include retransmits.
Native slices are never retained or accessed after release/publication.

Read the first-failure records in path order, comparing the same identity and
offset. Bad native receive narrows the issue to the host/driver/DLL receive
side. Good native receive but bad copy identifies the wrapper. Good ingress
with a bad echo read implicates receive/reassembly; a good echo read with bad
output implicates sending/queueing. Good reserved send bytes with a bad host
stream narrows it to the driver/host receive side. These observations alone do
not prove which closed-source component is at fault, and missing coverage must
not be called clean. A passing diagnostic does not clear the rare corruption.

Samples now carry status, nullable value, original error, pair, mode and metric.
All pair positions are reported. Any invalid sample yields an
`integrity-invalid comparison` with its original transfer error, and no ratio
is returned until every position is valid.

The boundary ordering was checked against the
[Wintun API contract](https://git.zx2c4.com/wintun/tree/api/wintun.h) and
[session implementation](https://git.zx2c4.com/wintun/tree/api/session.c), and
the vendored gVisor/gonet and local Link ownership paths. No upstream source
was copied into this diagnostic.

- [Windows high-resolution timing](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)
- [Process handle snapshot ABI reference](https://github.com/winsiderss/phnt/blob/master/ntpsapi.h)
# Normal-run payload evidence (word-v1)

Normal TCP performance/profile transfers keep eight 64 MiB immutable stream
buffers for the process lifetime (512 MiB total), with a 32 KiB receiver buffer.
Each sender makes one 64 MiB Write, exactly like the unchanged baseline.
The bank is allocated and generated once, then only transfer IDs are restamped
with an allocation-free word loop before each transfer. The bank remains leased
until all senders finish; preparation precedes throughput and resource timing.
Every little-endian word is
an invertible encoding of a process-local 32-bit transfer ID, zero-based 8-bit
stream ID and 24-bit word index. A multiply and rotate spread changes across
bytes. The transfer counter is checked before use; it cannot silently wrap.
This replaces the repeating shared payload, not product traffic. The existing
tagged boundary diagnostic retains its previous payload until the separate
boundary-comparison change.

The verifier computes expected words directly, using an incrementing word base
and no per-chunk allocation or SHA-256 pass. Failure records retain decoded expected/actual words and raw
hex. An arbitrary damaged word still decodes to an integer: only three
consecutive words with a consistent transfer, stream and increasing offset
are labelled `confirmed_source`. Searching all byte alignments in the initial
32-byte excerpt identifies unaligned shifts. Short damage or arbitrary bit
corruption can remain unattributed; the report never invents a source.

`bad_run_length` starts at the first differing byte and ends at the start of
sixteen consecutive matching bytes (`realigned=true`). Without that evidence,
it is the observed length through `observed_through`, not a claimed final
length. Only the first run is retained. Multiple streams retain independent
records so shared-buffer/driver corruption can be correlated by transfer ID.

The sender half-closes after sending. The echo peer then closes after echoing
all input, and the verifier requires EOF. A 250 ms deadline starts when the
expected length is reached; reads continue for extra data, capped at an extra
1 MiB. Reports distinguish under-delivery, over-delivery (observed length,
possibly a lower bound) and failure to obtain EOF. Read requests match the old
32 KiB CopyN buffer, including its final short request. Only the required EOF
check adds reads after the expected length.

The manual CI `wintun_integrity=true`, `wintun_integrity_scenario=payload`
pilot starts exactly two x64 jobs and one ARM64 job. Each measures eight
alternating pairs in ours and DLL modes, comparing the old SHA-only workload
with the new verifier/EOF workload. No failed pair is
replaced. The throughput gate is 0.95. `capture_resources` also reports process
CPU time, cumulative allocation delta and before/after private/Go heap bytes.
Each ratio record includes process-lifetime peak working set (not a per-sample
peak), current working set and private bytes. CPU is process CPU, not total
system/driver CPU. Both timing windows exclude preparation. A separate process
profiles original/optimized fill and compare loops plus transfer restamping;
its instrumentation does not affect the throughput gate. No overhead result
is assumed in advance.
