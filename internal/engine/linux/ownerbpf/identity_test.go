package ownerbpf

import (
	"bytes"
	"errors"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func validProcessFixture() (ActorKey, ActorEvidence, RawProcessMaterial) {
	dev := EncodeKernelDev(8, 1)
	key := ActorKey{
		Cookie: 101,
		Start:  5000000000,
		Exec:   7,
		TGID:   4242,
	}
	ev := ActorEvidence{
		Inode:      998877,
		Device:     dev,
		ObservedNS: 4026531992,
		ABI:        ABI,
	}
	ctx := ExecutionContext{
		TGID:          4242,
		StartBoottime: 5000000000,
		StartTicks:    500,
		ExecID:        7,
		ExeDev:        dev,
		ExeIno:        998877,
		MntNSInum:     4026531840,
		NetNSInum:     4026531992,
		PIDNSInum:     4026531836,
		RootMntID:     29,
		UID:           1000,
		GID:           1000,
	}
	mounts := []MountEntry{
		{
			MountID:     29,
			ParentID:    1,
			Major:       8,
			Minor:       1,
			Root:        "/",
			MountPoint:  "/",
			FSType:      "ext4",
			MountSource: "/dev/sda1",
		},
	}
	mat := RawProcessMaterial{
		Before:  ctx,
		After:   ctx,
		ExePath: "/usr/bin/DirectSender",
		Mounts:  mounts,
	}
	return key, ev, mat
}

func TestIdentityValidationAndContextBracket(t *testing.T) {
	key, ev, mat := validProcessFixture()
	val, reason := ValidateProcessIdentity(key, ev, mat)
	if reason != ReasonValidated || val.Path != "/usr/bin/DirectSender" || val.AppID != "/usr/bin/DirectSender" || val.Sandbox != SandboxNone || val.ExeDeleted {
		t.Fatalf("valid native identity failed: val=%+v reason=%s", val, reason)
	}

	// Unlinked executable retains valid identity when open inode/device match.
	matDeleted := mat
	matDeleted.ExePath = "/usr/bin/DirectSender (deleted)"
	valDel, reasonDel := ValidateProcessIdentity(key, ev, matDeleted)
	if reasonDel != ReasonValidated || !valDel.ExeDeleted || valDel.Path != "/usr/bin/DirectSender" {
		t.Fatalf("unlinked executable validation failed: val=%+v reason=%s", valDel, reasonDel)
	}

	// Mutating any execution/namespace/root/credential field between Before and After
	// or against synchronous send evidence must reject with ReasonContextChanged.
	mutations := []struct {
		name   string
		mutate func(*ActorKey, *ActorEvidence, *RawProcessMaterial)
	}{
		{"tgid_after", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.TGID++ }},
		{"start_ticks_drift", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.StartTicks++ }},
		{"start_boottime_mismatch", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.StartBoottime++ }},
		{"exec_id_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.ExecID++ }},
		{"exe_dev_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.ExeDev++ }},
		{"exe_ino_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.ExeIno++ }},
		{"mntns_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.MntNSInum++ }},
		{"netns_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.NetNSInum++ }},
		{"pidns_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.PIDNSInum++ }},
		{"root_mnt_id_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.RootMntID++ }},
		{"uid_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.UID++ }},
		{"gid_changed", func(_ *ActorKey, _ *ActorEvidence, m *RawProcessMaterial) { m.After.GID++ }},
		{"send_inode_disagrees", func(_ *ActorKey, e *ActorEvidence, _ *RawProcessMaterial) { e.Inode++ }},
		{"send_device_disagrees", func(_ *ActorKey, e *ActorEvidence, _ *RawProcessMaterial) { e.Device++ }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			k, e, m := validProcessFixture()
			tc.mutate(&k, &e, &m)
			if _, r := ValidateProcessIdentity(k, e, m); r != ReasonContextChanged {
				t.Fatalf("%s: got reason %s, want %s", tc.name, r, ReasonContextChanged)
			}
		})
	}
}

// stat gives a btrfs subvolume a device number of its own, and the kernel's
// evidence carries the file system's. Comparing the two left every app on
// Fedora, which uses btrfs, without a name.
func TestIdentityOfAProgramOnABtrfsSubvolume(t *testing.T) {
	mounts, root, err := ParseMountInfo(`62 1 0:34 /root / rw,relatime shared:1 - btrfs /dev/vda3 rw,seclabel,subvol=/root
75 62 0:34 /home /home rw,relatime shared:35 - btrfs /dev/vda3 rw,seclabel,subvol=/home`)
	if err != nil {
		t.Fatal(err)
	}
	key, ev, mat := validProcessFixture()
	ev.Device = EncodeKernelDev(0, 34)
	statDev := EncodeKernelDev(0, 41)
	mat.Mounts = mounts
	mat.Before.ExeDev = superblockDev(mounts, uint64(root), statDev)
	mat.After.ExeDev = mat.Before.ExeDev
	if val, reason := ValidateProcessIdentity(key, ev, mat); reason != ReasonValidated || val.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("program on a btrfs subvolume: %+v %s", val, reason)
	}
	// Without the program's mount, stat's answer is all there is.
	if got := superblockDev(mounts, 0, statDev); got != statDev {
		t.Fatalf("unlisted mount changed the device to %#x", got)
	}
}

func TestIdentityRegisteredAppImageAndSandboxProofs(t *testing.T) {
	// 1. Registered AppImage with matching FUSE mount in mountinfo succeeds.
	fuseDev := EncodeKernelDev(0, 48)
	key, ev, mat := validProcessFixture()
	ev.Device = fuseDev
	mat.Before.ExeDev = fuseDev
	mat.After.ExeDev = fuseDev
	mat.ExePath = "/tmp/.mount_CoolApp123/usr/bin/cool"
	mat.AppImageEnv = "/opt/apps/CoolApp-x86_64.AppImage"
	mat.AppDirEnv = "/tmp/.mount_CoolApp123"
	mat.AppImageBacking = &FileIdentity{Dev: EncodeKernelDev(8, 1), Ino: 555, Regular: true}
	mat.Mounts = append(mat.Mounts, MountEntry{
		MountID:     94,
		ParentID:    29,
		Major:       0,
		Minor:       48,
		Root:        "/",
		MountPoint:  "/tmp/.mount_CoolApp123",
		FSType:      "fuse.CoolApp-x86_64.AppImage",
		MountSource: "CoolApp-x86_64.AppImage",
	})
	val, reason := ValidateProcessIdentity(key, ev, mat)
	if reason != ReasonValidated || val.Sandbox != SandboxAppImage || val.AppID != "appimage:CoolApp-x86_64" || val.Path != "/tmp/.mount_CoolApp123/usr/bin/cool" {
		t.Fatalf("registered AppImage validation failed: val=%+v reason=%s", val, reason)
	}

	// 1b. type2-runtime squashfuse mount (FSType="fuse.squashfuse", MountSource="squashfuse") succeeds.
	kSq, eSq, mSq := validProcessFixture()
	eSq.Device = fuseDev
	mSq.Before.ExeDev = fuseDev
	mSq.After.ExeDev = fuseDev
	mSq.ExePath = "/tmp/.mount_NsToolAbCdEf/usr/bin/nstool"
	mSq.AppImageEnv = "/tmp/NsTool.AppImage"
	mSq.AppDirEnv = "/tmp/.mount_NsToolAbCdEf"
	mSq.AppImageBacking = &FileIdentity{Dev: EncodeKernelDev(8, 1), Ino: 777, Regular: true}
	mSq.Mounts = append(mSq.Mounts, MountEntry{
		MountID:     95,
		ParentID:    29,
		Major:       0,
		Minor:       48,
		Root:        "/",
		MountPoint:  "/tmp/.mount_NsToolAbCdEf",
		FSType:      "fuse.squashfuse",
		MountSource: "squashfuse",
	})
	valSq, reasonSq := ValidateProcessIdentity(kSq, eSq, mSq)
	if reasonSq != ReasonValidated || valSq.Sandbox != SandboxAppImage || valSq.AppID != "appimage:NsTool" || valSq.Path != "/tmp/.mount_NsToolAbCdEf/usr/bin/nstool" {
		t.Fatalf("squashfuse AppImage validation failed: val=%+v reason=%s", valSq, reasonSq)
	}

	// 2. Spoofed APPIMAGE= environment on an ordinary binary without an AppImage mount fails.
	k2, e2, m2 := validProcessFixture()
	m2.AppImageEnv = "/opt/apps/Spoofed.AppImage"
	m2.AppImageBacking = &FileIdentity{Dev: EncodeKernelDev(8, 1), Ino: 555, Regular: true}
	if _, r := ValidateProcessIdentity(k2, e2, m2); r != ReasonSandboxUnverified {
		t.Fatalf("spoofed APPIMAGE env without registered mount got %s, want %s", r, ReasonSandboxUnverified)
	}

	// 3. Flatpak: /app/bin/foo without verified .flatpak-info fails; with .flatpak-info succeeds and preserves case.
	k3, e3, m3 := validProcessFixture()
	m3.ExePath = "/app/bin/browser"
	if _, r := ValidateProcessIdentity(k3, e3, m3); r != ReasonSandboxUnverified {
		t.Fatalf("/app/bin/browser without .flatpak-info got %s, want %s", r, ReasonSandboxUnverified)
	}
	m3.FlatpakInfoErr = errors.New("ELOOP on .flatpak-info")
	if _, r := ValidateProcessIdentity(k3, e3, m3); r != ReasonSandboxUnverified {
		t.Fatalf("unconfined .flatpak-info got %s, want %s", r, ReasonSandboxUnverified)
	}
	m3.FlatpakInfoErr = nil
	appID, err := ParseFlatpakInfo("[Application]\nname=org.mozilla.Firefox\n")
	if err != nil {
		t.Fatal(err)
	}
	m3.FlatpakAppID = appID
	val3, r3 := ValidateProcessIdentity(k3, e3, m3)
	if r3 != ReasonValidated || val3.Sandbox != SandboxFlatpak || val3.AppID != "flatpak:org.mozilla.Firefox" || val3.Path != "/app/bin/browser" {
		t.Fatalf("verified Flatpak failed: val=%+v reason=%s", val3, r3)
	}

	// 4. Snap: /snap/<name>/<rev>/... requires a matching snap mount in mountinfo.
	snapDev := EncodeKernelDev(7, 4)
	k4, e4, m4 := validProcessFixture()
	e4.Device = snapDev
	m4.Before.ExeDev = snapDev
	m4.After.ExeDev = snapDev
	m4.ExePath = "/snap/brave/240/opt/brave.com/brave/brave"
	if _, r := ValidateProcessIdentity(k4, e4, m4); r != ReasonSandboxUnverified {
		t.Fatalf("unmounted /snap path got %s, want %s", r, ReasonSandboxUnverified)
	}
	m4.Mounts = append(m4.Mounts, MountEntry{
		MountID:     88,
		ParentID:    29,
		Major:       7,
		Minor:       4,
		Root:        "/",
		MountPoint:  "/snap/brave/240",
		FSType:      "squashfs",
		MountSource: "/dev/loop4",
	})
	val4, r4 := ValidateProcessIdentity(k4, e4, m4)
	if r4 != ReasonValidated || val4.Sandbox != SandboxSnap || val4.AppID != "snap:brave" || val4.Path != "/snap/brave/240/opt/brave.com/brave/brave" {
		t.Fatalf("verified Snap failed: val=%+v reason=%s", val4, r4)
	}

	// 5. Linux native path preserves case sensitivity and normalizes version directories via apppath.Linux.
	k5, e5, m5 := validProcessFixture()
	m5.ExePath = "/opt/Example/1.2.3/App"
	val5, r5 := ValidateProcessIdentity(k5, e5, m5)
	if r5 != ReasonValidated || val5.Sandbox != SandboxNone || val5.Path != "/opt/Example/1.2.3/App" || val5.AppID != "/opt/Example/*/App" {
		t.Fatalf("Linux apppath normalization failed: val=%+v reason=%s", val5, r5)
	}
}

func TestIdentityRetainedLifecycleAndForkInheritance(t *testing.T) {
	ledger := NewIdentityLedger(16, 4096)
	key, ev, mat := validProcessFixture()
	snap, reason := ledger.EnrichActor(key, ev, mat)
	if reason != ReasonValidated || snap == nil {
		t.Fatalf("EnrichActor failed: snap=%+v reason=%s", snap, reason)
	}

	// Process exits and socket closes while packet is still queued in TUN ring:
	// retained snapshot remains valid for the queued packet and is reclaimed only
	// after ReleasePacket.
	parentActorKey := ActorIdentityKey{TGID: key.TGID, StartBoottime: key.Start, ExecID: key.Exec}
	forkKey := ActorKey{Cookie: key.Cookie, Start: key.Start + 1000, Exec: key.Exec, TGID: key.TGID + 1}
	forkCtx := mat.Before
	forkCtx.TGID = forkKey.TGID
	forkCtx.StartBoottime = forkKey.Start
	forkSnap, forkReason := ledger.InheritFork(parentActorKey, forkKey, ev, forkCtx)
	if forkReason != ReasonInheritedValidated || forkSnap == nil || forkSnap.AppID != snap.AppID {
		t.Fatalf("InheritFork failed: snap=%+v reason=%s", forkSnap, forkReason)
	}
	if ledger.Metrics().ActiveBlobs != 1 {
		t.Fatalf("expected deduplicated blob count 1 across parent and fork, got %d", ledger.Metrics().ActiveBlobs)
	}

	// Forked child of the same app contributing to the same socket cookie does NOT conflict.
	pktDec := ledger.ResolvePacket(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: key.Cookie}})
	if pktDec.Status != IdentityKnown || pktDec.Conflicts != 0 || pktDec.Snapshot.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("same-app fork contribution caused conflict or lost identity: %+v", pktDec)
	}

	// Release actor and socket while pktDec still holds a packet reference.
	ledger.ReleaseActor(parentActorKey)
	ledger.ReleaseActor(forkSnap.Key)
	ledger.ReleaseSocket(key.Cookie)
	if ledger.Metrics().ActiveSnapshots != 1 {
		t.Fatalf("snapshot was prematurely reclaimed while packet reference was held: active=%d", ledger.Metrics().ActiveSnapshots)
	}
	ledger.ReleasePacket(pktDec.Snapshot)
	if ledger.Metrics().ActiveSnapshots != 0 || ledger.Metrics().UsedBlobBytes != 0 {
		t.Fatalf("snapshot/blob leaked after last packet reference released: metrics=%+v", ledger.Metrics())
	}

	// Fork that changes mount namespace or executable inode is refused.
	_, _ = ledger.EnrichActor(key, ev, mat)
	changedCtx := forkCtx
	changedCtx.MntNSInum++
	if _, r := ledger.InheritFork(parentActorKey, forkKey, ev, changedCtx); r != ReasonContextChanged {
		t.Fatalf("fork with changed mntns got %s, want %s", r, ReasonContextChanged)
	}
}

func TestIdentitySharedSubmitterAndBudgetBounds(t *testing.T) {
	ledger := NewIdentityLedger(2, 128)
	keyA, evA, matA := validProcessFixture()
	if _, r := ledger.EnrichActor(keyA, evA, matA); r != ReasonValidated {
		t.Fatalf("EnrichActor A failed: %s", r)
	}

	// Initially cookie 101 is known as App A.
	dec1 := ledger.ResolvePacket(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: keyA.Cookie}})
	if dec1.Status != IdentityKnown || dec1.Snapshot.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("expected known App A before shared submitter: %+v", dec1)
	}
	ledger.ReleasePacket(dec1.Snapshot)

	// Shared SQPOLL / unobservable submitter contributes to cookie 101:
	// must invalidate the prior known owner on cookie 101.
	ledger.ObserveUnobservableSubmitter(keyA.Cookie)
	dec2 := ledger.ResolvePacket(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: keyA.Cookie}})
	if dec2.Status != IdentityUnknown || dec2.Reason != ReasonSubmitterUnobservable || dec2.Snapshot != nil || dec2.Conflicts == 0 {
		t.Fatalf("unobservable submitter did not invalidate prior known owner: %+v", dec2)
	}

	// Different app contributing to a known cookie produces sticky ConflictingIdentity.
	cookieConflict := uint64(202)
	keyB1, evB1, matB1 := validProcessFixture()
	keyB1.Cookie = cookieConflict
	keyB1.TGID = 5001
	matB1.Before.TGID = 5001
	matB1.After.TGID = 5001
	if _, r := ledger.EnrichActor(keyB1, evB1, matB1); r != ReasonValidated {
		t.Fatalf("EnrichActor B1 failed: %s", r)
	}
	keyB2, evB2, matB2 := validProcessFixture()
	keyB2.Cookie = cookieConflict
	keyB2.TGID = 5002
	evB2.Inode = 112233
	matB2.Before.TGID = 5002
	matB2.After.TGID = 5002
	matB2.Before.ExeIno = 112233
	matB2.After.ExeIno = 112233
	matB2.ExePath = "/usr/bin/OtherApp"
	// MaxSnapshots=2 is already reached (keyA and keyB1), so release keyA first.
	ledger.ReleaseActor(ActorIdentityKey{TGID: keyA.TGID, StartBoottime: keyA.Start, ExecID: keyA.Exec})
	if _, r := ledger.EnrichActor(keyB2, evB2, matB2); r != ReasonValidated {
		t.Fatalf("EnrichActor B2 failed: %s", r)
	}
	decConflict := ledger.ResolvePacket(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: cookieConflict}})
	if decConflict.Status != IdentityConflicting || decConflict.Reason != ReasonConflictingApp || decConflict.Snapshot != nil {
		t.Fatalf("different app on same cookie did not produce ConflictingIdentity: %+v", decConflict)
	}

	// Third distinct live actor exceeds MaxSnapshots=2 and fails with ReasonBudgetExceeded.
	keyB3, evB3, matB3 := validProcessFixture()
	keyB3.Cookie = 303
	keyB3.TGID = 5003
	matB3.Before.TGID = 5003
	matB3.After.TGID = 5003
	if _, r := ledger.EnrichActor(keyB3, evB3, matB3); r != ReasonBudgetExceeded {
		t.Fatalf("exceeding MaxSnapshots got %s, want %s", r, ReasonBudgetExceeded)
	}
}

func TestReaderContainsTokenBoundaryAndOverflow(t *testing.T) {
	token := []byte("[io_uring]")

	// Token past 64 KiB and split right across a 32-byte chunk boundary.
	prefix := strings.Repeat("7f0000000000-7f0000001000 r--p 00000000 08:01 123 /usr/lib/libfoo.so\n", 1100)
	if len(prefix) <= 64<<10 {
		t.Fatalf("prefix too short: %d", len(prefix))
	}
	rem := len(prefix) % 32
	pad := (32 - rem - 4 + 32) % 32
	stream := prefix + strings.Repeat("x", pad) + "[io_uring]\n"
	found, err := readerContainsToken(strings.NewReader(stream), token, 32, maxAsyncMapsStreamBytes)
	if err != nil || !found {
		t.Fatalf("expected boundary-split token past 64 KiB to be found: found=%v err=%v", found, err)
	}

	// Absent token across multi-chunk read returns false.
	foundAbsent, err := readerContainsToken(strings.NewReader(prefix), token, 64, maxAsyncMapsStreamBytes)
	if err != nil || foundAbsent {
		t.Fatalf("expected absent token to return false: found=%v err=%v", foundAbsent, err)
	}

	// Exceeding maxBytes fails closed (true, nil).
	huge := bytes.NewReader(bytes.Repeat([]byte("a"), 4096))
	foundOverflow, err := readerContainsToken(huge, token, 64, 1024)
	if err != nil || !foundOverflow {
		t.Fatalf("expected maxBytes overflow to fail closed: found=%v err=%v", foundOverflow, err)
	}
}

func TestClassifyLoadFailureDistinguishesVerifierFromUnsupportedKernel(t *testing.T) {
	verErr := loadError("load probe", &ebpf.VerifierError{Cause: syscall.EINVAL, Log: []string{"invalid mem access"}})
	if got := ClassifyLoadFailure(verErr, "none [integrity] confidentiality", true, true); got != FallbackVerifierRejected {
		t.Fatalf("VerifierError classified as %q, want %q", got, FallbackVerifierRejected)
	}
	if got := ClassifyLoadFailure(syscall.ENOSYS, "[none]", true, true); got != FallbackKernelUnsupported {
		t.Fatalf("ENOSYS classified as %q, want %q", got, FallbackKernelUnsupported)
	}
	if got := ClassifyLoadFailure(ebpf.ErrNotSupported, "[none]", true, true); got != FallbackKernelUnsupported {
		t.Fatalf("ErrNotSupported classified as %q, want %q", got, FallbackKernelUnsupported)
	}
	if got := ClassifyLoadFailure(syscall.EPERM, "[none]", true, true); got != FallbackCapabilityDenied {
		t.Fatalf("EPERM classified as %q, want %q", got, FallbackCapabilityDenied)
	}
	if got := ClassifyLoadFailure(nil, "none integrity [confidentiality]", true, true); got != FallbackLockdownConfidentiality {
		t.Fatalf("confidentiality lockdown classified as %q, want %q", got, FallbackLockdownConfidentiality)
	}
}

func TestProvenanceRuntimeAdvanceEpochAndLookupCost(t *testing.T) {
	rt := NewProvenanceRuntime(1, NewIdentityLedger(16, 4096), NewSocketSlotTable(16))
	defer rt.Close()

	key, ev, mat := validProcessFixture()
	if _, reason := rt.EnrichActor(key, ev, mat); reason != ReasonValidated {
		t.Fatalf("EnrichActor epoch 1: %s", reason)
	}
	env1 := rt.Acquire(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: key.Cookie, Serial: 1}})
	env1.SetAcquireCost(1500 * time.Nanosecond)
	if owner, status := env1.ValidateForwarding(); status != EnvelopeKnown || owner.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("epoch 1 ValidateForwarding: status=%s owner=%+v", status, owner)
	}

	// AdvanceEpoch invalidates env1 immediately while env1 remains live on heap.
	rt.AdvanceEpoch(2)
	if rt.Epoch() != 2 || rt.IsEpochPoisoned() {
		t.Fatalf("unexpected epoch state after AdvanceEpoch: epoch=%d poisoned=%v", rt.Epoch(), rt.IsEpochPoisoned())
	}
	if _, status := env1.ValidateForwarding(); status != EnvelopeMissingCookie {
		t.Fatalf("stale epoch 1 envelope got %s, want %s", status, EnvelopeMissingCookie)
	}

	// Same socket cookie sending in epoch 2 allocates a fresh slot cleanly.
	if _, reason := rt.EnrichActor(key, ev, mat); reason != ReasonValidated {
		t.Fatalf("EnrichActor epoch 2: %s", reason)
	}
	fragA := rt.Acquire(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: key.Cookie, Serial: 2}})
	fragA.SetAcquireCost(800 * time.Nanosecond)
	fragB := rt.Acquire(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: key.Cookie, Serial: 3}})
	fragB.SetAcquireCost(700 * time.Nanosecond)

	merged, ok := fragA.MergeNetSwitchProvenance(fragB).(*ProvenanceEnvelope)
	if !ok || merged == nil {
		t.Fatalf("MergeNetSwitchProvenance returned %T", merged)
	}
	if owner, status := merged.ValidateForwarding(); status != EnvelopeKnown || owner.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("merged epoch 2 ValidateForwarding: status=%s owner=%+v", status, owner)
	}
	if cost := merged.ProvenanceLookupCost(); cost != 1500*time.Nanosecond {
		t.Fatalf("ProvenanceLookupCost = %v, want 1500ns", cost)
	}
	if second := merged.ProvenanceLookupCost(); second != 0 {
		t.Fatalf("second ProvenanceLookupCost claim = %v, want 0", second)
	}
}

func TestParseProcMapsExeIdentityAndAppImageEnviron(t *testing.T) {
	mapsText := strings.Join([]string{
		"55a000000000-55a000002000 r--p 00000000 00:30 42 /tmp/.mount_NsToolAbCdEf/usr/bin/nstool",
		"55a000002000-55a000020000 r-xp 00002000 00:30 42 /tmp/.mount_NsToolAbCdEf/usr/bin/nstool",
		"7f1000000000-7f1000020000 r-xp 00000000 08:01 999 /lib/x86_64-linux-gnu/libc.so.6",
	}, "\n") + "\n"
	dev, ino, ok := parseProcMapsExeIdentity(mapsText, "/tmp/.mount_NsToolAbCdEf/usr/bin/nstool")
	if !ok || dev != EncodeKernelDev(0, 0x30) || ino != 42 {
		t.Fatalf("parseProcMapsExeIdentity squashfuse got dev=%#x ino=%d ok=%v", dev, ino, ok)
	}

	// Deleted executable with spaces and escaped backslash/newline in /proc/<pid>/maps.
	escapedMaps := "55b000000000-55b000010000 r-xp 00000000 08:11 7654 /opt/My App\\134Dir\\012Line/runner (deleted)\n"
	wantExe := "/opt/My App\\Dir\nLine/runner (deleted)"
	devDel, inoDel, okDel := parseProcMapsExeIdentity(escapedMaps, wantExe)
	if !okDel || devDel != EncodeKernelDev(0x08, 0x11) || inoDel != 7654 {
		t.Fatalf("parseProcMapsExeIdentity escaped/deleted got dev=%#x ino=%d ok=%v", devDel, inoDel, okDel)
	}

	// Non-executable mapping alone must fail closed.
	roMaps := "55c000000000-55c000004000 r--p 00000000 00:30 42 /tmp/.mount_NsToolAbCdEf/usr/bin/nstool\n"
	if _, _, okRO := parseProcMapsExeIdentity(roMaps, "/tmp/.mount_NsToolAbCdEf/usr/bin/nstool"); okRO {
		t.Fatal("expected non-executable VMA to be rejected")
	}

	// Conflicting (dev, ino) across matching VMAs must fail closed.
	conflictMaps := strings.Join([]string{
		"55d000000000-55d000004000 r-xp 00000000 00:30 42 /tmp/.mount_NsToolAbCdEf/usr/bin/nstool",
		"55d000004000-55d000008000 r-xp 00004000 00:30 43 /tmp/.mount_NsToolAbCdEf/usr/bin/nstool",
	}, "\n")
	if _, _, okConf := parseProcMapsExeIdentity(conflictMaps, "/tmp/.mount_NsToolAbCdEf/usr/bin/nstool"); okConf {
		t.Fatal("expected conflicting VMA inode to be rejected")
	}

	// Streaming /proc/<pid>/environ past 64 KiB extracts APPIMAGE and APPDIR without truncation.
	var envBuf bytes.Buffer
	envBuf.WriteString("PAD=")
	envBuf.WriteString(strings.Repeat("x", 100<<10))
	envBuf.WriteByte(0)
	envBuf.WriteString("APPIMAGE=/tmp/NsTool.AppImage")
	envBuf.WriteByte(0)
	envBuf.WriteString("APPDIR=/tmp/.mount_NsToolAbCdEf")
	envBuf.WriteByte(0)
	appImg, appDir, envOK := parseAppImageEnviron(bytes.NewReader(envBuf.Bytes()), 8<<20)
	if !envOK || appImg != "/tmp/NsTool.AppImage" || appDir != "/tmp/.mount_NsToolAbCdEf" {
		t.Fatalf("parseAppImageEnviron got appImg=%q appDir=%q ok=%v", appImg, appDir, envOK)
	}
	if _, _, overOK := parseAppImageEnviron(bytes.NewReader(envBuf.Bytes()), 1024); overOK {
		t.Fatal("expected parseAppImageEnviron to reject stream exceeding maxBytes")
	}
}

func TestProvenanceRuntimeAdvanceBridgeEpochAndCookieSweep(t *testing.T) {
	rt := NewProvenanceRuntime(1, NewIdentityLedger(16, 4096), NewSocketSlotTable(16))
	defer rt.Close()

	key, ev, mat := validProcessFixture()
	obsAt := time.Now().Add(-time.Second)
	rt.SyncActors(func(l *IdentityLedger, track func(ActorKey, time.Time) bool) {
		if !track(key, obsAt) {
			t.Fatal("expected first ActorKey track to report true")
		}
		if track(key, obsAt) {
			t.Fatal("expected duplicate ActorKey track to report false")
		}
		if _, reason := l.EnrichActor(key, ev, mat); reason != ReasonValidated {
			t.Fatalf("EnrichActor: %s", reason)
		}
	})

	env1 := rt.Acquire(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: key.Cookie, Serial: 1}})
	if owner, status := env1.ValidateForwarding(); status != EnvelopeKnown || owner.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("epoch 1 ValidateForwarding: status=%s owner=%+v", status, owner)
	}

	// Bridge-only epoch reload invalidates env1 while preserving socket/actor state for epoch 2.
	rt.AdvanceBridgeEpoch(2)
	if _, status := env1.ValidateForwarding(); status != EnvelopeMissingCookie {
		t.Fatalf("stale epoch 1 envelope after AdvanceBridgeEpoch got %s, want %s", status, EnvelopeMissingCookie)
	}
	env2 := rt.Acquire(ReadDecision{Status: ReadCookie, Packet: PacketRecord{Cookie: key.Cookie, Serial: 2}})
	if owner, status := env2.ValidateForwarding(); status != EnvelopeKnown || owner.AppID != "/usr/bin/DirectSender" {
		t.Fatalf("epoch 2 ValidateForwarding without re-enriching failed: status=%s owner=%+v", status, owner)
	}

	// Streaming cookie sweeps mark live cookies and collect only older cookies
	// two complete sweeps in a row left unmarked.
	keyDead := key
	keyDead.Cookie = 202
	rt.SyncActors(func(_ *IdentityLedger, track func(ActorKey, time.Time) bool) {
		_ = track(keyDead, obsAt)
	})
	sweep := rt.BeginCookieLiveSweep()
	rt.MarkCookiesLive([]uint64{key.Cookie, 999999}, sweep)
	if dead := rt.CollectDeadCookies(time.Now(), sweep); len(dead) != 0 {
		t.Fatalf("one missed sweep collected %v, want nothing until a second sweep misses it too", dead)
	}
	sweep = rt.BeginCookieLiveSweep()
	rt.MarkCookiesLive([]uint64{key.Cookie}, sweep)
	dead := rt.CollectDeadCookies(time.Now(), sweep)
	if len(dead) != 1 || dead[0] != keyDead.Cookie {
		t.Fatalf("CollectDeadCookies = %v, want [%d]", dead, keyDead.Cookie)
	}
	keys, unref := rt.RetireSocket(keyDead.Cookie)
	if len(keys) != 1 || keys[0] != keyDead || len(unref) != 0 {
		t.Fatalf("RetireSocket(dead) keys=%v unref=%v", keys, unref)
	}
	keys2, unref2 := rt.RetireSocket(key.Cookie)
	if len(keys2) != 1 || len(unref2) != 1 {
		t.Fatalf("RetireSocket(last) keys=%v unref=%v", keys2, unref2)
	}

	// AdvanceBridgeEpoch never clears an already-poisoned epoch.
	rt.PoisonEpoch()
	rt.AdvanceBridgeEpoch(3)
	if !rt.IsEpochPoisoned() {
		t.Fatal("AdvanceBridgeEpoch cleared epochPoisoned")
	}
}

// A sock_diag dump can leave a live socket out when another socket of its
// hash slot closes between two dump parts, so one missed sweep must not
// retire a cookie: retiring drops the socket's identity, and the engine then
// closed a held UDP session in Linux acceptance (2026-12-11).
func TestCollectDeadCookiesNeedsTwoMissedSweepsInARow(t *testing.T) {
	rt := NewProvenanceRuntime(1, NewIdentityLedger(16, 4096), NewSocketSlotTable(16))
	defer rt.Close()
	live, _, _ := validProcessFixture()
	skipped := live
	skipped.Cookie = 303
	obsAt := time.Now().Add(-time.Second)
	rt.SyncActors(func(_ *IdentityLedger, track func(ActorKey, time.Time) bool) {
		_ = track(live, obsAt)
		_ = track(skipped, obsAt)
	})
	sweep := func(seen []uint64, complete bool) []uint64 {
		t.Helper()
		s := rt.BeginCookieLiveSweep()
		rt.MarkCookiesLive(seen, s)
		if !complete {
			return nil
		}
		return rt.CollectDeadCookies(time.Now(), s)
	}
	both := []uint64{live.Cookie, skipped.Cookie}
	only := []uint64{live.Cookie}

	if dead := sweep(only, true); len(dead) != 0 {
		t.Fatalf("first missed sweep collected %v", dead)
	}
	if dead := sweep(both, true); len(dead) != 0 {
		t.Fatalf("sweep that listed the cookie again collected %v", dead)
	}
	if n := rt.MissedCookiesSeenAgain(); n != 1 {
		t.Fatalf("MissedCookiesSeenAgain = %d, want 1", n)
	}
	// A sighting in an incomplete sweep also clears the earlier miss.
	if dead := sweep(only, true); len(dead) != 0 {
		t.Fatalf("new first miss collected %v", dead)
	}
	sweep(both, false)
	if dead := sweep(only, true); len(dead) != 0 {
		t.Fatalf("miss after an incomplete sweep that listed it collected %v", dead)
	}
	if dead := sweep(only, true); len(dead) != 1 || dead[0] != skipped.Cookie {
		t.Fatalf("second complete miss in a row collected %v, want [%d]", dead, skipped.Cookie)
	}
	if n := rt.MissedCookiesSeenAgain(); n != 2 {
		t.Fatalf("MissedCookiesSeenAgain = %d, want 2", n)
	}
}
