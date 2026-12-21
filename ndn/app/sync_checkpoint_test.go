package app

import (
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	svs "github.com/named-data/ndnd/std/ndn/svs/v3"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
	ndn_sync "github.com/named-data/ndnd/std/sync"
)

func checkpointTransport(t *testing.T, owner, peer enc.Name) enc.Wire {
	t.Helper()
	return (&svs_ps.InstanceState{
		Name: owner, BootstrapTime: 100,
		StateVector: &svs.StateVector{Entries: []*svs.StateVectorEntry{
			{Name: owner, SeqNoEntries: []*svs.SeqNoEntry{{BootstrapTime: 100, SeqNo: 5}, {BootstrapTime: 200, SeqNo: 9}}},
			{Name: peer, SeqNoEntries: []*svs.SeqNoEntry{{BootstrapTime: 10, SeqNo: 9}}},
		}},
	}).Encode()
}

func TestCheckpointCompressedSnapshotAndFreshEpoch(t *testing.T) {
	owner := issuedCertTestName(t, "/32=owner")
	peer := issuedCertTestName(t, "/ndn/bob")
	transport := checkpointTransport(t, owner, peer)
	c, err := newAppliedCheckpoint(nil)
	if err != nil {
		t.Fatal(err)
	}
	c.completeSnapshot(ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 9, IsSnapshot: true})
	wire, err := c.encode(transport)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, wire, peer, 10); got != 9 {
		t.Fatalf("compressed prefix: %d", got)
	}
	next, epoch, err := newProducerEpoch(wire, time.Unix(99, 0))
	if err != nil || epoch != 101 {
		t.Fatalf("epoch did not advance beyond persisted value: %d, %v", epoch, err)
	}
	if got := checkpointSequence(t, next, peer, 10); got != 9 {
		t.Fatalf("remote progress lost: %d", got)
	}
	c.freeze()
	c.complete(ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 10})
	wire, err = c.encode(transport)
	if err == nil || len(wire) != 0 {
		t.Fatal("frozen checkpoint reported a successful state write")
	}
}

func TestProducerEpochUsesSvsSeconds(t *testing.T) {
	now := time.Unix(1793200000, 123456000)
	_, epoch, err := newProducerEpoch(nil, now)
	if err != nil || epoch != uint64(now.Unix()) {
		t.Fatalf("SVS requires bootstrap time in seconds: %d, %v", epoch, err)
	}
	state := &svs_ps.InstanceState{Name: issuedCertTestName(t, "/32=owner"), BootstrapTime: uint64(now.Unix()), StateVector: &svs.StateVector{}}
	_, epoch, err = newProducerEpoch(state.Encode(), now)
	if err != nil || epoch != uint64(now.Unix())+1 {
		t.Fatalf("same-second restart reused the producer epoch: %d, %v", epoch, err)
	}
	state.BootstrapTime = uint64(now.Unix()) + 86400
	if _, _, err := newProducerEpoch(state.Encode(), now); err == nil {
		t.Fatal("created an epoch ndnd rejects as more than one day in the future")
	}
}

func checkpointSequence(t *testing.T, wire enc.Wire, publisher enc.Name, boot uint64) uint64 {
	t.Helper()
	state, err := svs_ps.ParseInstanceState(enc.NewWireView(wire), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range state.StateVector.Entries {
		if entry.Name.Equal(publisher) {
			for _, seq := range entry.SeqNoEntries {
				if seq.BootstrapTime == boot {
					return seq.SeqNo
				}
			}
		}
	}
	return 0
}

func TestCheckpointCannotSkipFailedPublication(t *testing.T) {
	owner := issuedCertTestName(t, "/32=owner")
	peer := issuedCertTestName(t, "/ndn/bob")
	c, err := newAppliedCheckpoint(nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := checkpointTransport(t, owner, peer)
	c.complete(ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 1})
	c.complete(ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 3})
	wire, err := c.encode(transport)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, wire, peer, 10); got != 1 {
		t.Fatalf("checkpoint skipped failed sequence 2: %d", got)
	}
	if got := checkpointSequence(t, wire, owner, 200); got != 0 {
		t.Fatalf("another owner device was mistaken for local production: %d", got)
	}
	if got := checkpointSequence(t, wire, owner, 100); got != 5 {
		t.Fatalf("local producer did not advance: %d", got)
	}
	c.complete(ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 2})
	wire, err = c.encode(transport)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, wire, peer, 10); got != 3 {
		t.Fatalf("successful retry did not close the gap: %d", got)
	}
	reopened, err := newAppliedCheckpoint(wire)
	if err != nil {
		t.Fatal(err)
	}
	reopened.complete(ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 4})
	wire, err = reopened.encode(transport)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, wire, peer, 10); got != 4 {
		t.Fatalf("reopen lost applied frontier: %d", got)
	}
}

func TestCheckpointRecognizesAppliedRetriesWithoutSkippingSnapshotGaps(t *testing.T) {
	c, err := newAppliedCheckpoint(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := ndn_sync.SvsPub{Publisher: issuedCertTestName(t, "/ndn/bob"), BootTime: 10, SeqNum: 2}
	if c.hasCompleted(pub) {
		t.Fatal("unapplied publication was considered complete")
	}
	c.complete(pub)
	if !c.hasCompleted(pub) {
		t.Fatal("successful application above a frontier gap was forgotten")
	}
	snapshot := pub
	snapshot.IsSnapshot = true
	if c.hasCompleted(snapshot) {
		t.Fatal("single completed publication was treated as a complete history prefix")
	}
	first := pub
	first.SeqNum = 1
	c.complete(first)
	if !c.hasCompleted(first) || !c.hasCompleted(pub) || !c.hasCompleted(snapshot) {
		t.Fatal("closed applied frontier did not recognize completed retries")
	}
	otherEpoch := pub
	otherEpoch.BootTime++
	if c.hasCompleted(otherEpoch) {
		t.Fatal("completion leaked into a different publisher epoch")
	}
}
