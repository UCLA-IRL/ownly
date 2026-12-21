//go:build js && wasm

package app

import (
	"errors"
	"strings"
	"syscall/js"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/security"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	jsutil "github.com/named-data/ndnd/std/utils/js"
)

func TestBrowserRevocationConflictDoesNotPinCheckpoint(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	checkpointDb := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name())
	a.bootStatePersist = checkpointDb.Get("persist")
	owner := enc.Name{enc.NewKeywordComponent("owner")}
	transport := checkpointTransport(t, owner, issuedCertTestName(t, "/ndn/bob"))
	handler := a.withBootCheckpoint(a.bootSyncSession, func(pub ndn_sync.SvsPub) { a.handleRevocationPub(client, f.workspace, pub) })
	var accepted enc.Wire
	for i, reason := range []security.RevocationReason{1, 9} {
		wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner, Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			accepted = wire
		}
		handler(ndn_sync.SvsPub{Publisher: owner, BootTime: 200, SeqNum: uint64(i + 1), State: transport, Content: wire})
	}
	rows, err := a.revocations.List(nil)
	if err != nil || len(rows) != 1 || !bytesEq(rows[0].Join(), accepted.Join()) {
		t.Fatalf("accepted record changed: %v", err)
	}
	state, err := jsutil.Await(checkpointDb.Call("load", a.bootSyncSession.group.String()))
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, enc.Wire{jsutil.JsArrayToSlice(state)}, owner, 200); got != 2 {
		t.Fatalf("terminal conflict pinned checkpoint: %d", got)
	}
}

type browserConflictingInsert struct {
	security.RevocationStore
	wire enc.Wire
}

func (s *browserConflictingInsert) Insert(wire enc.Wire) (bool, error) {
	if s.wire != nil {
		other := s.wire
		s.wire = nil
		if _, err := s.RevocationStore.Insert(other); err != nil {
			return false, err
		}
	}
	return s.RevocationStore.Insert(wire)
}

func TestBrowserLocalRevocationConflictIsExplicit(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	first, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
	if err != nil || first["published"] != true {
		t.Fatalf("first publication: %v %v", first, err)
	}
	rows, err := a.revocations.List(nil)
	if err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	accepted := append([]byte(nil), rows[0].Join()...)
	replay, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
	if err != nil || replay["installed"] != true || replay["published"] != true {
		t.Fatalf("same-policy replay: %v %v", replay, err)
	}
	for _, request := range []struct {
		reason uint8
		cutoff uint64
	}{{2, 0}, {9, 1}} {
		result, err := a.revokeWorkspaceCertificate(f.cert.Name(), request.reason, request.cutoff)
		if err != nil || result["installed"] != false || result["pending"] != false || result["published"] != false || !strings.Contains(result["error"].(string), security.ErrRevocationConflict.Error()) {
			t.Fatalf("changed policy silently reused: %v %v", result, err)
		}
	}
	rows, err = a.revocations.List(nil)
	if err != nil || len(rows) != 1 || !bytesEq(rows[0].Join(), accepted) {
		t.Fatalf("replay changed signed wire: %v", err)
	}
}

func TestBrowserConcurrentRevocationConflictRetiresUnpublishableWork(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	winner, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner, Reason: 1})
	if err != nil {
		t.Fatal(err)
	}
	a.revocations = &browserConflictingInsert{RevocationStore: a.revocations, wire: winner}
	result, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
	if err != nil || result["installed"] != false || result["pending"] != false || result["published"] != false {
		t.Fatalf("race result: %v %v", result, err)
	}
	pending, err := jsutil.Await(api.Call("pending", f.workspace.String()))
	if err != nil || pending.Length() != 0 {
		t.Fatalf("unpublishable work kept retrying: %v", err)
	}
	loser, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner, Reason: 9})
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := security.ParseRevocation(loser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jsutil.Await(api.Call("queue", f.workspace.String(), data.Name().String(), jsutil.SliceToJsArray(loser.Join()))); err != nil {
		t.Fatal(err)
	}
	if err := a.retryPendingRevocations(client, a.bootSyncSession); !errors.Is(err, security.ErrRevocationConflict) {
		t.Fatalf("retry conflict: %v", err)
	}
	pending, err = jsutil.Await(api.Call("pending", f.workspace.String()))
	if err != nil || pending.Length() != 0 {
		t.Fatalf("terminal retry conflict not retired: %v", err)
	}
	rows, err := a.revocations.List(nil)
	if err != nil || len(rows) != 1 || !bytesEq(rows[0].Join(), winner.Join()) || a.bootSyncSession.alo.SeqNo() != 0 {
		t.Fatalf("conflict replaced/published wire: %v", err)
	}
}
