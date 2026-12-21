package app

import (
	"errors"
	"fmt"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security"
	revocationtlv "github.com/named-data/ndnd/std/security/revocation_tlv"
	"github.com/named-data/ndnd/std/types/optional"
)

func TestInstallRevocationOwnerAndReplay(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	store := security.NewMemoryRevocationStore()
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner, Reason: security.RevocationReason(9)})
	if err != nil {
		t.Fatal(err)
	}
	owner := enc.Name{enc.NewKeywordComponent("owner")}
	_, _, inserted, err := installRevocation(store, f.workspace, owner, wire, f.validate)
	if err != nil || !inserted {
		t.Fatalf("install: inserted=%v, err=%v", inserted, err)
	}
	_, _, inserted, err = installRevocation(store, f.workspace, owner, wire, f.validate)
	if err != nil || inserted {
		t.Fatalf("replay: inserted=%v, err=%v", inserted, err)
	}
	// The store contains no target certificate. It applies when the cert arrives.
	record, err := store.Check(f.cert)
	if err != nil || record == nil {
		t.Fatalf("late certificate: %v, %v", record, err)
	}
}

func TestInstallRevocationConflictIsTerminal(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	store := security.NewMemoryRevocationStore()
	owner := enc.Name{enc.NewKeywordComponent("owner")}
	for i, reason := range []security.RevocationReason{1, 9} {
		wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner, Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		_, _, inserted, err := installRevocation(store, f.workspace, owner, wire, f.validate)
		if i == 0 {
			if err != nil || !inserted {
				t.Fatalf("first record: %v, %v", inserted, err)
			}
			continue
		}
		var retry retryRevocationError
		if inserted || !errors.Is(err, security.ErrRevocationConflict) || errors.As(err, &retry) {
			t.Fatalf("immutable conflict must not retry: inserted=%v, err=%v", inserted, err)
		}
	}
}

func TestSameRevocationPolicy(t *testing.T) {
	base := revocationtlv.RevocationRecord{Timestamp: 1, Reason: 9, PublicKeyHash: []byte{1, 2}}
	for _, test := range []struct {
		name   string
		change func(*revocationtlv.RevocationRecord)
		equal  bool
	}{
		{"timestamp ignored", func(r *revocationtlv.RevocationRecord) { r.Timestamp++ }, true},
		{"reason differs", func(r *revocationtlv.RevocationRecord) { r.Reason++ }, false},
		{"cutoff present", func(r *revocationtlv.RevocationRecord) { r.NotBefore = optional.Some(uint64(0)) }, false},
		{"binding differs", func(r *revocationtlv.RevocationRecord) { r.PublicKeyHash = []byte{3} }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := base
			test.change(&changed)
			if got := sameRevocationPolicy(&base, &changed); got != test.equal {
				t.Fatalf("equal=%v", got)
			}
		})
	}
	base.NotBefore = optional.Some(uint64(1))
	changed := base
	changed.NotBefore = optional.Some(uint64(2))
	if sameRevocationPolicy(&base, &changed) || sameRevocationPolicy(nil, &base) || sameRevocationPolicy(&base, nil) {
		t.Fatal("different cutoff or nil record compared equal")
	}
}

func TestInstallRevocationRejectsBeforeStorage(t *testing.T) {
	for _, test := range []string{"member signer", "member publisher", "invalid signature", "wrong workspace", "validator failure", "missing validator"} {
		t.Run(test, func(t *testing.T) {
			f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
			store := security.NewMemoryRevocationStore()
			sign := f.owner
			if test == "member signer" {
				sign = f.member
			}
			wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: sign})
			if err != nil {
				t.Fatal(err)
			}
			publisher := enc.Name{enc.NewKeywordComponent("owner")}
			if test == "member publisher" {
				publisher = issuedCertTestName(t, "/ndn/bob")
			}
			workspace := f.workspace
			if test == "wrong workspace" {
				workspace = issuedCertTestName(t, "/ndn/alice/other")
			}
			if test == "invalid signature" {
				raw := append([]byte(nil), wire.Join()...)
				raw[len(raw)-1] ^= 1
				wire = enc.Wire{raw}
			}
			validate := f.validate
			if test == "validator failure" {
				validate = func(ndn.Data, enc.Wire) error { return fmt.Errorf("unavailable trust chain") }
			}
			if test == "missing validator" {
				validate = nil
			}
			_, _, installed, err := installRevocation(store, workspace, publisher, wire, validate)
			if err == nil || installed {
				t.Fatalf("rejection failed: %v", err)
			}
			rows, err := store.List(nil)
			if err != nil || len(rows) != 0 {
				t.Fatalf("rejected record entered store: %d, %v", len(rows), err)
			}
		})
	}
}
