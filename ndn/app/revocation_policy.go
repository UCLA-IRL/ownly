package app

import (
	"errors"
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security"
	revocationtlv "github.com/named-data/ndnd/std/security/revocation_tlv"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

type retryRevocationError struct{ error }

func (e retryRevocationError) Unwrap() error { return e.error }

func isRevocationCandidate(name enc.Name) bool {
	return len(name) >= 6 && name.At(-5).IsGeneric("REVOKE") && !name.At(-1).IsVersion()
}

func installRevocation(
	store security.RevocationStore, workspace, publisher enc.Name, wire enc.Wire,
	validate func(ndn.Data, enc.Wire) error,
) (ndn.Data, *revocationtlv.RevocationRecord, bool, error) {
	data, record, err := security.ParseRevocation(wire)
	if err != nil {
		return nil, nil, false, err
	}
	target, err := security.CertNameFromRevocationRecordName(data.Name())
	if err != nil || !tlv.IsWkspKeyCertName(target, workspace) {
		return nil, nil, false, fmt.Errorf("revocation target is not a final member certificate in %s", workspace)
	}
	if len(publisher) != 1 || !publisher[0].Equal(enc.NewKeywordComponent("owner")) {
		return nil, nil, false, fmt.Errorf("revocation publisher is not the workspace owner")
	}
	if data.Signature() == nil {
		return nil, nil, false, fmt.Errorf("revocation signature is missing")
	}
	owner := workspace.Append(enc.NewKeywordComponent("owner"))
	key, err := security.KeyNameFromLocator(data.Signature().KeyName())
	if err != nil || len(key) != len(owner)+2 || !owner.IsPrefix(key) {
		return nil, nil, false, fmt.Errorf("revocation signer is not the workspace owner")
	}
	_, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	if err != nil {
		return nil, nil, false, err
	}
	if validate == nil {
		return nil, nil, false, fmt.Errorf("revocation validator is not initialized")
	}
	if err := validate(data, covered); err != nil {
		return nil, nil, false, retryRevocationError{err}
	}
	if store == nil {
		return nil, nil, false, retryRevocationError{fmt.Errorf("revocation store is not initialized")}
	}
	inserted, err := store.Insert(wire)
	if err != nil {
		if errors.Is(err, security.ErrRevocationConflict) {
			return data, record, false, err
		}
		return data, record, false, retryRevocationError{err}
	}
	return data, record, inserted, err
}

// Timestamp and signature bytes may differ between requests for the same policy.
// A retry reuses the accepted wire only when its binding and policy are unchanged.
func sameRevocationPolicy(a, b *revocationtlv.RevocationRecord) bool {
	if a == nil || b == nil || a.Reason != b.Reason || !bytesEq(a.PublicKeyHash, b.PublicKeyHash) {
		return false
	}
	aTime, aSet := a.NotBefore.Get()
	bTime, bSet := b.NotBefore.Get()
	return aSet == bSet && aTime == bTime
}

func revocationValue(target enc.Name, record *revocationtlv.RevocationRecord) *RevocationRecord {
	return &RevocationRecord{
		Reason: uint8(record.Reason), InvalidityTime: record.NotBefore.GetOr(0),
		CertHash: append([]byte(nil), record.PublicKeyHash...), CertName: target,
		Status: "unobserved-certificate",
	}
}
