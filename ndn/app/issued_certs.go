package app

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

// authenticateIssuedCertificate verifies historical evidence without applying
// expiry or revocation eligibility to the certificate being archived.
func authenticateIssuedCertificate(workspace enc.Name, wire enc.Wire, fetchAnchor func(enc.Name) (ndn.Data, error)) (ndn.Data, enc.Name, error) {
	cert, covered, err := readSingleData(wire)
	if err != nil {
		return nil, nil, err
	}
	member, ok := tlv.WkspKeyMember(cert.Name(), workspace)
	if !ok {
		return nil, nil, fmt.Errorf("not a final member workspace certificate")
	}
	if ct, ok := cert.ContentType().Get(); !ok || ct != ndn.ContentTypeKey || cert.Signature() == nil {
		return nil, nil, fmt.Errorf("workspace certificate content type or signature is invalid")
	}
	key, err := security.KeyNameFromLocator(cert.Signature().KeyName())
	if err != nil || len(key) != len(workspace)+2 || !workspace.IsPrefix(key) {
		return nil, nil, fmt.Errorf("workspace certificate is not signed by its anchor")
	}
	anchor, err := fetchAnchor(cert.Signature().KeyName())
	if err != nil {
		return nil, nil, err
	}
	if anchor == nil {
		return nil, nil, fmt.Errorf("workspace anchor is unavailable")
	}
	anchorKey, err := security.GetKeyNameFromCertName(anchor.Name())
	if err != nil || !anchorKey.Equal(key) || !anchor.Name().At(-2).IsGeneric("self") {
		return nil, nil, fmt.Errorf("workspace anchor name does not match certificate signer")
	}
	if !security.ValidateSigTime(anchor, anchor) {
		return nil, nil, fmt.Errorf("workspace anchor was not signed during its own validity period")
	}
	valid, err := signer.ValidateData(cert, covered, anchor)
	if err != nil {
		return nil, nil, err
	}
	if !valid {
		return nil, nil, fmt.Errorf("workspace certificate signature is invalid")
	}
	if !security.ValidateSigTime(cert, anchor) {
		return nil, nil, fmt.Errorf("workspace certificate was not signed during its anchor's validity period")
	}
	return cert, member, nil
}
