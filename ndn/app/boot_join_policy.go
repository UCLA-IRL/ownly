package app

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security"
)

func readBootJoinPrecertificate(fullName enc.Name, wire enc.Wire) (ndn.Data, enc.Wire, error) {
	cert, covered, err := readSingleData(wire)
	if err != nil {
		return nil, nil, err
	}
	if !cert.Name().ToFullName(wire).Equal(fullName) {
		return nil, nil, fmt.Errorf("precertificate wire does not match the boot-join full name")
	}
	return cert, covered, nil
}

// A boot join cannot promote a workspace key or another person's identity as
// a personal trust anchor through its piggybacked certificate.
func validateBootJoinIdentity(workspace, member enc.Name, wire enc.Wire) error {
	data, _, err := readSingleData(wire)
	if err != nil {
		return err
	}
	identity, err := security.GetIdentityFromCertName(data.Name())
	if err != nil || !identity.Equal(member) || workspace.IsPrefix(identity) {
		return fmt.Errorf("boot join identity certificate does not match the personal member identity")
	}
	return nil
}
