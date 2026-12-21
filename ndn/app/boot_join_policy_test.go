package app

import (
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/signer"
)

func TestBootJoinPrecertificateKeepsFullNameBinding(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	full := f.cert.Name().ToFullName(f.wire)
	if _, _, err := readBootJoinPrecertificate(full, f.wire); err != nil {
		t.Fatal(err)
	}
	wire := append([]byte(nil), f.wire.Join()...)
	wire[len(wire)-1] ^= 1
	if _, _, err := readBootJoinPrecertificate(full, enc.Wire{wire}); err == nil {
		t.Fatal("accepted different wire under the requested certificate version")
	}
	if _, _, err := readBootJoinPrecertificate(f.cert.Name(), f.wire); err == nil {
		t.Fatal("accepted a boot join without its certificate digest")
	}
}

func TestBootJoinIdentityIsMemberBound(t *testing.T) {
	workspace := issuedCertTestName(t, "/ndn/alice/research")
	member := issuedCertTestName(t, "/ndn/bob")
	for _, value := range []string{"/ndn/bob", "/ndn/carol", "/ndn/alice/research"} {
		t.Run(value, func(t *testing.T) {
			identity := issuedCertTestName(t, value)
			key, err := signer.KeygenEd25519(security.MakeKeyName(identity))
			if err != nil {
				t.Fatal(err)
			}
			wire, err := security.SelfSign(security.SignCertArgs{Signer: key, IssuerId: enc.NewGenericComponent("identity"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			err = validateBootJoinIdentity(workspace, member, wire)
			if (err == nil) != identity.Equal(member) {
				t.Fatalf("identity binding: %v", err)
			}
			if identity.Equal(member) {
				combined := enc.Wire{append(append([]byte{}, wire.Join()...), wire.Join()...)}
				if err := validateBootJoinIdentity(workspace, member, combined); err == nil {
					t.Fatal("accepted multiple piggybacked certificates")
				}
			}
			if identity.Equal(workspace) {
				if err := validateBootJoinIdentity(workspace, workspace, wire); err == nil {
					t.Fatal("workspace namespace was promoted as a personal identity")
				}
			}
		})
	}
}

func TestRevocationCandidateDoesNotConsumeMemberCertificate(t *testing.T) {
	if isRevocationCandidate(issuedCertTestName(t, "/ndn/alice/research/ndn/REVOKE/KEY/key/anchor/v=1")) {
		t.Fatal("personal identity component was mistaken for a record marker")
	}
	if !isRevocationCandidate(issuedCertTestName(t, "/ndn/alice/research/ndn/bob/REVOKE/key/anchor/v=1/anchor")) {
		t.Fatal("record not recognized")
	}
}
