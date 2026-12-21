package app

import (
	"fmt"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/named-data/ndnd/std/types/optional"
)

func issuedCertTestName(t *testing.T, value string) enc.Name {
	t.Helper()
	name, err := enc.NameFromStr(value)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

type workspaceCertFixture struct {
	workspace enc.Name
	anchor    ndn.Data
	root      ndn.Signer
	owner     ndn.Signer
	member    ndn.Signer
	cert      ndn.Data
	wire      enc.Wire
	trust     *security.TrustConfig
	keychain  ndn.KeyChain
}

func newWorkspaceCertFixture(t *testing.T, expiry time.Time) workspaceCertFixture {
	t.Helper()
	workspace := issuedCertTestName(t, "/ndn/alice/research")
	root, err := signer.KeygenEd25519(workspace.Append(enc.NewGenericComponent("KEY"), enc.NewGenericComponent("root")))
	if err != nil {
		t.Fatal(err)
	}
	anchorWire, err := security.SelfSign(security.SignCertArgs{Signer: root, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	anchor, _, err := spec.Spec{}.ReadData(enc.NewWireView(anchorWire))
	if err != nil {
		t.Fatal(err)
	}
	store := storage.NewMemoryStore()
	kc := keychain.NewKeyChainMem(store)
	if err := kc.InsertCert(anchorWire.Join()); err != nil {
		t.Fatal(err)
	}
	issue := func(identity enc.Name, notAfter time.Time) (ndn.Signer, enc.Wire, ndn.Data) {
		key, err := signer.KeygenEd25519(identity.Append(enc.NewGenericComponent("KEY"), enc.NewGenericComponent("key")))
		if err != nil {
			t.Fatal(err)
		}
		data, err := signer.MarshalSecretToData(key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := security.SignCert(security.SignCertArgs{
			Signer: signer.WithKeyLocator(root, anchor.Name()), Data: data,
			IssuerId: enc.NewGenericComponent("anchor"), NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: notAfter,
		})
		if err != nil {
			t.Fatal(err)
		}
		cert, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
		if err != nil {
			t.Fatal(err)
		}
		if err := kc.InsertKey(key); err != nil {
			t.Fatal(err)
		}
		if err := store.Put(cert.Name(), wire.Join()); err != nil {
			t.Fatal(err)
		}
		if notAfter.After(time.Now()) {
			if err := kc.InsertCert(wire.Join()); err != nil {
				t.Fatal(err)
			}
		}
		return signer.WithKeyLocator(key, cert.Name()), wire, cert
	}
	owner, _, _ := issue(workspace.Append(enc.NewKeywordComponent("owner")), time.Now().Add(time.Hour))
	member, wire, cert := issue(workspace.Append(issuedCertTestName(t, "/ndn/bob")...), expiry)
	schema, err := trust_schema.NewLvsSchema(SchemaBytes)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := security.NewTrustConfig(kc, schema, []enc.Name{anchor.Name()})
	if err != nil {
		t.Fatal(err)
	}
	return workspaceCertFixture{workspace: workspace, anchor: anchor, root: root, owner: owner, member: member, cert: cert, wire: wire, trust: trust, keychain: kc}
}

func (f workspaceCertFixture) validate(data ndn.Data, covered enc.Wire) error {
	result := make(chan error, 1)
	f.trust.Validate(security.TrustConfigValidateArgs{
		Data: data, DataSigCov: covered,
		Fetch: func(name enc.Name, _ *ndn.InterestConfig, callback ndn.ExpressCallbackFunc) {
			wire, err := f.keychain.Store().Get(name, true)
			if err != nil || len(wire) == 0 {
				callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultNack, Error: fmt.Errorf("missing certificate")})
				return
			}
			cert, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
			callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultData, Data: cert, SigCovered: covered, RawData: enc.Wire{wire}, Error: err})
		},
		Callback: func(valid bool, err error) {
			if !valid && err == nil {
				err = fmt.Errorf("signature validation failed")
			}
			result <- err
		},
	})
	return <-result
}

func TestAuthenticateIssuedCertificateRetainsExpiredEvidence(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(-time.Hour))
	if !security.CertIsExpired(f.cert) {
		t.Fatal("fixture must be expired")
	}
	cert, member, err := authenticateIssuedCertificate(f.workspace, f.wire, func(enc.Name) (ndn.Data, error) { return f.anchor, nil })
	if err != nil {
		t.Fatal(err)
	}
	if !cert.Name().Equal(f.cert.Name()) || member.String() != "/ndn/bob" {
		t.Fatalf("unexpected archive identity: %s, %s", cert.Name(), member)
	}
}

func TestAuthenticateIssuedCertificateRejectsTampering(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	if _, _, err := authenticateIssuedCertificate(f.workspace, enc.Wire{append(append([]byte{}, f.wire.Join()...), f.wire.Join()...)}, func(enc.Name) (ndn.Data, error) { return f.anchor, nil }); err == nil {
		t.Fatal("retained multiple Data envelopes as one certificate")
	}
	wire := append([]byte(nil), f.wire.Join()...)
	wire[len(wire)-1] ^= 1
	_, _, err := authenticateIssuedCertificate(f.workspace, enc.Wire{wire}, func(enc.Name) (ndn.Data, error) { return f.anchor, nil })
	if err == nil {
		t.Fatal("accepted tampered certificate")
	}
	_, _, err = authenticateIssuedCertificate(f.workspace, f.wire, func(enc.Name) (ndn.Data, error) { return nil, fmt.Errorf("anchor unavailable") })
	if err == nil {
		t.Fatal("accepted certificate without a trusted anchor")
	}
}

func issuedCertificateAt(t *testing.T, f workspaceCertFixture, at time.Time) enc.Wire {
	t.Helper()
	notBefore, notAfter := f.cert.Signature().Validity()
	packet, err := spec.Spec{}.MakeData(f.cert.Name(), &ndn.DataConfig{
		ContentType: optional.Some(ndn.ContentTypeKey), SigNotBefore: notBefore, SigNotAfter: notAfter,
		SigTime: optional.Some(time.Duration(at.UnixMilli()) * time.Millisecond),
	}, f.cert.Content(), signer.WithKeyLocator(f.root, f.anchor.Name()))
	if err != nil {
		t.Fatal(err)
	}
	return packet.Wire
}

func issuedCertificateWithoutSignatureTime(t *testing.T, wire enc.Wire, root ndn.Signer) enc.Wire {
	t.Helper()
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	if err != nil {
		t.Fatal(err)
	}
	packet := &spec.Packet{Data: data.(*spec.Data)}
	if err := packet.Data.SetSigTime(nil); err != nil {
		t.Fatal(err)
	}
	encoder := spec.PacketEncoder{Data_encoder: spec.DataEncoder{SignatureValue_estLen: root.EstimateSize()}}
	encoder.Init(packet)
	unsigned := encoder.Encode(packet)
	index := encoder.Data_encoder.SignatureValue_wireIdx
	unsigned[index] = make([]byte, root.EstimateSize())
	_, covered, err := spec.Spec{}.ReadData(enc.NewWireView(unsigned))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := root.Sign(covered)
	if err != nil {
		t.Fatal(err)
	}
	if uint(len(signature)) != root.EstimateSize() {
		t.Fatal("missing-time fixture requires a fixed-size signature")
	}
	unsigned[index] = signature
	return unsigned
}

func TestAuthenticateIssuedCertificateRequiresAnchorSignatureTime(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	start, end := f.anchor.Signature().Validity()
	for _, test := range []struct {
		name  string
		at    time.Time
		valid bool
	}{
		{"before", start.Unwrap().Add(-time.Millisecond), false},
		{"start", start.Unwrap(), true},
		{"within", start.Unwrap().Add(time.Hour), true},
		{"end", end.Unwrap(), true},
		{"after", end.Unwrap().Add(time.Millisecond), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire := issuedCertificateAt(t, f, test.at)
			_, _, err := authenticateIssuedCertificate(f.workspace, wire, func(enc.Name) (ndn.Data, error) { return f.anchor, nil })
			if (err == nil) != test.valid {
				t.Fatalf("anchor signature-time binding: %v", err)
			}
		})
	}
	wire := issuedCertificateWithoutSignatureTime(t, issuedCertificateAt(t, f, start.Unwrap()), f.root)
	cert, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := signer.ValidateData(cert, covered, f.anchor); err != nil || !valid || cert.Signature().SigTime() != nil {
		t.Fatalf("missing-time fixture must still have a valid cryptographic signature: %v", err)
	}
	if _, _, err := authenticateIssuedCertificate(f.workspace, wire, func(enc.Name) (ndn.Data, error) { return f.anchor, nil }); err == nil {
		t.Fatal("accepted a final certificate without a signature timestamp")
	}
}

func TestAuthenticateIssuedCertificateRetainsExpiredAnchorHistory(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(-time.Hour))
	start, end := time.Now().Add(-48*time.Hour).Truncate(time.Second), time.Now().Add(-time.Hour).Truncate(time.Second)
	packet, err := spec.Spec{}.MakeData(f.anchor.Name(), &ndn.DataConfig{
		ContentType:  optional.Some(ndn.ContentTypeKey),
		SigNotBefore: optional.Some(start), SigNotAfter: optional.Some(end),
		SigTime: optional.Some(time.Duration(start.UnixMilli()) * time.Millisecond),
	}, f.anchor.Content(), f.root)
	if err != nil {
		t.Fatal(err)
	}
	anchor, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
	if err != nil {
		t.Fatal(err)
	}
	wire := issuedCertificateAt(t, f, end.Add(-time.Hour))
	cert, _, err := authenticateIssuedCertificate(f.workspace, wire, func(enc.Name) (ndn.Data, error) { return anchor, nil })
	if err != nil || !security.CertIsExpired(cert) || !security.CertIsExpired(anchor) {
		t.Fatalf("in-period historical certificate or expired anchor was discarded: %v", err)
	}
}

func issuedAnchorAt(t *testing.T, f workspaceCertFixture, at time.Time) (ndn.Data, enc.Wire) {
	t.Helper()
	start, end := f.anchor.Signature().Validity()
	packet, err := spec.Spec{}.MakeData(f.anchor.Name(), &ndn.DataConfig{
		ContentType: optional.Some(ndn.ContentTypeKey), SigNotBefore: start, SigNotAfter: end,
		SigTime: optional.Some(time.Duration(at.UnixMilli()) * time.Millisecond),
	}, f.anchor.Content(), f.root)
	if err != nil {
		t.Fatal(err)
	}
	anchor, _, err := readSingleData(packet.Wire)
	if err != nil {
		t.Fatal(err)
	}
	return anchor, packet.Wire
}

func TestAuthenticateIssuedCertificateRequiresSelfSignedAnchorTime(t *testing.T) {
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	start, end := f.anchor.Signature().Validity()
	for _, test := range []struct {
		name  string
		at    time.Time
		valid bool
	}{
		{"before", start.Unwrap().Add(-time.Millisecond), false},
		{"start", start.Unwrap(), true},
		{"end", end.Unwrap(), true},
		{"after", end.Unwrap().Add(time.Millisecond), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			anchor, _ := issuedAnchorAt(t, f, test.at)
			_, _, err := authenticateIssuedCertificate(f.workspace, f.wire, func(enc.Name) (ndn.Data, error) { return anchor, nil })
			if (err == nil) != test.valid {
				t.Fatalf("root self-signature time binding: %v", err)
			}
		})
	}
	_, wire := issuedAnchorAt(t, f, start.Unwrap())
	wire = issuedCertificateWithoutSignatureTime(t, wire, f.root)
	anchor, covered, err := readSingleData(wire)
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := signer.ValidateData(anchor, covered, anchor); err != nil || !valid || anchor.Signature().SigTime() != nil {
		t.Fatalf("missing-time root must still have a valid cryptographic signature: %v", err)
	}
	if _, _, err := authenticateIssuedCertificate(f.workspace, f.wire, func(enc.Name) (ndn.Data, error) { return anchor, nil }); err == nil {
		t.Fatal("authenticated issuance under a root without its signed timestamp")
	}
}
