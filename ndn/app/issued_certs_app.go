//go:build js && wasm

package app

import (
	"fmt"
	"syscall/js"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/types/optional"
	jsutil "github.com/named-data/ndnd/std/utils/js"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

func (a *App) workspaceCertificateAnchor(client ndn.Client, name enc.Name) (ndn.Data, error) {
	result := make(chan ndn.ExpressCallbackArgs, 1)
	client.ExpressR(ndn.ExpressRArgs{
		Name: name, Retries: 3,
		TryStore: client.Store(),
		Config:   &ndn.InterestConfig{CanBePrefix: true, Lifetime: optional.Some(time.Second)},
		Callback: func(args ndn.ExpressCallbackArgs) { result <- args },
	})
	args := <-result
	if args.Result != ndn.InterestResultData || args.Data == nil {
		return nil, fmt.Errorf("workspace anchor is unavailable: %s", name)
	}
	validated := make(chan error, 1)
	client.ValidateExt(ndn.ValidateExtArgs{
		Data: args.Data, SigCovered: args.SigCovered,
		UseSignatureTime: optional.Some(true), IgnoreValidity: optional.Some(false),
		Callback: func(valid bool, err error) {
			if !valid && err == nil {
				err = fmt.Errorf("workspace anchor is not trusted")
			}
			validated <- err
		},
	})
	if err := <-validated; err != nil {
		return nil, err
	}
	return args.Data, nil
}

func (a *App) retainWorkspaceCertificate(client ndn.Client, workspace enc.Name, wire enc.Wire) error {
	cert, member, err := authenticateIssuedCertificate(workspace, wire,
		func(name enc.Name) (ndn.Data, error) { return a.workspaceCertificateAnchor(client, name) })
	if err != nil {
		return err
	}
	if _, err := jsutil.Await(a.securityDb.Call("remember_cert", workspace.String(), member.String(), cert.Name().String(), jsutil.SliceToJsArray(wire.Join()))); err != nil {
		return err
	}
	record, err := a.revocations.Check(cert)
	if err != nil {
		return err
	}
	if record != nil {
		return nil
	}
	if session := a.bootSyncSession; session != nil && session.owner {
		if a.workspaceCertificateCb.IsUndefined() || a.workspaceCertificateCb.IsNull() {
			return nil
		}
		allowed, err := jsutil.Await(a.workspaceCertificateCb.Invoke(workspace.String(), member.String(), cert.Name().String()))
		if err != nil {
			return err
		}
		if allowed.Type() != js.TypeBoolean || !allowed.Bool() {
			return nil
		}
	}
	// Evidence is retained even when the certificate cannot be used.
	if security.CertIsExpired(cert) {
		return nil
	}
	if err := validateIssuedCertificateChain(client, wire); err != nil {
		return err
	}
	return a.keychain.InsertCert(wire.Join())
}

func validateIssuedCertificateChain(client ndn.Client, wire enc.Wire) error {
	if client == nil {
		return fmt.Errorf("workspace certificate validator is not initialized")
	}
	cert, covered, err := readSingleData(wire)
	if err != nil {
		return err
	}
	result := make(chan error, 1)
	client.ValidateExt(ndn.ValidateExtArgs{
		Data: cert, SigCovered: covered,
		UseSignatureTime: optional.Some(true), IgnoreValidity: optional.Some(false),
		Callback: func(valid bool, err error) {
			if !valid && err == nil {
				err = fmt.Errorf("workspace certificate chain validation failed")
			}
			result <- err
		},
	})
	return <-result
}

func (a *App) issuedWorkspaceCertNames(workspace, member enc.Name) ([]enc.Name, error) {
	memberSelector := ""
	if len(member) > 0 {
		memberSelector = member.String()
	}
	rows, err := jsutil.Await(a.securityDb.Call("list_certs", workspace.String(), memberSelector))
	if err != nil {
		return nil, err
	}
	out := make([]enc.Name, 0, rows.Length())
	for i := 0; i < rows.Length(); i++ {
		name, err := enc.NameFromStr(rows.Index(i).String())
		if err != nil {
			return nil, err
		}
		identity, ok := tlv.WkspKeyMember(name, workspace)
		if !ok || (len(member) > 0 && !identity.Equal(member)) {
			return nil, fmt.Errorf("issuance catalog contains a certificate outside the requested scope: %s", name)
		}
		out = append(out, name)
	}
	return out, nil
}

func (a *App) prepareWorkspacePrecertificate(workspace enc.Name, identitySigner ndn.Signer, invitation enc.Wire) (enc.Wire, ndn.Signer, error) {
	if _, err := a.revocations.List(workspace); err != nil {
		return nil, nil, err
	}
	preSigner := a.trust.Suggest(workspace.Append(enc.NewKeywordComponent("PD")))
	if preSigner != nil {
		reusable, err := a.canReuseWorkspacePrecertificate(workspace, preSigner.KeyName())
		if err != nil {
			return nil, nil, err
		}
		if reusable {
			wire, err := a.resolveCertWire(preSigner.KeyLocator())
			if err != nil {
				return nil, nil, err
			}
			return enc.Wire{wire}, preSigner, nil
		}
	}
	return a.signPreCert(workspace, identitySigner, invitation)
}

// Rotating a join key is an Ownly admission action. An unseen record alone
// does not establish that a final certificate for this key was observed.
func (a *App) canReuseWorkspacePrecertificate(workspace, key enc.Name) (bool, error) {
	member, ok := tlv.WkspKeyMember(key.Append(enc.NewGenericComponent("anchor"), enc.NewVersionComponent(0)), workspace)
	if !ok {
		return false, fmt.Errorf("invalid member precertificate key: %s", key)
	}
	names, err := a.issuedWorkspaceCertNames(workspace, member)
	if err != nil {
		return false, err
	}
	for _, name := range names {
		if !name.Prefix(-2).Equal(key) {
			continue
		}
		wire, err := a.resolveCertWire(name)
		if err != nil {
			return false, err
		}
		cert, _, err := readSingleData(enc.Wire{wire})
		if err != nil {
			return false, err
		}
		record, err := a.revocations.Check(cert)
		if err != nil {
			return false, err
		}
		if record != nil || security.CertIsExpired(cert) {
			return false, nil
		}
	}
	return true, nil
}

// A retry reuses retained issuance evidence, including when publication failed
// after the certificate was signed. It must not issue another version.
func (a *App) finalCertificateForJoin(workspace, key enc.Name, preWire enc.Wire, root ndn.Signer) (enc.Wire, error) {
	member, ok := tlv.WkspKeyMember(key.Append(enc.NewGenericComponent("anchor"), enc.NewVersionComponent(0)), workspace)
	if !ok {
		return nil, fmt.Errorf("invalid member precertificate key: %s", key)
	}
	names, err := a.issuedWorkspaceCertNames(workspace, member)
	if err != nil {
		return nil, err
	}
	var latest enc.Name
	for _, name := range names {
		if name.Prefix(-2).Equal(key) && (latest == nil || name.At(-1).NumberVal() > latest.At(-1).NumberVal()) {
			latest = name
		}
	}
	if latest != nil {
		wire, err := a.resolveCertWire(latest)
		if err != nil {
			return nil, err
		}
		cert, _, err := readSingleData(enc.Wire{wire})
		if err != nil {
			return nil, err
		}
		record, err := a.revocations.Check(cert)
		if err != nil {
			return nil, err
		}
		if record != nil || security.CertIsExpired(cert) {
			return nil, fmt.Errorf("retained final certificate is expired or revoked; a new workspace key/precertificate is required")
		}
		return enc.Wire{wire}, nil
	}
	return a.SignFinalCert(preWire, root)
}

func (a *App) restoreWorkspaceCertificates(client ndn.Client, workspace enc.Name) error {
	names, err := a.issuedWorkspaceCertNames(workspace, nil)
	if err != nil {
		return err
	}
	for _, name := range names {
		wire, err := a.resolveCertWire(name)
		if err != nil {
			return err
		}
		if err := a.retainWorkspaceCertificate(client, workspace, enc.Wire{wire}); err != nil {
			return err
		}
	}
	return nil
}
