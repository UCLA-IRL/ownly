//go:build js && wasm

package app

import (
	"errors"
	"fmt"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	"github.com/named-data/ndnd/std/types/optional"
	jsutil "github.com/named-data/ndnd/std/utils/js"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

const reasonKeyCompromise uint8 = 1

func (a *App) workspaceOwnerSigner(workspace enc.Name) (ndn.Signer, error) {
	if a == nil || a.trust == nil {
		return nil, fmt.Errorf("trust configuration is not initialized")
	}
	signer := a.trust.Suggest(workspace.Append(enc.NewKeywordComponent("OD")))
	if signer == nil {
		if a.revocations != nil {
			if _, err := a.revocations.List(workspace); err != nil {
				return nil, fmt.Errorf("owner signer unavailable because revocation storage failed: %w", err)
			}
		}
		return nil, fmt.Errorf("workspace owner key is unavailable")
	}
	identity, err := security.GetIdentityFromKeyName(signer.KeyName())
	if err != nil || !identity.Equal(workspace.Append(enc.NewKeywordComponent("owner"))) {
		return nil, fmt.Errorf("revocation signer is not the workspace owner")
	}
	return signer, nil
}

func (a *App) emitCertRevoked(certName enc.Name, rec *RevocationRecord) {
	if !a.certRevokedCb.IsUndefined() && !a.certRevokedCb.IsNull() {
		a.certRevokedCb.Invoke(certName.String(), certRevokedPayload(certName, rec))
	}
}

func validateOwnerRevocation(client ndn.Client, _ enc.Name, data ndn.Data, covered enc.Wire) error {
	if client == nil {
		return fmt.Errorf("revocation validator is not initialized")
	}
	result := make(chan error, 1)
	client.ValidateExt(ndn.ValidateExtArgs{
		Data: data, SigCovered: covered,
		UseSignatureTime: optional.Some(true),
		Callback: func(valid bool, err error) {
			if !valid && err == nil {
				err = fmt.Errorf("revocation signature validation failed")
			}
			result <- err
		},
	})
	return <-result
}

// A recognized record is never passed to the application-message decoder.
// Persistence failures must not advance a sync checkpoint.
func (a *App) handleRevocationPub(client ndn.Client, workspace enc.Name, pub ndn_sync.SvsPub) bool {
	session := a.bootSyncSession
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(pub.Content))
	if err != nil || !isRevocationCandidate(data.Name()) {
		return false
	}
	data, record, inserted, err := installRevocation(a.revocations, workspace, pub.Publisher, pub.Content,
		func(data ndn.Data, covered enc.Wire) error {
			return validateOwnerRevocation(client, workspace, data, covered)
		})
	if err != nil {
		log.Warn(a, "Revocation was not installed", "record", pub.DataName, "err", err)
		var retry retryRevocationError
		if errors.As(err, &retry) {
			a.blockBootCheckpoint(session, pub)
		}
		return true
	}
	if inserted {
		target, _ := security.CertNameFromRevocationRecordName(data.Name())
		a.emitCertRevoked(target, revocationValue(target, record))
		log.Info(a, "Stored revocation", "record", data.Name(), "certificate", target)
	}
	return true
}

func (a *App) knownRevocations(workspace enc.Name) ([]revocationListEntry, error) {
	wires, err := a.revocations.List(workspace)
	if err != nil {
		return nil, err
	}
	out := make([]revocationListEntry, 0, len(wires))
	for _, wire := range wires {
		data, record, err := security.ParseRevocation(wire)
		if err != nil {
			return nil, err
		}
		target, err := security.CertNameFromRevocationRecordName(data.Name())
		if err != nil {
			return nil, err
		}
		if !tlv.IsWkspKeyCertName(target, workspace) {
			continue
		}
		value := revocationValue(target, record)
		value.Status = "unobserved-certificate"
		certWire, err := a.resolveCertWire(target)
		if err == nil {
			cert, _, err := spec.Spec{}.ReadData(enc.NewBufferView(certWire))
			if err != nil {
				return nil, err
			}
			active, err := a.revocations.Check(cert)
			if err != nil {
				return nil, err
			}
			value.Status = "exempt-by-not-before"
			if active != nil {
				value.Status = "effective"
			}
		} else if !errors.Is(err, errCertificateNotFound) {
			return nil, err
		}
		out = append(out, revocationListEntry{Name: target, Rec: value})
	}
	return out, nil
}

func (a *App) revokeWorkspaceCertificate(certName enc.Name, reason uint8, invalidityTime uint64) (map[string]any, error) {
	session := a.bootSyncSession
	if session == nil || session.alo == nil {
		return nil, fmt.Errorf("no active workspace")
	}
	session.revocationMu.Lock()
	defer session.revocationMu.Unlock()
	workspace := session.group.Prefix(-1)
	if !tlv.IsWkspKeyCertName(certName, workspace) {
		return nil, fmt.Errorf("target is not a final member certificate in %s", workspace)
	}
	signer, err := a.workspaceOwnerSigner(workspace)
	if err != nil {
		return nil, err
	}
	certWire, err := a.resolveCertWire(certName)
	if err != nil {
		return nil, err
	}
	cert, _, err := spec.Spec{}.ReadData(enc.NewBufferView(certWire))
	if err != nil {
		return nil, err
	}
	if reason == reasonKeyCompromise && invalidityTime == 0 && cert.Signature() != nil {
		if nb, _ := cert.Signature().Validity(); nb.IsSet() {
			invalidityTime = uint64(nb.Unwrap().UnixMilli())
		}
	}
	notBefore := optional.None[time.Time]()
	if invalidityTime != 0 {
		notBefore = optional.Some(time.UnixMilli(int64(invalidityTime)))
	}
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: cert, Signer: signer, Reason: security.RevocationReason(reason), NotBefore: notBefore})
	if err != nil {
		return nil, err
	}
	data, record, err := security.ParseRevocation(wire)
	if err != nil {
		return nil, err
	}
	if existing, err := a.revocations.Get(data.Name()); err != nil {
		return nil, err
	} else if len(existing) > 0 {
		_, accepted, err := security.ParseRevocation(existing)
		if err != nil {
			return nil, err
		}
		active, err := a.revocations.Check(cert)
		if err != nil {
			return nil, err
		}
		if !sameRevocationPolicy(record, accepted) {
			return map[string]any{"record_name": data.Name().String(), "installed": false, "effective": active != nil, "published": false, "pending": false,
				"conflict": true,
				"error":    fmt.Errorf("%w: the accepted record has a different reason, cutoff, or public-key binding", security.ErrRevocationConflict).Error()}, nil
		}
		wire, record = existing, accepted
		if active == nil {
			return map[string]any{"record_name": data.Name().String(), "installed": true, "effective": false, "published": false, "pending": false,
				"error": "The immutable record exempts this certificate under its NotBefore policy."}, nil
		}
	}
	if _, err := jsutil.Await(a.securityDb.Call("queue", workspace.String(), data.Name().String(), jsutil.SliceToJsArray(wire.Join()))); err != nil {
		return nil, err
	}
	inserted, err := a.revocations.Insert(wire)
	if err != nil {
		pending := true
		if errors.Is(err, security.ErrRevocationConflict) {
			// A concurrent accepted record cannot be overwritten or retried away.
			pending, err = a.rejectConflictingPublication(data.Name(), err)
		}
		return map[string]any{"record_name": data.Name().String(), "installed": false, "effective": false, "published": false, "pending": pending,
			"conflict": errors.Is(err, security.ErrRevocationConflict), "error": err.Error()}, nil
	}
	effective, err := a.revocations.Check(cert)
	if inserted {
		value := revocationValue(certName, record)
		if err == nil && effective == nil {
			value.Status = "exempt-by-not-before"
		} else if err == nil {
			value.Status = "effective"
		}
		a.emitCertRevoked(certName, value)
	}
	result := map[string]any{"record_name": data.Name().String(), "installed": true, "effective": effective != nil, "published": false, "pending": true}
	if err != nil {
		result["error"] = err.Error()
		return result, nil
	}
	if err := a.publishStoredRevocation(session, data.Name(), wire); err != nil {
		result["error"] = err.Error()
		return result, nil
	}
	result["published"], result["pending"] = true, false
	return result, nil
}

func (a *App) rejectConflictingPublication(name enc.Name, conflict error) (bool, error) {
	_, err := jsutil.Await(a.securityDb.Call("complete", name.String()))
	if err != nil {
		return true, errors.Join(conflict, fmt.Errorf("could not retire conflicting publication work: %w", err))
	}
	log.Warn(a, "Rejected conflicting revocation publication; accepted record remains unchanged", "record", name, "err", conflict)
	return false, conflict
}

func (a *App) publishStoredRevocation(session *bootSyncSession, name enc.Name, wire enc.Wire) error {
	if a.bootSyncSession != session {
		return fmt.Errorf("workspace changed; publication remains queued")
	}
	_, state, err := session.alo.Publish(enc.Wire{wire.Join()})
	if err != nil {
		return err
	}
	if err := a.persistBootSessionState(session, state); err != nil {
		return err
	}
	_, err = jsutil.Await(a.securityDb.Call("complete", name.String()))
	return err
}

func (a *App) retryPendingRevocations(client ndn.Client, session *bootSyncSession) error {
	session.revocationMu.Lock()
	defer session.revocationMu.Unlock()
	if a.bootSyncSession != session {
		return fmt.Errorf("workspace changed; publication remains queued")
	}
	workspace := session.group.Prefix(-1)
	pending, err := jsutil.Await(a.securityDb.Call("pending", workspace.String()))
	if err != nil {
		return err
	}
	if pending.Length() == 0 {
		return nil
	}
	if _, err := a.workspaceOwnerSigner(workspace); err != nil {
		return err
	}
	var failures []error
	for i := 0; i < pending.Length(); i++ {
		wire := enc.Wire{jsutil.JsArrayToSlice(pending.Index(i))}
		data, record, inserted, err := installRevocation(a.revocations, workspace, enc.Name{enc.NewKeywordComponent("owner")}, wire,
			func(data ndn.Data, covered enc.Wire) error {
				return validateOwnerRevocation(client, workspace, data, covered)
			})
		if err != nil {
			if data != nil && errors.Is(err, security.ErrRevocationConflict) {
				_, err = a.rejectConflictingPublication(data.Name(), err)
			}
			failures = append(failures, err)
			continue
		}
		if inserted {
			target, _ := security.CertNameFromRevocationRecordName(data.Name())
			a.emitCertRevoked(target, revocationValue(target, record))
		}
		if err := a.publishStoredRevocation(session, data.Name(), wire); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
