//go:build js && wasm

package app

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security"
)

// ConsumeState lacks signer information. Keep each exact segment paired with
// its validation result, including on local hits and historical reads.
func signedSegment(client ndn.Client, name enc.Name, hints []enc.Name) (ndn.Data, string, error) {
	var expiry ndn.CertExpiredCallback
	if history, ok := client.(*historyExpiryClient); ok {
		expiry = history.onCertExpired
	}
	result := make(chan ndn.ExpressCallbackArgs, 1)
	for store := client.Store(); ; store = nil {
		client.ExpressR(ndn.ExpressRArgs{
			Name: name, Config: &ndn.InterestConfig{ForwardingHint: hints},
			Retries: 3, TryStore: store,
			Callback: func(a ndn.ExpressCallbackArgs) { result <- a },
		})
		a := <-result
		if a.Result != ndn.InterestResultData || a.Data == nil || !a.Data.Name().Equal(name) {
			if a.IsLocal && store != nil {
				continue
			}
			return nil, "", fmt.Errorf("cannot fetch %s: %v", name, a.Result)
		}
		validated := make(chan error, 1)
		client.ValidateExt(ndn.ValidateExtArgs{
			Data: a.Data, RawData: a.RawData, SigCovered: a.SigCovered, OnCertExpired: expiry,
			Callback: func(ok bool, err error) {
				if !ok && err == nil {
					err = ndn.ErrSecurity
				}
				validated <- err
			},
		})
		if err := <-validated; err != nil {
			if a.IsLocal && store != nil {
				continue
			}
			return nil, "", fmt.Errorf("cannot validate %s: %w", name, err)
		}
		if a.Data.Signature() == nil {
			return nil, "", ndn.ErrSecurity
		}
		key, err := security.KeyNameFromLocator(a.Data.Signature().KeyName())
		if err != nil {
			return nil, "", err
		}
		identity, err := security.GetIdentityFromKeyName(key)
		if err != nil || len(identity) == 0 {
			return nil, "", ndn.ErrSecurity
		}
		return a.Data, identity.String(), nil
	}
}

// A rewrap only needs the signed header in segment zero. For complete reads,
// bound in-flight requests and never allocate based on an unchecked final ID.
func signedObject(client ndn.Client, name enc.Name, hints []enc.Name, header bool) (enc.Wire, string, error) {
	if len(name) == 0 || !name.At(-1).IsVersion() {
		return nil, "", ndn.ErrProtocol
	}
	name = name[:len(name):len(name)] // parallel appends must not share capacity
	first, signer, err := signedSegment(client, name.Append(enc.NewSegmentComponent(0)), hints)
	if err != nil {
		return nil, "", err
	}
	last, ok := first.FinalBlockID().Get()
	if !ok || !last.Equal(enc.NewSegmentComponent(last.NumberVal())) || last.NumberVal() >= 1e8 {
		return nil, "", ndn.ErrProtocol
	}
	parts := enc.Wire{first.Content().Join()}
	if header || last.NumberVal() == 0 {
		return parts, signer, nil
	}
	type segment struct {
		index   uint64
		content []byte
		err     error
	}
	const window = 8
	results := make(chan segment, window)
	for next, done := uint64(1), uint64(0); done < last.NumberVal(); done++ {
		for next <= last.NumberVal() && next <= done+window {
			parts = append(parts, nil)
			go func(i uint64) {
				packet, id, err := signedSegment(client, name.Append(enc.NewSegmentComponent(i)), hints)
				if err == nil {
					end, ok := packet.FinalBlockID().Get()
					if !ok || !end.Equal(last) || id != signer {
						err = fmt.Errorf("%w: inconsistent segments of %s", ndn.ErrSecurity, name)
					}
				}
				s := segment{index: i, err: err}
				if err == nil {
					s.content = packet.Content().Join()
				}
				results <- s
			}(next)
			next++
		}
		s := <-results
		if s.err != nil {
			return nil, "", s.err
		}
		parts[s.index] = s.content
	}
	return parts, signer, nil
}
