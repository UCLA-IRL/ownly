//go:build js && wasm

package app

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/UCLA-IRL/ownly/ndn/app/tlv"
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/ndn/mgmt_2022"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/types/optional"
)

const LegacySessionID = "legacy"
const dskResponseFreshness = 60 * time.Second

func (a *App) installEncryptKey(sessionID string, key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	a.aes = block
	a.sessionId = sessionID

	ring := []SessionCipher{{SessionId: sessionID, AES: block}}
	for _, e := range a.keyRing {
		if e.SessionId == sessionID {
			continue
		}
		ring = append(ring, e)
	}
	a.keyRing = ring
	return nil
}

func (a *App) cipherForSession(sessionID string) cipher.Block {
	if a.sessionId == sessionID && a.aes != nil {
		return a.aes
	}
	for _, e := range a.keyRing {
		if e.SessionId == sessionID {
			return e.AES
		}
	}
	return nil
}

func (a *App) processDskRequest(client ndn.Client, group enc.Name, pub []byte) (enc.Name, enc.Wire) {
	if len(a.dsk) != 32 || len(pub) != 32 {
		// We are not capable of answering DSK requests
		return nil, nil
	}

	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Error(a, "Failed to generate DSK response key", "err", err)
		return nil, nil
	}
	sym, err := x25519HkdfSha256(pub, sk.Bytes())
	if err != nil {
		log.Error(a, "Failed to compute DSK response sym key", "err", err)
		return nil, nil
	}

	cipher, err := aes.NewCipher(sym)
	if err != nil {
		log.Error(a, "Failed to create AES cipher", "err", err)
		return nil, nil
	}

	// Encrypt the DSK, should be multiple of block size
	ciphertext := make([]byte, len(a.dsk))
	for i := 0; i < len(a.dsk); i += cipher.BlockSize() {
		cipher.Encrypt(ciphertext[i:], a.dsk[i:])
	}

	dskRes := &tlv.DSKResponse{
		X25519Peer: sk.PublicKey().Bytes(),
		Ciphertext: ciphertext,
	}

	// Create Data packet under the group
	name := group.
		Append(enc.NewKeywordComponent("DSK")).
		Append(enc.NewGenericBytesComponent(pub)).
		WithVersion(enc.VersionUnixMicro)

	signer := client.SuggestSigner(name)
	if signer == nil {
		log.Error(a, "Failed to suggest signer for DSK response", "name", name)
		return nil, nil
	}

	data, err := spec.Spec{}.MakeData(name, &ndn.DataConfig{
		Freshness: optional.Some(dskResponseFreshness),
	}, dskRes.Encode(), signer)
	if err != nil {
		log.Error(a, "Failed to create DSK response", "err", err)
		return nil, nil
	}
	log.Info(a, "Created DSK response", "name", name)

	return name, data.Wire
}

func serveDskResponse(ctx context.Context, engine ndn.Engine, name enc.Name, wire enc.Wire) {
	prefix := name.Prefix(-1)
	expires := time.Now().Add(dskResponseFreshness)
	if ctx.Err() != nil {
		return
	}
	if err := engine.AttachHandler(prefix, func(args ndn.InterestHandlerArgs) {
		if ctx.Err() == nil && time.Now().Before(expires) &&
			(args.Interest.Name().Equal(name) || (args.Interest.CanBePrefix() && args.Interest.Name().Equal(prefix))) {
			_ = args.Reply(wire)
		}
	}); err != nil {
		// A repeated request can already have an active response for this exchange.
		log.Debug(nil, "DSK response handler not attached", "name", prefix, "err", err)
		return
	}
	defer engine.DetachHandler(prefix)

	origin := optional.Some(uint64(mgmt_2022.RouteOriginClient))
	// A registration can take effect even if its reply is lost.
	defer engine.ExecMgmtCmd("rib", "unregister", &mgmt_2022.ControlArgs{Name: prefix, Origin: origin})
	if _, err := engine.ExecMgmtCmd("rib", "register", &mgmt_2022.ControlArgs{
		Name: prefix, Origin: origin, ExpirationPeriod: optional.Some(uint64(dskResponseFreshness.Milliseconds())),
	}); err != nil {
		log.Warn(nil, "Failed to register DSK response route", "name", prefix, "err", err)
		return
	}
	log.Info(nil, "Registered DSK response route", "name", prefix)

	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (a *App) fetchDsk(client ndn.Client, wksp enc.Name, priv []byte) ([]byte, error) {
	sk, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	name := wksp.
		Append(enc.NewGenericComponent("root")).
		Append(enc.NewKeywordComponent("DSK")).
		Append(enc.NewGenericBytesComponent(sk.PublicKey().Bytes()))
	log.Info(a, "Expressing DSK request", "name", name)

	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ch := make(chan ndn.ExpressCallbackArgs, 1)
	var args ndn.ExpressCallbackArgs
	for {
		config := &ndn.InterestConfig{
			CanBePrefix: true,
			MustBeFresh: true,
			Lifetime:    optional.Some(2 * time.Second),
		}
		client.ExpressR(ndn.ExpressRArgs{
			Name: name, Config: config,
			Callback: func(args ndn.ExpressCallbackArgs) { ch <- args },
		})
		select {
		case args = <-ch:
		case <-deadline.C:
			return nil, fmt.Errorf("%s", ndn.InterestResultTimeout)
		}
		if args.Error != nil || (args.Result != ndn.InterestResultNack && args.Result != ndn.InterestResultTimeout) {
			break
		}
		// The peer may still be preparing and announcing the response.
		select {
		case <-time.After(time.Second):
		case <-deadline.C:
			return nil, fmt.Errorf("%s", args.Result)
		}
	}

	if args.Error != nil {
		return nil, args.Error
	}
	if args.Result != ndn.InterestResultData {
		return nil, fmt.Errorf("%s", args.Result)
	}
	if args.Data == nil {
		return nil, ndn.ErrProtocol
	}
	dataName := args.Data.Name()
	if len(dataName) != len(name)+1 || !dataName.At(-1).IsVersion() || !dataName.Prefix(-1).Equal(name) {
		return nil, ndn.ErrProtocol
	}
	validated := make(chan error, 1)
	client.ValidateExt(ndn.ValidateExtArgs{
		Data: args.Data, RawData: args.RawData, SigCovered: args.SigCovered,
		Callback: func(ok bool, err error) {
			if !ok && err == nil {
				err = ndn.ErrSecurity
			}
			validated <- err
		},
	})
	select {
	case err := <-validated:
		if err != nil {
			return nil, fmt.Errorf("failed to validate DSK response: %w", err)
		}
	case <-deadline.C:
		return nil, fmt.Errorf("timed out validating DSK response")
	}

	dskRes, err := tlv.ParseDSKResponse(enc.NewWireView(args.Data.Content()), false)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DSK response: %w", err)
	}
	if len(dskRes.Ciphertext) != 32 {
		return nil, ndn.ErrProtocol
	}

	sym, err := x25519HkdfSha256(dskRes.X25519Peer, priv)
	if err != nil {
		return nil, fmt.Errorf("failed to compute DSK response sym key: %w", err)
	}

	cipher, err := aes.NewCipher(sym)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	// Decrypt the DSK, should be multiple of block size
	dsk := make([]byte, len(dskRes.Ciphertext))
	for i := 0; i < len(dskRes.Ciphertext); i += cipher.BlockSize() {
		cipher.Decrypt(dsk[i:], dskRes.Ciphertext[i:])
	}

	return dsk, nil
}

func (a *App) encryptPub(pub *tlv.Message, _ uint64) (*tlv.Message, error) {
	if a.aes == nil {
		return nil, fmt.Errorf("AES key not set")
	}

	// Root, project groups and history compression share the session key.
	// Generate a fresh GCM nonce independently of the local Sync counter.
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ciphertext, err := aeadSeal(a.aes, iv, pub.Encode().Join())
	if err != nil {
		return nil, err
	}

	return &tlv.Message{
		AeadBlock: &tlv.AeadBlock{
			SessionID:  a.sessionId,
			IV:         iv,
			Ciphertext: ciphertext,
		},
	}, nil
}

func (a *App) decryptPub(pub *tlv.Message) (*tlv.Message, error) {
	if pub.AeadBlock == nil {
		return pub, nil
	}

	aes := a.cipherForSession(pub.AeadBlock.SessionID)
	if aes == nil {
		return nil, fmt.Errorf("no cipher for session ID %s", pub.AeadBlock.SessionID)
	}

	iv := pub.AeadBlock.IV
	ct := pub.AeadBlock.Ciphertext
	plaintext, err := aeadOpen(aes, iv, ct)
	if err != nil {
		return nil, err
	}

	return tlv.ParseMessage(enc.NewBufferView(plaintext), true)
}
