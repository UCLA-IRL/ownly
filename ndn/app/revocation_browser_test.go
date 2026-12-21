//go:build js && wasm

package app

import (
	"fmt"
	"strings"
	"syscall/js"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	"github.com/named-data/ndnd/std/types/optional"
	jsutil "github.com/named-data/ndnd/std/utils/js"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

type browserTestEngine struct{ ndn.Engine }

func (browserTestEngine) Post(callback func()) { go callback() }

func browserTestApp(t *testing.T) (workspaceCertFixture, *App, ndn.Client, js.Value) {
	t.Helper()
	factory := js.Global().Get("__newRevocationTestStore")
	if factory.Type() != js.TypeFunction {
		t.Skip("requires the browser security test host")
	}
	f := newWorkspaceCertFixture(t, time.Now().Add(time.Hour))
	api := factory.Invoke(t.Name())
	store, err := security.NewJsRevocationStore(api)
	if err != nil {
		t.Fatal(err)
	}
	f.trust.SetRevocationStore(store)
	a := &App{store: f.keychain.Store(), keychain: f.keychain, trust: f.trust, revocations: store, securityDb: api}
	client := object.NewClient(browserTestEngine{}, a.store, a.trust)
	return f, a, client, api
}

func TestReloadStoreWrite(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	api := js.Global().Get("__newRevocationTestStore").Invoke("browser-reload")
	store, err := security.NewJsRevocationStore(api)
	if err != nil {
		t.Fatal(err)
	}
	a.securityDb, a.revocations = api, store
	f.trust.SetRevocationStore(store)
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	a.handleRevocationPub(client, f.workspace, ndn_sync.SvsPub{Publisher: enc.Name{enc.NewKeywordComponent("owner")}, Content: wire})
	if err := a.retainWorkspaceCertificate(client, f.workspace, f.wire); err != nil {
		t.Fatal(err)
	}
	context := js.Global().Get("__newBootCheckpointStore").Invoke("reload-context")
	anchor, err := a.store.Get(f.anchor.Name(), false)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := spec.Spec{}.MakeData(f.workspace.Append(enc.NewGenericComponent("root")).Append(issuedCertTestName(t, "/ndn/bob")...).Append(enc.NewTimestampComponent(123), enc.NewSequenceNumComponent(1), enc.NewVersionComponent(1), enc.NewSegmentComponent(0)), &ndn.DataConfig{}, nil, f.member)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string][]byte{"anchor": anchor, "packet": packet.Wire.Join()} {
		if _, err := jsutil.Await(context.Call("persist", name, jsutil.SliceToJsArray(value))); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReloadStoreRead(t *testing.T) {
	api := js.Global().Get("__newRevocationTestStore").Invoke("browser-reload")
	store, err := security.NewJsRevocationStore(api)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.List(nil)
	if err != nil || len(rows) != 1 {
		t.Fatalf("records did not survive page reload: %v", err)
	}
	data, _, err := security.ParseRevocation(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	target, err := security.CertNameFromRevocationRecordName(data.Name())
	if err != nil {
		t.Fatal(err)
	}
	certValue, err := jsutil.Await(api.Call("get_cert", target.String()))
	if err != nil {
		t.Fatal(err)
	}
	certWire := jsutil.JsArrayToSlice(certValue)
	context := js.Global().Get("__newBootCheckpointStore").Invoke("reload-context")
	anchorValue, err := jsutil.Await(context.Call("load", "anchor"))
	if err != nil {
		t.Fatal(err)
	}
	anchorWire := jsutil.JsArrayToSlice(anchorValue)
	anchor, _, err := spec.Spec{}.ReadData(enc.NewBufferView(anchorWire))
	if err != nil {
		t.Fatal(err)
	}
	kc := keychain.NewKeyChainMem(storage.NewMemoryStore())
	if err := kc.InsertCert(anchorWire); err != nil {
		t.Fatal(err)
	}
	if err := kc.Store().Put(target, certWire); err != nil {
		t.Fatal(err)
	}
	schema, err := trust_schema.NewLvsSchema(SchemaBytes)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := security.NewTrustConfig(kc, schema, []enc.Name{anchor.Name()})
	if err != nil {
		t.Fatal(err)
	}
	packetValue, err := jsutil.Await(context.Call("load", "packet"))
	if err != nil {
		t.Fatal(err)
	}
	packet, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(jsutil.JsArrayToSlice(packetValue)))
	if err != nil {
		t.Fatal(err)
	}
	client := object.NewClient(browserTestEngine{}, kc.Store(), trust)
	if err := validateOwnerRevocation(client, target, packet, covered); err != nil {
		t.Fatalf("unrevoked fixture did not validate: %v", err)
	}
	trust.SetRevocationStore(store)
	if err := validateOwnerRevocation(client, target, packet, covered); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatal("reconstructed trust configuration accepted a revoked signer after page reload")
	}
}

func browserBootSession(t *testing.T, a *App, client ndn.Client, workspace enc.Name) {
	t.Helper()
	group := workspace.Append(enc.NewKeywordComponent("boot"))
	alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{
		Name: enc.Name{enc.NewKeywordComponent("owner")},
		Svs:  ndn_sync.SvSyncOpts{Client: client, GroupPrefix: group, BootTime: 123},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.bootSyncSession, err = newBootSession(client, group, alo, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.bootSyncSession.owner = true
	persist := js.FuncOf(func(js.Value, []js.Value) any { return js.Global().Get("Promise").Call("resolve", nil) })
	t.Cleanup(persist.Release)
	a.bootStatePersist = persist.Value
}

func TestBrowserRevocationBeforeCertificate(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	if err := a.store.Remove(f.cert.Name()); err != nil {
		t.Fatal(err)
	}
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	pub := ndn_sync.SvsPub{Publisher: enc.Name{enc.NewKeywordComponent("owner")}, Content: wire}
	if !a.handleRevocationPub(client, f.workspace, pub) {
		t.Fatal("record not recognized")
	}
	rows, err := a.knownRevocations(f.workspace)
	if err != nil || len(rows) != 1 || rows[0].Rec.Status != "unobserved-certificate" {
		t.Fatalf("target-independent list: %v, %v", rows, err)
	}
	if err := a.retainWorkspaceCertificate(client, f.workspace, f.wire); err != nil {
		t.Fatal(err)
	}
	rows, err = a.knownRevocations(f.workspace)
	if err != nil || len(rows) != 1 || rows[0].Rec.Status != "effective" {
		t.Fatalf("late target: %v, %v", rows, err)
	}
	active, err := a.store.Get(f.cert.Name(), false)
	if err != nil || len(active) != 0 {
		t.Fatal("revoked certificate was reactivated")
	}
	api.Call("close")
	reopenedApi := js.Global().Get("__newRevocationTestStore").Invoke(t.Name())
	reopened, err := security.NewJsRevocationStore(reopenedApi)
	if err != nil {
		t.Fatal(err)
	}
	record, err := reopened.Check(f.cert)
	if err != nil || record == nil {
		t.Fatalf("revocation lost on reopen: %v", err)
	}
}

func TestBrowserRejectsUnauthorizedRevocation(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	for _, who := range []ndn.Signer{f.member, f.owner} {
		wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: who})
		if err != nil {
			t.Fatal(err)
		}
		if who == f.owner {
			raw := append([]byte(nil), wire.Join()...)
			raw[len(raw)-1] ^= 1
			wire = enc.Wire{raw}
		}
		a.handleRevocationPub(client, f.workspace, ndn_sync.SvsPub{Publisher: enc.Name{enc.NewKeywordComponent("owner")}, Content: wire})
	}
	rows, err := a.revocations.List(nil)
	if err != nil || len(rows) != 0 {
		t.Fatalf("rejected records entered persistent storage: %d, %v", len(rows), err)
	}
}

func TestBrowserRevocationTimestampSurvivesCallbackAndList(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	cutoff := time.Now().Truncate(time.Millisecond)
	wire, err := security.RevokeCert(security.RevokeCertArgs{
		Cert: f.cert, Signer: f.owner, NotBefore: optional.Some(cutoff),
	})
	if err != nil {
		t.Fatal(err)
	}
	events := 0
	var notified float64
	callback := js.FuncOf(func(_ js.Value, args []js.Value) any {
		events++
		notified = args[1].Get("invalidity_time").Float()
		return nil
	})
	defer callback.Release()
	a.certRevokedCb = callback.Value
	pub := ndn_sync.SvsPub{Publisher: enc.Name{enc.NewKeywordComponent("owner")}, Content: wire}
	if !a.handleRevocationPub(client, f.workspace, pub) || events != 1 || notified != float64(cutoff.UnixMilli()) {
		t.Fatalf("notification truncated the Unix-millisecond cutoff: events=%d cutoff=%v", events, notified)
	}
	rows, err := jsutil.Await(a.JsApi().Call("list_revocations", f.workspace.String()))
	if err != nil || rows.Length() != 1 || rows.Index(0).Get("invalidity_time").Float() != float64(cutoff.UnixMilli()) {
		t.Fatalf("record list truncated the Unix-millisecond cutoff: %v, %v", rows, err)
	}
	a.handleRevocationPub(client, f.workspace, pub)
	if events != 1 {
		t.Fatal("identical record replay emitted another notification")
	}
}

func TestBrowserCertificateHashMismatchFailsClosed(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	if err := a.store.Remove(f.cert.Name()); err != nil {
		t.Fatal(err)
	}
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	data, record, err := security.ParseRevocation(wire)
	if err != nil {
		t.Fatal(err)
	}
	record.PublicKeyHash[0] ^= 1
	signed, err := spec.Spec{}.MakeData(data.Name(), &ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeKey)}, record.Encode(), f.owner)
	if err != nil {
		t.Fatal(err)
	}
	a.handleRevocationPub(client, f.workspace, ndn_sync.SvsPub{Publisher: enc.Name{enc.NewKeywordComponent("owner")}, Content: signed.Wire})
	if rows, err := a.revocations.List(nil); err != nil || len(rows) != 1 {
		t.Fatalf("authenticated record must be retained before its certificate: %v", err)
	}
	if err := a.retainWorkspaceCertificate(client, f.workspace, f.wire); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("late certificate hash mismatch was not surfaced: %v", err)
	}
	if active, err := a.store.Get(f.cert.Name(), false); err != nil || len(active) != 0 {
		t.Fatalf("mismatching certificate became active: %v", err)
	}
}

type browserIssuedCertificateChainClient struct {
	ndn.Client
	target enc.Name
	called bool
}

func (c *browserIssuedCertificateChainClient) ValidateExt(args ndn.ValidateExtArgs) {
	if args.Data.Name().Equal(c.target) {
		c.called = args.UseSignatureTime.GetOr(false) && !args.IgnoreValidity.GetOr(true)
		args.Callback(false, fmt.Errorf("injected historical certificate-chain validation failure"))
		return
	}
	c.Client.ValidateExt(args)
}

func TestBrowserIssuedCertificateSignatureTimeEligibility(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	if err := a.store.Remove(f.cert.Name()); err != nil {
		t.Fatal(err)
	}
	_, end := f.anchor.Signature().Validity()
	wire := issuedCertificateAt(t, f, end.Unwrap().Add(time.Millisecond))
	if err := a.retainWorkspaceCertificate(client, f.workspace, wire); err == nil || !strings.Contains(err.Error(), "anchor's validity") {
		t.Fatalf("out-of-period final certificate was authenticated: %v", err)
	}
	if names, err := a.issuedWorkspaceCertNames(f.workspace, issuedCertTestName(t, "/ndn/bob")); err != nil || len(names) != 0 {
		t.Fatalf("out-of-period final certificate entered authenticated evidence: %d %v", len(names), err)
	}
	if active, err := a.store.Get(f.cert.Name(), false); err != nil || len(active) != 0 {
		t.Fatalf("out-of-period final certificate entered the active store: %v", err)
	}
	expiredName := f.cert.Name().Prefix(-1).Append(enc.NewVersionComponent(f.cert.Name().At(-1).NumberVal() + 1))
	expired, err := spec.Spec{}.MakeData(expiredName, &ndn.DataConfig{
		ContentType:  optional.Some(ndn.ContentTypeKey),
		SigNotBefore: optional.Some(time.Now().Add(-24 * time.Hour)), SigNotAfter: optional.Some(time.Now().Add(-time.Hour)),
		SigTime: optional.Some(time.Duration(time.Now().Add(-2*time.Hour).UnixMilli()) * time.Millisecond),
	}, f.cert.Content(), signer.WithKeyLocator(f.root, f.anchor.Name()))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.retainWorkspaceCertificate(client, f.workspace, expired.Wire); err != nil {
		t.Fatal(err)
	}
	retained, err := a.resolveCertWire(expiredName)
	if err != nil || !bytesEq(retained, expired.Wire.Join()) {
		t.Fatalf("in-period expired evidence was not retained exactly: %v", err)
	}
	if active, err := a.store.Get(expiredName, false); err != nil || len(active) != 0 {
		t.Fatalf("expired evidence became an active certificate: %v", err)
	}
	chainClient := &browserIssuedCertificateChainClient{Client: client, target: f.cert.Name()}
	if err := a.retainWorkspaceCertificate(chainClient, f.workspace, f.wire); err == nil || !chainClient.called {
		t.Fatalf("active eligibility did not enforce full signature-time chain validation: %v", err)
	}
	retained, err = a.resolveCertWire(f.cert.Name())
	if err != nil || !bytesEq(retained, f.wire.Join()) {
		t.Fatalf("chain eligibility failure discarded authenticated evidence: %v", err)
	}
	if active, err := a.store.Get(f.cert.Name(), false); err != nil || len(active) != 0 {
		t.Fatalf("chain validation failure activated the final certificate: %v", err)
	}
}

func TestBrowserIssuedCertificateRejectsMalformedRootTimeAndRetainsExpiredHistory(t *testing.T) {
	t.Run("malformed_root", func(t *testing.T) {
		f, a, client, _ := browserTestApp(t)
		_, end := f.anchor.Signature().Validity()
		_, wire := issuedAnchorAt(t, f, end.Unwrap().Add(time.Millisecond))
		if err := a.store.Put(f.anchor.Name(), wire.Join()); err != nil {
			t.Fatal(err)
		}
		if err := a.store.Remove(f.cert.Name()); err != nil {
			t.Fatal(err)
		}
		if err := a.retainWorkspaceCertificate(client, f.workspace, f.wire); err == nil {
			t.Fatal("retained final certificate authenticated under an invalid root timestamp")
		}
		if names, err := a.issuedWorkspaceCertNames(f.workspace, nil); err != nil || len(names) != 0 {
			t.Fatalf("malformed-root issuance entered retained catalog: %v, %v", names, err)
		}
		if active, err := a.store.Get(f.cert.Name(), false); err != nil || len(active) != 0 {
			t.Fatalf("malformed-root issuance entered active certificates: %v", err)
		}
	})
	t.Run("expired_history", func(t *testing.T) {
		f, a, client, _ := browserTestApp(t)
		start := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
		end := time.Now().Add(-time.Hour).Truncate(time.Second)
		packet, err := spec.Spec{}.MakeData(f.anchor.Name(), &ndn.DataConfig{
			ContentType: optional.Some(ndn.ContentTypeKey), SigNotBefore: optional.Some(start), SigNotAfter: optional.Some(end),
			SigTime: optional.Some(time.Duration(start.UnixMilli()) * time.Millisecond),
		}, f.anchor.Content(), f.root)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.store.Put(f.anchor.Name(), packet.Wire.Join()); err != nil {
			t.Fatal(err)
		}
		if anchor, err := a.workspaceCertificateAnchor(client, f.anchor.Name()); err != nil || !security.CertIsExpired(anchor) {
			t.Fatalf("signature-time anchor resolution discarded expired historical evidence: %v", err)
		}
		packet, err = spec.Spec{}.MakeData(f.cert.Name(), &ndn.DataConfig{
			ContentType: optional.Some(ndn.ContentTypeKey), SigNotBefore: optional.Some(start), SigNotAfter: optional.Some(end),
			SigTime: optional.Some(time.Duration(end.Add(-time.Hour).UnixMilli()) * time.Millisecond),
		}, f.cert.Content(), signer.WithKeyLocator(f.root, f.anchor.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.store.Remove(f.cert.Name()); err != nil {
			t.Fatal(err)
		}
		if err := a.retainWorkspaceCertificate(client, f.workspace, packet.Wire); err != nil {
			t.Fatal(err)
		}
		if retained, err := a.resolveCertWire(f.cert.Name()); err != nil || !bytesEq(retained, packet.Wire.Join()) {
			t.Fatalf("in-period expired root/member history was not retained exactly: %v", err)
		}
		if active, err := a.store.Get(f.cert.Name(), false); err != nil || len(active) != 0 {
			t.Fatalf("expired historical certificate was made active: %v", err)
		}
	})
}

type browserSubscriptionAlo struct {
	*ndn_sync.SvsALO
	receive func(ndn_sync.SvsPub)
}

func (s *browserSubscriptionAlo) SubscribePublisher(_ enc.Name, callback func(ndn_sync.SvsPub)) error {
	s.receive = callback
	return nil
}

func TestBrowserWorkspaceRetryDrainsOnceAndPersistsCheckpointWhileIdle(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit_retry_%v", explicit), func(t *testing.T) {
			f, a, client, _ := browserTestApp(t)
			peer := issuedCertTestName(t, "/ndn/bob")
			owner := enc.Name{enc.NewKeywordComponent("owner")}
			alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{
				Name: owner, Svs: ndn_sync.SvSyncOpts{Client: client, GroupPrefix: f.workspace.Append(enc.NewGenericComponent("root")), BootTime: 100},
			})
			if err != nil {
				t.Fatal(err)
			}
			transport := &browserSubscriptionAlo{SvsALO: alo}
			db := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name())
			group := f.workspace.String()
			failedWrites := 0
			persist := jsutil.AsyncFunc(func(_ js.Value, args []js.Value) (any, error) {
				_, err := jsutil.Await(db.Call("persist", group, args[0]))
				if err != nil {
					failedWrites++
				}
				return nil, err
			})
			defer persist.Release()
			svs, err := a.SvsAloJs(client, transport, f.workspace, persist.Value, nil)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			callback := js.FuncOf(func(_ js.Value, args []js.Value) any {
				calls += args[0].Length()
				return js.Global().Get("Promise").Call("resolve", nil)
			})
			defer callback.Release()
			defer func() {
				if _, err := jsutil.Await(svs.Call("stop")); err != nil {
					t.Error(err)
				}
			}()
			if _, err := jsutil.Await(svs.Call("subscribe", js.ValueOf(map[string]any{"on_yjs_delta": callback}))); err != nil {
				t.Fatal(err)
			}
			if err := a.installEncryptKey("recovered", make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
			a.ivb = f.workspace.Hash()
			message, err := a.encryptPub(&tlv.Message{YjsDelta: &tlv.YjsDelta{UUID: "document", Binary: []byte{1}}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			a.aes, a.keyRing = nil, nil
			pub := ndn_sync.SvsPub{Publisher: peer, BootTime: 10, SeqNum: 1, Content: message.Encode(), State: checkpointTransport(t, owner, peer)}
			transport.receive(pub)
			if calls != 0 {
				t.Fatal("missing-key ciphertext reached the application")
			}
			undo := db.Call("fail_writes", group)
			defer undo.Invoke()
			if err := a.installEncryptKey("recovered", make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
			if explicit {
				if _, err := jsutil.Await(svs.Call("retry_pending_decrypts")); err != nil {
					t.Fatal(err)
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for (calls == 0 || failedWrites == 0) && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
			if calls != 1 {
				t.Fatalf("recovered publication was not applied exactly once: %d", calls)
			}
			if failedWrites == 0 {
				t.Fatal("real checkpoint transaction rejection was not observed")
			}
			if saved, err := jsutil.Await(db.Call("load", group)); err != nil || !saved.IsUndefined() {
				t.Fatalf("checkpoint write abort did not leave durable state unchanged: %v", err)
			}
			undo.Invoke()
			deadline = time.Now().Add(5 * time.Second)
			var saved js.Value
			for time.Now().Before(deadline) {
				saved, err = jsutil.Await(db.Call("load", group))
				if err != nil {
					t.Fatal(err)
				}
				if !saved.IsUndefined() {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if saved.IsUndefined() || checkpointSequence(t, enc.Wire{jsutil.JsArrayToSlice(saved)}, peer, 10) != 1 {
				t.Fatal("idle retry did not persist the recovered applied frontier")
			}
			time.Sleep(2100 * time.Millisecond)
			if calls != 1 {
				t.Fatalf("successful decrypt remained in failed-application retries: %d deliveries", calls)
			}
		})
	}
}

func TestBrowserUnobservedRevocationDoesNotSubstituteCertificateVersion(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	name := f.cert.Name().Prefix(-1).Append(enc.NewVersionComponent(f.cert.Name().At(-1).NumberVal() + 1))
	notBefore, notAfter := f.cert.Signature().Validity()
	packet, err := spec.Spec{}.MakeData(name, &ndn.DataConfig{
		ContentType: optional.Some(ndn.ContentTypeKey), SigNotBefore: notBefore, SigNotAfter: notAfter,
	}, f.cert.Content(), signer.WithKeyLocator(f.root, f.anchor.Name()))
	if err != nil {
		t.Fatal(err)
	}
	target, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: target, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	a.handleRevocationPub(client, f.workspace, ndn_sync.SvsPub{Publisher: enc.Name{enc.NewKeywordComponent("owner")}, Content: wire})
	entries, err := a.knownRevocations(f.workspace)
	if err != nil || len(entries) != 1 || entries[0].Rec.Status != "unobserved-certificate" || !entries[0].Name.Equal(name) {
		t.Fatalf("another cached version prevented target-independent enumeration: %v, %v", entries, err)
	}
	if record, err := a.revocations.Check(f.cert); err != nil || record != nil {
		t.Fatalf("record for another version affected the observed certificate: %v", err)
	}
	if err := a.store.Put(name, f.wire.Join()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.knownRevocations(f.workspace); err == nil {
		t.Fatal("exact-key certificate corruption was hidden as an unobserved target")
	}
}

func TestBrowserLocalPublicationDoesNotNeedSelfEcho(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	events := 0
	callback := js.FuncOf(func(js.Value, []js.Value) any { events++; return nil })
	defer callback.Release()
	a.certRevokedCb = callback.Value
	for range 2 {
		result, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
		if err != nil || result["installed"] != true || result["published"] != true {
			t.Fatalf("publication: %v, %v", result, err)
		}
	}
	if events != 1 {
		t.Fatalf("replay emitted duplicate installation event: %d", events)
	}
	record, err := a.revocations.Check(f.cert)
	if err != nil || record == nil {
		t.Fatalf("local publication did not install: %v", err)
	}
	pending, err := jsutil.Await(api.Call("pending", f.workspace.String()))
	if err != nil || pending.Length() != 0 {
		t.Fatal("successful publication was left in outbox")
	}
}

func TestBrowserPublicationFailureRetainsOriginalWire(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	fail := js.FuncOf(func(js.Value, []js.Value) any {
		return js.Global().Get("Promise").Call("reject", "injected checkpoint failure")
	})
	defer fail.Release()
	success := a.bootStatePersist
	a.bootStatePersist = fail.Value
	result, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
	if err != nil || result["installed"] != true || result["pending"] != true || result["published"] != false {
		t.Fatalf("partial result: %v, %v", result, err)
	}
	pending, err := jsutil.Await(api.Call("pending", f.workspace.String()))
	if err != nil || pending.Length() != 1 {
		t.Fatalf("retry not durable: %v", err)
	}
	original := jsutil.JsArrayToSlice(pending.Index(0))
	a.bootStatePersist = success
	if err := a.retryPendingRevocations(client, a.bootSyncSession); err != nil {
		t.Fatal(err)
	}
	rows, err := a.revocations.List(nil)
	if err != nil || len(rows) != 1 || !bytesEq(rows[0].Join(), original) {
		t.Fatal("retry rebuilt or lost the signed record")
	}
}

func TestBrowserPacketCommitFailureRetainsRevocation(t *testing.T) {
	f, a, _, api := browserTestApp(t)
	packetApi := js.Global().Get("__newPacketStore").Invoke(t.Name())
	for _, name := range []enc.Name{f.anchor.Name(), f.owner.KeyLocator()} {
		wire, err := a.store.Get(name, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jsutil.Await(packetApi.Call("put", jsutil.SliceToJsArray(name.BytesInner()), jsutil.SliceToJsArray(wire), 0)); err != nil {
			t.Fatal(err)
		}
	}
	packets := storage.NewJsStore(packetApi)
	client := object.NewClient(browserTestEngine{}, packets, a.trust)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	undo := js.Global().Get("__failPacketWrites").Invoke(packetApi)
	result, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
	if err != nil || result["installed"] != true || result["pending"] != true || result["published"] != false {
		t.Fatalf("commit failure: %v %v", result, err)
	}
	if a.bootSyncSession.alo.SeqNo() != 0 {
		t.Fatal("failed object commit advanced the producer sequence")
	}
	wire, err := packets.Get(a.bootSyncSession.alo.DataPrefix(), true)
	if err != nil || len(wire) != 0 {
		t.Fatalf("uncommitted packet escaped into storage/cache: %v", err)
	}
	undo.Invoke()
	if err := a.retryPendingRevocations(client, a.bootSyncSession); err != nil {
		t.Fatal(err)
	}
	if a.bootSyncSession.alo.SeqNo() != 1 {
		t.Fatal("retry did not commit the publication")
	}
}

func TestBrowserMembershipPublicationRetryKeepsEarlierUpdate(t *testing.T) {
	f, a, _, _ := browserTestApp(t)
	packetAPI := js.Global().Get("__newPacketStore").Invoke(t.Name())
	packets := storage.NewJsStore(packetAPI)
	client := object.NewClient(browserTestEngine{}, packets, a.trust)
	browserBootSession(t, a, client, f.workspace)
	workspace, svs := browserWorkspaceAPI(t, a, client, f.workspace)
	undo := js.Global().Get("__failPacketWrites").Invoke(packetAPI)
	defer undo.Invoke()
	if _, err := jsutil.Await(js.Global().Get("__runInvitePublicationRetry").Invoke(workspace, svs, undo)); err != nil {
		t.Fatal(err)
	}
	prefix, err := enc.NameFromStr(svs.Get("data_prefix").String())
	if err != nil {
		t.Fatal(err)
	}
	wire, err := packets.Get(prefix, true)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
	if err != nil {
		t.Fatal(err)
	}
	message, err := tlv.ParseMessage(enc.NewWireView(data.Content()), true)
	if err != nil {
		t.Fatal(err)
	}
	message, err = a.decryptPub(message)
	if err != nil || message.YjsDelta == nil {
		t.Fatalf("membership update was not published: %v", err)
	}
	js.Global().Get("__assertInviteUpdate").Invoke(jsutil.SliceToJsArray(message.YjsDelta.Binary))
}

func TestBrowserMemberRemovalWithoutMlsLeaf(t *testing.T) {
	testBrowserMemberRemoval(t, false, false)
}

func TestBrowserMemberRemovalWithMls(t *testing.T) {
	testBrowserMemberRemoval(t, true, false)
}

func TestBrowserMemberRemovalMlsRestartRecovery(t *testing.T) {
	testBrowserMemberRemoval(t, true, true)
}

func TestBrowserMlsTransitionRecovery(t *testing.T) {
	f, a, _, _ := browserTestApp(t)
	ownerWire, err := a.store.Get(f.owner.KeyLocator(), false)
	if err != nil {
		t.Fatal(err)
	}
	host := js.Global().Get("__testMlsTransitions")
	if host.Type() != js.TypeFunction {
		t.Fatal("MLS transition recovery browser host is missing")
	}
	if _, err := jsutil.Await(host.Invoke(jsutil.SliceToJsArray(ownerWire), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserInviteAdmissionRecovery(t *testing.T) {
	f, a, _, _ := browserTestApp(t)
	ownerWire, err := a.store.Get(f.owner.KeyLocator(), false)
	if err != nil {
		t.Fatal(err)
	}
	host := js.Global().Get("__testInviteAdmissionRecovery")
	if host.Type() != js.TypeFunction {
		t.Fatal("invitation admission recovery browser host is missing")
	}
	if _, err := jsutil.Await(host.Invoke(jsutil.SliceToJsArray(ownerWire))); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserLateCertificateRetry(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	workspace, svs := browserWorkspaceAPI(t, a, client, f.workspace)
	host := js.Global().Get("__testLateCertificateRetry")
	if host.Type() != js.TypeFunction {
		t.Fatal("late-certificate retry browser host is missing")
	}
	if _, err := jsutil.Await(host.Invoke(a.JsApi(), workspace, svs, "/ndn/bob", f.cert.Name().String(), api)); err != nil {
		t.Fatal(err)
	}
	if record, err := a.revocations.Check(f.cert); err != nil || record == nil {
		t.Fatalf("late-certificate retry did not install the exact revocation: %v", err)
	}
}

func TestBrowserWorkspaceCertificateRestoreEnumeratesAllMembers(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	charlie := issuedCertTestName(t, "/ndn/charlie")
	key, err := signer.KeygenEd25519(f.workspace.Append(charlie...).Append(enc.NewGenericComponent("KEY"), enc.NewGenericComponent("history")))
	if err != nil {
		t.Fatal(err)
	}
	data, err := signer.MarshalSecretToData(key)
	if err != nil {
		t.Fatal(err)
	}
	historyWire, err := security.SignCert(security.SignCertArgs{
		Signer: signer.WithKeyLocator(f.root, f.anchor.Name()), Data: data,
		IssuerId: enc.NewGenericComponent("anchor"), NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	history, _, err := readSingleData(historyWire)
	if err != nil {
		t.Fatal(err)
	}
	for member, wire := range map[string]enc.Wire{"/ndn/bob": f.wire, charlie.String(): historyWire} {
		cert, _, err := readSingleData(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), member, cert.Name().String(), jsutil.SliceToJsArray(wire.Join()))); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := a.issuedWorkspaceCertNames(f.workspace, nil); err != nil || len(names) != 2 {
		t.Fatalf("all-member catalog lookup omitted retained certificates: %v, %v", names, err)
	}
	if names, err := a.issuedWorkspaceCertNames(f.workspace, charlie); err != nil || len(names) != 1 || !names[0].Equal(history.Name()) {
		t.Fatalf("concrete member lookup lost its full identity filter: %v, %v", names, err)
	}
	seen := make(map[string]string)
	callback := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if args[0].String() != f.workspace.String() {
			t.Errorf("catalog callback crossed workspace scope: %s", args[0].String())
		}
		seen[args[2].String()] = args[1].String()
		return js.Global().Get("Promise").Call("resolve", false)
	})
	defer callback.Release()
	a.workspaceCertificateCb = callback.Value
	assertRestored := func() {
		t.Helper()
		if len(seen) != 2 || seen[f.cert.Name().String()] != "/ndn/bob" || seen[history.Name().String()] != charlie.String() {
			t.Fatalf("restore did not authorize every retained member certificate: %v", seen)
		}
	}
	if err := a.restoreWorkspaceCertificates(client, f.workspace); err != nil {
		t.Fatal(err)
	}
	assertRestored()
	api.Call("close")
	a.securityDb = js.Global().Get("__newRevocationTestStore").Invoke(t.Name())
	a.revocations, err = security.NewJsRevocationStore(a.securityDb)
	if err != nil {
		t.Fatal(err)
	}
	a.trust.SetRevocationStore(a.revocations)
	seen = make(map[string]string)
	if _, err := jsutil.Await(a.JsApi().Call("reconcile_workspace_certs")); err != nil {
		t.Fatal(err)
	}
	assertRestored()
}

func TestBrowserMemberRemovalPreflightFailures(t *testing.T) {
	for _, failure := range []string{"enumeration", "owner"} {
		t.Run(failure, func(t *testing.T) {
			f, a, client, api := browserTestApp(t)
			browserBootSession(t, a, client, f.workspace)
			if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
				t.Fatal(err)
			}
			workspace, svs := browserWorkspaceAPI(t, a, client, f.workspace)
			if failure == "owner" {
				if err := a.keychain.DeleteKey(f.owner.KeyName()); err != nil {
					t.Fatal(err)
				}
			} else {
				undo := js.Global().Get("__failCertificateReads").Invoke(api)
				defer undo.Invoke()
			}
			result, err := jsutil.Await(js.Global().Get("__runMemberRemovalFlow").Invoke(a.JsApi(), workspace, svs, "/ndn/bob", jsutil.SliceToJsArray(f.wire.Join()), false, false, failure))
			if err != nil {
				t.Fatal(err)
			}
			if result.Get("installed").Int() != 0 || result.Get("published").Int() != 0 {
				t.Fatal("preflight failure installed or published revocations")
			}
		})
	}
}

func browserWorkspaceAPI(t *testing.T, a *App, client ndn.Client, workspace enc.Name) (js.Value, js.Value) {
	t.Helper()
	alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{
		Name: enc.Name{enc.NewKeywordComponent("owner")},
		Svs:  ndn_sync.SvSyncOpts{Client: client, GroupPrefix: workspace.Append(enc.NewGenericComponent("root")), BootTime: 124},
	})
	if err != nil {
		t.Fatal(err)
	}
	svs, err := a.SvsAloJs(client, alo, workspace, a.bootStatePersist, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.installEncryptKey("test", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	a.ivb = workspace.Hash()
	api := map[string]any{
		"name": "/ndn/alice", "group": workspace.String(),
		"export_workspace_cert": jsutil.AsyncFunc(func(_ js.Value, _ []js.Value) (any, error) {
			owner, err := a.workspaceOwnerSigner(workspace)
			if err != nil {
				return nil, err
			}
			wire, err := a.store.Get(owner.KeyLocator(), false)
			return jsutil.SliceToJsArray(wire), err
		}),
		"set_encrypt_key": jsutil.AsyncFunc(func(_ js.Value, values []js.Value) (any, error) {
			return nil, a.installEncryptKey(values[0].String(), jsutil.JsArrayToSlice(values[1]))
		}),
		"produce": jsutil.AsyncFunc(func(_ js.Value, values []js.Value) (any, error) {
			name, err := enc.NameFromStr(values[0].String())
			if err != nil {
				return nil, err
			}
			_, err = client.Produce(ndn.ProduceArgs{Name: name, Content: enc.Wire{jsutil.JsArrayToSlice(values[1])}})
			return nil, err
		}),
	}
	t.Cleanup(func() { jsutil.ReleaseMap(api) })
	return js.ValueOf(api), svs
}

func testBrowserMemberRemoval(t *testing.T, mls, recover bool) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	host := js.Global().Get("__runMemberRemovalFlow")
	if host.Type() != js.TypeFunction {
		t.Fatal("member-removal browser host is missing")
	}
	workspace, svs := browserWorkspaceAPI(t, a, client, f.workspace)
	result, err := jsutil.Await(host.Invoke(a.JsApi(), workspace, svs, "/ndn/bob", jsutil.SliceToJsArray(f.wire.Join()), mls, recover))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Get("membershipRemoved").Bool() || result.Get("installed").Int() != 1 || result.Get("published").Int() != 1 {
		t.Fatalf("removal result: %s", js.Global().Get("JSON").Call("stringify", result))
	}
	record, err := a.revocations.Check(f.cert)
	if err != nil || record == nil {
		t.Fatal("removal did not revoke the final certificate")
	}
}

func TestBrowserBootJoinAuthorizationIsAwaited(t *testing.T) {
	f, a, _, _ := browserTestApp(t)
	if allowed, err := a.authorizeBootJoin(f.workspace, f.cert.Name(), f.member.KeyName(), nil); err == nil || allowed {
		t.Fatal("missing authorizer did not fail closed")
	}
	var resolve js.Value
	executor := js.FuncOf(func(_ js.Value, values []js.Value) any { resolve = values[0]; return nil })
	promise := js.Global().Get("Promise").New(executor)
	executor.Release()
	callback := js.FuncOf(func(js.Value, []js.Value) any { return promise })
	defer callback.Release()
	a.bootJoinPayloadCb = callback.Value
	result := make(chan bool, 1)
	go func() {
		allowed, err := a.authorizeBootJoin(f.workspace, f.cert.Name(), f.member.KeyName(), nil)
		result <- allowed && err == nil
	}()
	time.Sleep(10 * time.Millisecond)
	select {
	case <-result:
		t.Fatal("authorization returned before the decision")
	default:
	}
	resolve.Invoke(true)
	if !<-result {
		t.Fatal("allowed decision was lost")
	}
	for _, value := range []any{false, nil} {
		decision := js.FuncOf(func(js.Value, []js.Value) any { return js.Global().Get("Promise").Call("resolve", value) })
		a.bootJoinPayloadCb = decision.Value
		allowed, _ := a.authorizeBootJoin(f.workspace, f.cert.Name(), f.member.KeyName(), nil)
		decision.Release()
		if allowed {
			t.Fatal("non-allow decision issued authority")
		}
	}
}

type browserBootJoinClient struct {
	ndn.Client
	precert        ndn.Data
	precertWire    enc.Wire
	precertCovered enc.Wire
	failValidation bool
}

func (c *browserBootJoinClient) ExpressR(args ndn.ExpressRArgs) {
	if args.Name.Equal(c.precert.Name()) {
		args.Callback(ndn.ExpressCallbackArgs{
			Result: ndn.InterestResultData, Data: c.precert,
			RawData: c.precertWire, SigCovered: c.precertCovered,
		})
		return
	}
	c.Client.ExpressR(args)
}

func (c *browserBootJoinClient) ValidateExt(args ndn.ValidateExtArgs) {
	if c.failValidation && args.Data.Name().Equal(c.precert.Name()) {
		args.Callback(false, fmt.Errorf("injected certificate-chain fetch failure"))
		return
	}
	c.Client.ValidateExt(args)
}

func browserBootJoinFixture(t *testing.T, f workspaceCertFixture, client ndn.Client) (*browserBootJoinClient, enc.Wire, ndn.Signer) {
	t.Helper()
	ownerIdentity, err := signer.KeygenEd25519(security.MakeKeyName(issuedCertTestName(t, "/ndn/alice")))
	if err != nil {
		t.Fatal(err)
	}
	ownerWire, err := security.SelfSign(security.SignCertArgs{
		Signer: ownerIdentity, IssuerId: enc.NewGenericComponent("identity"),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	ownerCert, _, err := spec.Spec{}.ReadData(enc.NewWireView(ownerWire))
	if err != nil {
		t.Fatal(err)
	}
	f.trust.PromoteAnchor(ownerCert, ownerWire)
	ephemeral, err := signer.KeygenEd25519(security.MakeKeyName(issuedCertTestName(t, "/ndn/bob")))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := signer.MarshalSecretToData(ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	ephemeralWire, err := security.SignCert(security.SignCertArgs{
		Data: secret, Signer: signer.WithKeyLocator(ownerIdentity, ownerCert.Name()),
		IssuerId:  enc.NewGenericComponent("ephemeral"),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	ephemeralCert, _, err := spec.Spec{}.ReadData(enc.NewWireView(ephemeralWire))
	if err != nil {
		t.Fatal(err)
	}
	secret, err = signer.MarshalSecretToData(f.member)
	if err != nil {
		t.Fatal(err)
	}
	precertWire, err := security.SignCert(security.SignCertArgs{
		Data: secret, Signer: signer.WithKeyLocator(ephemeral, ephemeralCert.Name()),
		IssuerId:  enc.NewGenericComponent("pre"),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	precert, covered, err := spec.Spec{}.ReadData(enc.NewWireView(precertWire))
	if err != nil {
		t.Fatal(err)
	}
	return &browserBootJoinClient{Client: client, precert: precert, precertWire: precertWire, precertCovered: covered}, ephemeralWire, signer.WithKeyLocator(ephemeral, ephemeralCert.Name())
}

func TestBrowserBootJoinOperationalFailuresRemainUnapplied(t *testing.T) {
	for _, failure := range []string{"identity persistence", "certificate validation"} {
		t.Run(failure, func(t *testing.T) {
			f, a, client, _ := browserTestApp(t)
			browserBootSession(t, a, client, f.workspace)
			checkpointDb := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name())
			a.bootStateLoad, a.bootStatePersist = checkpointDb.Get("load"), checkpointDb.Get("persist")
			allow := js.FuncOf(func(js.Value, []js.Value) any { return js.Global().Get("Promise").Call("resolve", true) })
			defer allow.Release()
			a.bootJoinPayloadCb = allow.Value
			joinClient, ephemeralWire, _ := browserBootJoinFixture(t, f, client)
			var undo js.Value
			if failure == "identity persistence" {
				undo = checkpointDb.Call("fail_writes", fastJoinIndexKey)
				defer undo.Invoke()
			} else {
				joinClient.failValidation = true
			}
			member := issuedCertTestName(t, "/ndn/bob")
			owner := enc.Name{enc.NewKeywordComponent("owner")}
			pub := ndn_sync.SvsPub{
				Publisher: member, BootTime: 10, SeqNum: 1,
				State: checkpointTransport(t, owner, member),
				Content: (&tlv.Message{BootJoin: &tlv.BootJoin{
					PreCertFullName: joinClient.precert.Name().ToFullName(joinClient.precertWire).Bytes(),
					InviteeIdCert:   ephemeralWire.Join(),
				}}).Encode(),
			}
			handler := a.ownerBootHandler(joinClient, f.workspace, f.root, a.bootSyncSession)
			handler(pub)
			if a.bootSyncSession.alo.SeqNo() != 0 {
				t.Fatal("failed boot intake published a final certificate")
			}
			if names, err := a.issuedWorkspaceCertNames(f.workspace, member); err != nil || len(names) != 0 {
				t.Fatalf("failed boot intake archived a final certificate: %v", err)
			}
			later := pub
			later.SeqNum, later.Content = 2, (&tlv.Message{}).Encode()
			handler(later)
			state, err := jsutil.Await(checkpointDb.Call("load", a.bootSyncSession.group.String()))
			if err != nil {
				t.Fatal(err)
			}
			if got := checkpointSequence(t, enc.Wire{jsutil.JsArrayToSlice(state)}, member, 10); got != 0 {
				t.Fatalf("checkpoint skipped failed boot intake: %d", got)
			}
			if failure == "identity persistence" {
				undo.Invoke()
			} else {
				joinClient.failValidation = false
			}
			handler(pub)
			if a.bootSyncSession.alo.SeqNo() != 1 {
				t.Fatal("recovered boot intake did not publish the final certificate")
			}
			state, err = jsutil.Await(checkpointDb.Call("load", a.bootSyncSession.group.String()))
			if err != nil {
				t.Fatal(err)
			}
			if got := checkpointSequence(t, enc.Wire{jsutil.JsArrayToSlice(state)}, member, 10); got != 2 {
				t.Fatalf("successful retry did not close boot intake gap: %d", got)
			}
		})
	}
}

type browserPausedAnchorClient struct {
	ndn.Client
	anchor  enc.Name
	started chan struct{}
	resume  chan struct{}
}

func (c *browserPausedAnchorClient) ExpressR(args ndn.ExpressRArgs) {
	if args.Name.Equal(c.anchor) {
		close(c.started)
		go func() { <-c.resume; c.Client.ExpressR(args) }()
		return
	}
	c.Client.ExpressR(args)
}

func TestBrowserBootHandlerPersistsOnlyItsCapturedWorkspace(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	old := a.bootSyncSession
	checkpointDb := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name())
	a.bootStatePersist = checkpointDb.Get("persist")
	paused := &browserPausedAnchorClient{Client: client, anchor: f.anchor.Name(), started: make(chan struct{}), resume: make(chan struct{})}
	owner := enc.Name{enc.NewKeywordComponent("owner")}
	pub := ndn_sync.SvsPub{
		Publisher: owner, BootTime: 200, SeqNum: 1, Content: f.wire,
		State: checkpointTransport(t, owner, issuedCertTestName(t, "/ndn/bob")),
	}
	handler := a.ownerBootHandler(paused, f.workspace, f.root, old)
	completed := make(chan struct{})
	go func() { handler(pub); close(completed) }()
	<-paused.started
	browserBootSession(t, a, client, issuedCertTestName(t, "/ndn/alice/another"))
	current := a.bootSyncSession
	a.bootStatePersist = checkpointDb.Get("persist")
	close(paused.resume)
	<-completed
	if a.bootSyncSession != current {
		t.Fatal("old callback changed the active workspace session")
	}
	state, err := jsutil.Await(checkpointDb.Call("load", old.group.String()))
	if err != nil || state.IsUndefined() || state.IsNull() {
		t.Fatalf("old handler did not persist its captured workspace: %v", err)
	}
	state, err = jsutil.Await(checkpointDb.Call("load", current.group.String()))
	if err != nil || (!state.IsUndefined() && !state.IsNull()) {
		t.Fatalf("old handler persisted state into the new workspace: %v", err)
	}
	handler(pub)
	if names, err := a.issuedWorkspaceCertNames(current.group.Prefix(-1), nil); err != nil || len(names) != 0 {
		t.Fatalf("stale callback retained evidence in the new workspace: %d %v", len(names), err)
	}
}

func TestBrowserStoreFailureBlocksCheckpoint(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	checkpointDb := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name())
	a.bootStatePersist = checkpointDb.Get("persist")
	undo := js.Global().Get("__failRecordWrites").Invoke(api)
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	owner := enc.Name{enc.NewKeywordComponent("owner")}
	transport := checkpointTransport(t, owner, issuedCertTestName(t, "/ndn/bob"))
	handler := a.withBootCheckpoint(a.bootSyncSession, func(pub ndn_sync.SvsPub) { a.handleRevocationPub(client, f.workspace, pub) })
	pub := ndn_sync.SvsPub{Publisher: owner, BootTime: 200, SeqNum: 1, State: transport, Content: wire}
	handler(pub)
	rows, err := a.revocations.List(nil)
	if err != nil || len(rows) != 0 {
		t.Fatal("failed insertion leaked a record")
	}
	undo.Invoke()
	pub.SeqNum = 2
	handler(pub)
	state, err := jsutil.Await(checkpointDb.Call("load", a.bootSyncSession.group.String()))
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, enc.Wire{jsutil.JsArrayToSlice(state)}, owner, 200); got != 0 {
		t.Fatalf("checkpoint skipped failed record: %d", got)
	}
	pub.SeqNum = 1
	handler(pub)
	state, err = jsutil.Await(checkpointDb.Call("load", a.bootSyncSession.group.String()))
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpointSequence(t, enc.Wire{jsutil.JsArrayToSlice(state)}, owner, 200); got != 2 {
		t.Fatalf("retry did not recover checkpoint: %d", got)
	}
}

func TestBrowserAllOwnerCertificateHistoryAndLateRemoval(t *testing.T) {
	f, a, client, _ := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	gate := js.Global().Get("__membershipGate").Invoke(a.JsApi(), f.workspace.String(), "/ndn/bob")
	defer gate.Call("close")
	a.workspaceCertificateCb = gate.Get("certificate")
	if err := a.keychain.DeleteKey(f.member.KeyName()); err != nil {
		t.Fatal(err)
	}
	var key ndn.Signer
	for i := range 3 {
		var err error
		if i == 0 || i == 2 {
			key, err = signer.KeygenEd25519(f.workspace.Append(issuedCertTestName(t, "/ndn/bob")...).Append(enc.NewGenericComponent("KEY"), enc.NewGenericComponent(fmt.Sprintf("device-%d", i/2))))
		}
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.Public()
		if err != nil {
			t.Fatal(err)
		}
		name := key.KeyName().Append(enc.NewGenericComponent("anchor"), enc.NewVersionComponent(uint64(i+1)))
		expiry := time.Now().Add(time.Hour)
		if i == 0 {
			expiry = time.Now().Add(-time.Hour)
		}
		packet, err := spec.Spec{}.MakeData(name, &ndn.DataConfig{
			ContentType: optional.Some(ndn.ContentTypeKey), SigTime: optional.Some(time.Duration(time.Now().Add(-2*time.Hour).UnixMilli()) * time.Millisecond),
			SigNotBefore: optional.Some(time.Now().Add(-24 * time.Hour)), SigNotAfter: optional.Some(expiry),
		}, enc.Wire{public}, signer.WithKeyLocator(f.root, f.anchor.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.retainWorkspaceCertificate(client, f.workspace, packet.Wire); err != nil {
			t.Fatal(err)
		}
		if _, err := jsutil.Await(gate.Call("wait")); err != nil {
			t.Fatal(err)
		}
		cert, _, err := spec.Spec{}.ReadData(enc.NewWireView(packet.Wire))
		if err != nil {
			t.Fatal(err)
		}
		record, err := a.revocations.Check(cert)
		if err != nil || record == nil {
			t.Fatalf("late certificate was not revoked: %v", err)
		}
	}
	names, err := a.issuedWorkspaceCertNames(f.workspace, issuedCertTestName(t, "/ndn/bob"))
	if err != nil || len(names) != 3 {
		t.Fatalf("owner-device history lost exact versions or expired evidence: %d %v", len(names), err)
	}
}

func TestBrowserLegacyCertificateFallbackIsExact(t *testing.T) {
	f, a, _, _ := browserTestApp(t)
	if err := a.store.Remove(f.cert.Name()); err != nil {
		t.Fatal(err)
	}
	if err := a.store.Put(f.cert.Name().Append(enc.NewGenericComponent("legacy")), f.wire.Join()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		wire, err := a.resolveCertWire(f.cert.Name())
		if err != nil || !bytesEq(wire, f.wire.Join()) {
			t.Fatalf("legacy exact lookup: %v", err)
		}
	}
	wrongVersion := f.cert.Name().Prefix(-1).Append(enc.NewVersionComponent(0))
	if _, err := a.resolveCertWire(wrongVersion); err == nil {
		t.Fatal("prefix fallback substituted a different certificate version")
	}
}

func TestBrowserImmutableIneffectiveRecord(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	result, err := a.revokeWorkspaceCertificate(f.cert.Name(), 9, uint64(time.Now().Add(time.Hour).UnixMilli()))
	if err != nil || result["effective"] != false || result["published"] != true {
		t.Fatalf("ineffective statement: %v %v", result, err)
	}
	result, err = a.revokeWorkspaceCertificate(f.cert.Name(), 9, 0)
	if err != nil || result["effective"] != false || result["pending"] != false || result["published"] != false {
		t.Fatalf("immutable exemption: %v %v", result, err)
	}
}

func TestBrowserFinalCertificateRetryUsesRetainedWire(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	key, err := security.GetKeyNameFromCertName(f.cert.Name())
	if err != nil {
		t.Fatal(err)
	}
	wire, err := a.finalCertificateForJoin(f.workspace, key, nil, nil)
	if err != nil || !bytesEq(wire.Join(), f.wire.Join()) {
		t.Fatalf("retry reissued certificate: %v", err)
	}
	_, _, err = spec.Spec{}.ReadData(enc.NewWireView(wire))
	if err != nil {
		t.Fatal(err)
	}
	_ = client
}

func TestBrowserRejoinUsesFreshPrecertificateAfterObservedRevocation(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	browserBootSession(t, a, client, f.workspace)
	checkpointDb := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name())
	a.bootStateLoad, a.bootStatePersist = checkpointDb.Get("load"), checkpointDb.Get("persist")
	joinClient, ephemeralWire, identitySigner := browserBootJoinFixture(t, f, client)
	if err := a.keychain.InsertCert(joinClient.precertWire.Join()); err != nil {
		t.Fatal(err)
	}
	if err := a.keychain.InsertCert(ephemeralWire.Join()); err != nil {
		t.Fatal(err)
	}
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	reusedWire, reusedSigner, err := a.prepareWorkspacePrecertificate(f.workspace, identitySigner, nil)
	if err != nil || !reusedSigner.KeyName().Equal(f.member.KeyName()) || !bytesEq(reusedWire.Join(), joinClient.precertWire.Join()) {
		t.Fatalf("eligible precertificate retry did not reuse the original key and wire: %v", err)
	}
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.revocations.Insert(wire); err != nil {
		t.Fatal(err)
	}
	if _, err := a.finalCertificateForJoin(f.workspace, f.member.KeyName(), joinClient.precertWire, f.root); err == nil || !strings.Contains(err.Error(), "new workspace key/precertificate") {
		t.Fatalf("revoked final certificate was reused: %v", err)
	}
	preWire, freshSigner, err := a.prepareWorkspacePrecertificate(f.workspace, identitySigner, nil)
	if err != nil {
		t.Fatal(err)
	}
	if freshSigner.KeyName().Equal(f.member.KeyName()) {
		t.Fatal("rejoin reused a key with an observed revoked final certificate")
	}
	precert, covered, err := spec.Spec{}.ReadData(enc.NewWireView(preWire))
	if err != nil {
		t.Fatal(err)
	}
	joinClient.precert, joinClient.precertWire, joinClient.precertCovered = precert, preWire, covered
	var authorize js.Value
	executor := js.FuncOf(func(_ js.Value, values []js.Value) any { authorize = values[0]; return nil })
	decision := js.Global().Get("Promise").New(executor)
	executor.Release()
	allow := js.FuncOf(func(js.Value, []js.Value) any { return decision })
	defer allow.Release()
	a.bootJoinPayloadCb = allow.Value
	member := issuedCertTestName(t, "/ndn/bob")
	pub := ndn_sync.SvsPub{
		Publisher: member, BootTime: 10, SeqNum: 1,
		State: checkpointTransport(t, enc.Name{enc.NewKeywordComponent("owner")}, member),
		Content: (&tlv.Message{BootJoin: &tlv.BootJoin{
			PreCertFullName: precert.Name().ToFullName(preWire).Bytes(), InviteeIdCert: ephemeralWire.Join(),
		}}).Encode(),
	}
	completed := make(chan struct{})
	go func() {
		a.ownerBootHandler(joinClient, f.workspace, f.root, a.bootSyncSession)(pub)
		close(completed)
	}()
	time.Sleep(10 * time.Millisecond)
	if a.bootSyncSession.alo.SeqNo() != 0 {
		t.Fatal("fresh join key caused issuance before the authorization decision")
	}
	if names, err := a.issuedWorkspaceCertNames(f.workspace, member); err != nil || len(names) != 1 {
		t.Fatalf("fresh join key restored membership authority before authorization: %d %v", len(names), err)
	}
	authorize.Invoke(true)
	<-completed
	names, err := a.issuedWorkspaceCertNames(f.workspace, member)
	if err != nil || len(names) != 2 {
		t.Fatalf("authorized rejoin did not retain old evidence and issue a fresh final certificate: %d %v", len(names), err)
	}
	for _, name := range names {
		if name.Prefix(-2).Equal(freshSigner.KeyName()) {
			freshWire, err := a.resolveCertWire(name)
			if err != nil {
				t.Fatal(err)
			}
			freshCert, _, err := readSingleData(enc.Wire{freshWire})
			if err != nil {
				t.Fatal(err)
			}
			if record, err := a.revocations.Check(freshCert); err != nil || record != nil {
				t.Fatalf("old exact-certificate record affected new admission: %v", err)
			}
			return
		}
	}
	t.Fatal("new final certificate did not use the fresh precertificate key")
}

func TestBrowserPrecertificateReuseRequiresObservedEligibleFinalCertificates(t *testing.T) {
	f, a, client, api := browserTestApp(t)
	if err := a.store.Remove(f.cert.Name()); err != nil {
		t.Fatal(err)
	}
	joinClient, ephemeralWire, identitySigner := browserBootJoinFixture(t, f, client)
	if err := a.keychain.InsertCert(joinClient.precertWire.Join()); err != nil {
		t.Fatal(err)
	}
	if err := a.keychain.InsertCert(ephemeralWire.Join()); err != nil {
		t.Fatal(err)
	}
	wire, err := security.RevokeCert(security.RevokeCertArgs{Cert: f.cert, Signer: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.revocations.Insert(wire); err != nil {
		t.Fatal(err)
	}
	if reusable, err := a.canReuseWorkspacePrecertificate(f.workspace, f.member.KeyName()); err != nil || !reusable {
		t.Fatalf("an unseen target record was treated as a key-wide ban: %v", err)
	}
	if _, err := jsutil.Await(api.Call("remember_cert", f.workspace.String(), "/ndn/bob", f.cert.Name().String(), jsutil.SliceToJsArray(f.wire.Join()))); err != nil {
		t.Fatal(err)
	}
	undo := js.Global().Get("__failCertificateReads").Invoke(api)
	if _, _, err := a.prepareWorkspacePrecertificate(f.workspace, identitySigner, nil); err == nil {
		t.Fatal("catalog failure generated a new key instead of failing closed")
	}
	undo.Invoke()
	t.Run("expired", func(t *testing.T) {
		_, a, _, api := browserTestApp(t)
		expired := newWorkspaceCertFixture(t, time.Now().Add(-time.Hour))
		if _, err := jsutil.Await(api.Call("remember_cert", expired.workspace.String(), "/ndn/bob", expired.cert.Name().String(), jsutil.SliceToJsArray(expired.wire.Join()))); err != nil {
			t.Fatal(err)
		}
		if reusable, err := a.canReuseWorkspacePrecertificate(expired.workspace, expired.member.KeyName()); err != nil || reusable {
			t.Fatalf("expired observed final certificate allowed precertificate reuse: %v", err)
		}
		if _, err := a.finalCertificateForJoin(expired.workspace, expired.member.KeyName(), nil, expired.root); err == nil || !strings.Contains(err.Error(), "new workspace key/precertificate") {
			t.Fatalf("expired final certificate was returned as a successful retry: %v", err)
		}
	})
}
