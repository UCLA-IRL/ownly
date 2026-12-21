//go:build js && wasm

package app

import (
	"bytes"
	"fmt"
	"strings"
	"syscall/js"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/engine/basic"
	"github.com/named-data/ndnd/std/engine/face"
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

// This test uses the local forwarder without enrolling testbed credentials
// or starting a repo. Only the external repo-join callback is suppressed.
type browserNoRepoFace struct{ ndn.Face }

func (browserNoRepoFace) IsRunning() bool             { return false }
func (browserNoRepoFace) OnUp(func()) (cancel func()) { return func() {} }

func browserNetworkClient(t *testing.T, a *App, url string) ndn.Client {
	t.Helper()
	transport := face.NewWasmWsFace(url, false)
	engine := basic.NewEngine(transport, basic.NewTimer())
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Stop() })
	until := time.Now().Add(3 * time.Second)
	for !transport.IsRunning() && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if !transport.IsRunning() {
		t.Fatal("local forwarder WebSocket did not connect")
	}
	a.engine, a.face = engine, browserNoRepoFace{}
	client := object.NewClient(engine, a.store, a.trust)
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })
	return client
}

func browserStartBootSession(t *testing.T, a *App, client ndn.Client, workspace, publisher enc.Name, owner bool, root ndn.Signer) {
	t.Helper()
	alo, routes, err := a.NewBootSyncAlo(client, publisher, workspace.Append(enc.NewKeywordComponent("boot")), nil)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newBootSession(client, alo.GroupPrefix(), alo, nil)
	if err != nil {
		t.Fatal(err)
	}
	session.owner = owner
	a.bootSyncSession = session
	db := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name() + publisher.String())
	persist := jsutil.AsyncFunc(func(_ js.Value, args []js.Value) (any, error) {
		return jsutil.Await(db.Call("persist", args[0], args[1]))
	})
	a.bootStatePersist = persist.Value
	t.Cleanup(persist.Release)
	if owner {
		err = a.ownerSub(client, workspace, root)
	} else {
		err = a.participantSub(client)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		client.AnnouncePrefix(ndn.Announcement{Name: route})
	}
	if err := alo.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.receiveMu.Lock()
		a.bootSyncSession = nil
		session.receiveMu.Unlock()
		_ = alo.Stop()
	})
}

func browserWait(t *testing.T, label string, ready func() bool) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		if ready() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for " + label)
}

func TestBrowserFastJoinDskAndRevocationOverForwarder(t *testing.T) {
	url := js.Global().Get("__dskForwarderUrl")
	if url.Type() != js.TypeString {
		t.Fatal("requires the browser runner's local ndnd forwarder")
	}
	f, owner, oldClient, _ := browserTestApp(t)
	pre, ephemeralWire, _ := browserBootJoinFixture(t, f, oldClient)
	member := issuedCertTestName(t, "/ndn/bob")

	participantStore := storage.NewMemoryStore()
	participantKeys := keychain.NewKeyChainMem(participantStore)
	if err := participantKeys.InsertKey(f.member); err != nil {
		t.Fatal(err)
	}
	anchorWire, err := owner.store.Get(f.anchor.Name(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, wire := range []enc.Wire{enc.Wire{anchorWire}, ephemeralWire, pre.precertWire} {
		if err := participantKeys.InsertCert(wire.Join()); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := trust_schema.NewLvsSchema(SchemaBytes)
	if err != nil {
		t.Fatal(err)
	}
	participantTrust, err := security.NewTrustConfig(participantKeys, schema, []enc.Name{f.anchor.Name()})
	if err != nil {
		t.Fatal(err)
	}
	ephemeral, _, err := readSingleData(ephemeralWire)
	if err != nil {
		t.Fatal(err)
	}
	ownerIdWire, err := owner.store.Get(ephemeral.Signature().KeyName(), false)
	if err != nil {
		t.Fatal(err)
	}
	ownerId, _, err := readSingleData(enc.Wire{ownerIdWire})
	if err != nil {
		t.Fatal(err)
	}
	participantTrust.PromoteAnchor(ownerId, enc.Wire{ownerIdWire})
	participantDb := js.Global().Get("__newRevocationTestStore").Invoke(t.Name() + "-participant")
	participantRevocations, err := security.NewJsRevocationStore(participantDb)
	if err != nil {
		t.Fatal(err)
	}
	participantTrust.SetRevocationStore(participantRevocations)
	participant := &App{store: participantStore, keychain: participantKeys, trust: participantTrust, securityDb: participantDb, revocations: participantRevocations}
	owner.dsk = bytes.Repeat([]byte{0x42}, 32)
	// An owner does not possess Bob's private key or his final certificate
	// before accepting and signing the boot-join publication.
	if err := owner.keychain.DeleteKey(f.member.KeyName()); err != nil {
		t.Fatal(err)
	}
	ownerClient := browserNetworkClient(t, owner, url.String())
	participantClient := browserNetworkClient(t, participant, url.String())
	for _, route := range []enc.Name{f.root.KeyName(), f.owner.KeyName(), ownerId.Name().Prefix(-2)} {
		ownerClient.AnnouncePrefix(ndn.Announcement{Name: route})
	}
	participantClient.AnnouncePrefix(ndn.Announcement{Name: f.member.KeyName()})
	participantClient.AnnouncePrefix(ndn.Announcement{Name: ephemeral.Name().Prefix(-2)})
	allow := js.FuncOf(func(js.Value, []js.Value) any { return js.Global().Get("Promise").Call("resolve", true) })
	t.Cleanup(allow.Release)
	owner.bootJoinPayloadCb, owner.workspaceCertificateCb = allow.Value, allow.Value
	browserStartBootSession(t, owner, ownerClient, f.workspace, enc.Name{enc.NewKeywordComponent("owner")}, true, f.root)
	browserStartBootSession(t, participant, participantClient, f.workspace, member, false, nil)
	if _, _, err := participant.bootSyncSession.alo.Publish((&tlv.Message{BootJoin: &tlv.BootJoin{PreCertFullName: pre.precert.Name().ToFullName(pre.precertWire).Bytes()}}).Encode()); err != nil {
		t.Fatal(err)
	}
	var names []enc.Name
	browserWait(t, "final certificate issuance and receipt", func() bool {
		var err error
		names, err = owner.issuedWorkspaceCertNames(f.workspace, member)
		return err == nil && len(names) == 1 && participant.trust.Suggest(f.workspace.Append(enc.NewKeywordComponent("KD"))) != nil
	})
	listed, err := jsutil.Await(owner.JsApi().Call("list_workspace_certs", member.String()))
	if err != nil || listed.Length() != 1 || listed.Index(0).String() != names[0].String() {
		t.Fatalf("the member-removal API cannot enumerate the issued workspace key: %v", err)
	}

	rootGroup := f.workspace.Append(enc.NewGenericComponent("root"))
	makeRoot := func(a *App, client ndn.Client, publisher enc.Name) js.Value {
		alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{Name: publisher, Svs: ndn_sync.SvSyncOpts{Client: client, GroupPrefix: rootGroup, BootTime: uint64(time.Now().Unix())}})
		if err != nil {
			t.Fatal(err)
		}
		db := js.Global().Get("__newBootCheckpointStore").Invoke(t.Name() + "-root-" + publisher.String())
		persist := jsutil.AsyncFunc(func(_ js.Value, args []js.Value) (any, error) {
			return jsutil.Await(db.Call("persist", rootGroup.String(), args[0]))
		})
		t.Cleanup(persist.Release)
		api, err := a.SvsAloJs(client, alo, f.workspace, persist.Value, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jsutil.Await(api.Call("subscribe", js.Global().Get("Object").New())); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = jsutil.Await(api.Call("stop")) })
		return api
	}
	participantRoot := makeRoot(participant, participantClient, member)
	ownerDsk := owner.dsk
	owner.dsk = nil
	ownerRoot := makeRoot(owner, ownerClient, enc.Name{enc.NewKeywordComponent("owner")})
	owner.dsk = ownerDsk
	if _, err := jsutil.Await(participantRoot.Call("start")); err != nil {
		t.Fatal(err)
	}
	private, err := jsutil.Await(participantRoot.Call("pub_dsk_request"))
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		_, err := jsutil.Await(ownerRoot.Call("start"))
		started <- err
	}()
	nacks, timeouts := 0, 0
	counted := dskReplyClient{Client: participantClient, express: func(args ndn.ExpressRArgs) {
		callback := args.Callback
		args.Callback = func(reply ndn.ExpressCallbackArgs) {
			if reply.Result == ndn.InterestResultNack {
				nacks++
			} else if reply.Result == ndn.InterestResultTimeout {
				timeouts++
			}
			callback(reply)
		}
		participantClient.ExpressR(args)
	}}
	dsk, err := participant.fetchDsk(counted, f.workspace, jsutil.JsArrayToSlice(private))
	if err != nil {
		t.Fatal(err)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if nacks+timeouts == 0 || !bytes.Equal(dsk, owner.dsk) {
		t.Fatalf("DSK exchange did not recover from the delayed response: nacks=%d, timeouts=%d", nacks, timeouts)
	}
	t.Logf("Recovered over the local forwarder: NACKs=%d, timeouts=%d, final member certificates=%d", nacks, timeouts, len(names))
	result, err := owner.revokeWorkspaceCertificate(names[0], 1, 0)
	if err != nil || result["effective"] != true || result["published"] != true {
		t.Fatalf("member certificate revocation failed: %v, %v", result, err)
	}
	browserWait(t, "revocation delivery to participant", func() bool {
		rows, err := participant.revocations.List(f.workspace)
		return err == nil && len(rows) == 1
	})
	if participant.trust.Suggest(f.workspace.Append(enc.NewKeywordComponent("KD"))) != nil {
		t.Fatal("revoked member certificate remains eligible for signing")
	}
	wire, err := owner.resolveCertWire(names[0])
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := readSingleData(enc.Wire{wire})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := security.NewJsRevocationStore(participantDb)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := reopened.Check(cert); err != nil || record == nil {
		t.Fatalf("network-delivered revocation did not persist: %v", err)
	}
	packet, err := spec.Spec{}.MakeData(rootGroup.Append(member...).Append(enc.NewTimestampComponent(123), enc.NewSequenceNumComponent(1)), &ndn.DataConfig{Freshness: optional.Some(time.Second)}, enc.Wire{[]byte("revoked")}, signer.WithKeyLocator(f.member, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	data, covered, err := readSingleData(packet.Wire)
	if err != nil {
		t.Fatal(err)
	}
	validated := make(chan error, 1)
	ownerClient.Validate(data, covered, func(valid bool, err error) {
		if valid {
			err = fmt.Errorf("accepted revoked certificate")
		}
		validated <- err
	})
	if err := <-validated; err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked member publication was not rejected: %v", err)
	}
}
