//go:build js && wasm

package app

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"strings"
	"syscall/js"
	"testing"
	"time"

	spec_repo "github.com/named-data/ndnd/repo/tlv"
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	jsutil "github.com/named-data/ndnd/std/utils/js"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

type dskReplyClient struct {
	ndn.Client
	express func(ndn.ExpressRArgs)
}

func (c dskReplyClient) ExpressR(args ndn.ExpressRArgs) { c.express(args) }

type dskStoreClient struct {
	ndn.Client
	store ndn.Store
}

func (c dskStoreClient) Store() ndn.Store { return c.store }

func browserDskReply(t *testing.T) (workspaceCertFixture, *App, ndn.Client, []byte, ndn.ExpressCallbackArgs) {
	t.Helper()
	f, a, client, _ := browserTestApp(t)
	a.dsk = bytes.Repeat([]byte{0x42}, 32)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire := a.processDskRequest(client, f.workspace.Append(enc.NewGenericComponent("root")), key.PublicKey().Bytes(), a.dsk)
	command, err := spec_repo.ParseRepoCmd(enc.NewWireView(wire), false)
	if err != nil || command.BlobFetch == nil || len(command.BlobFetch.Data) != 1 {
		t.Fatalf("missing DSK response: %v", err)
	}
	raw := enc.Wire{command.BlobFetch.Data[0]}
	data, covered, err := readSingleData(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f, a, client, key.Bytes(), ndn.ExpressCallbackArgs{
		Result: ndn.InterestResultData, Data: data, SigCovered: covered, RawData: raw,
	}
}

func TestBrowserDskResponseStoredLocally(t *testing.T) {
	_, _, client, _, reply := browserDskReply(t)
	wire, err := client.Store().Get(reply.Data.Name(), false)
	if err != nil || !bytes.Equal(wire, reply.RawData.Join()) {
		t.Fatalf("DSK response cannot be served without repo delivery: %v", err)
	}
}

func TestBrowserDskRetriesEarlyNack(t *testing.T) {
	f, a, client, private, reply := browserDskReply(t)
	requests := 0
	retrying := dskReplyClient{Client: client, express: func(args ndn.ExpressRArgs) {
		requests++
		if requests == 1 {
			args.Callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultNack})
			return
		}
		args.Callback(reply)
	}}
	dsk, err := a.fetchDsk(retrying, f.workspace, private)
	if err != nil || !bytes.Equal(dsk, a.dsk) || requests != 2 {
		t.Fatalf("join stopped before the delayed DSK response: requests=%d, err=%v", requests, err)
	}
}

func TestBrowserDskRejectsInvalidResponse(t *testing.T) {
	f, a, client, private, valid := browserDskReply(t)
	for _, name := range []string{"signature", "name", "ciphertext", "peer", "missing data"} {
		t.Run(name, func(t *testing.T) {
			reply := valid
			if name == "signature" {
				wire := append([]byte(nil), valid.RawData.Join()...)
				wire[len(wire)-1] ^= 1
				var err error
				reply.Data, reply.SigCovered, err = readSingleData(enc.Wire{wire})
				if err != nil {
					t.Fatal(err)
				}
			} else if name == "missing data" {
				reply.Data = nil
			} else {
				response, err := tlv.ParseDSKResponse(enc.NewWireView(valid.Data.Content()), false)
				if err != nil {
					t.Fatal(err)
				}
				packetName := valid.Data.Name()
				switch name {
				case "name":
					packetName = f.workspace.Append(enc.NewGenericComponent("root"), enc.NewKeywordComponent("DSK"), enc.NewGenericComponent("another-request"), enc.NewVersionComponent(1))
				case "ciphertext":
					response.Ciphertext = response.Ciphertext[:17]
				case "peer":
					response.X25519Peer = nil
				}
				packet, err := spec.Spec{}.MakeData(packetName, &ndn.DataConfig{}, response.Encode(), f.owner)
				if err != nil {
					t.Fatal(err)
				}
				reply.Data, reply.SigCovered, err = readSingleData(packet.Wire)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer func() {
				if err := recover(); err != nil {
					t.Errorf("malformed DSK response panicked: %v", err)
				}
			}()
			c := dskReplyClient{Client: client, express: func(args ndn.ExpressRArgs) { args.Callback(reply) }}
			if _, err := a.fetchDsk(c, f.workspace, private); err == nil {
				t.Fatal("accepted invalid DSK response")
			}
		})
	}
}

func TestBrowserDskDoesNotRetryBackendErrors(t *testing.T) {
	f, a, client, private, _ := browserDskReply(t)
	requests := 0
	c := dskReplyClient{Client: client, express: func(args ndn.ExpressRArgs) {
		requests++
		args.Callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: fmt.Errorf("face closed")})
	}}
	start := time.Now()
	if _, err := a.fetchDsk(c, f.workspace, private); err == nil || !strings.Contains(err.Error(), "face closed") {
		t.Fatalf("transport failure was not preserved: %v", err)
	}
	if requests != 1 || time.Since(start) > time.Second {
		t.Fatal("retried a terminal transport error")
	}
}

func TestBrowserDskDeadlineIncludesBlockedExpress(t *testing.T) {
	f, a, client, private, _ := browserDskReply(t)
	release := make(chan struct{})
	defer close(release)
	c := dskReplyClient{Client: client, express: func(args ndn.ExpressRArgs) {
		<-release
		args.Callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: fmt.Errorf("closed")})
	}}
	finished := make(chan error, 1)
	go func() { _, err := a.fetchDsk(c, f.workspace, private); finished <- err }()
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(err.Error(), "after 15 seconds") {
			t.Fatalf("blocked request did not preserve its deadline: %v", err)
		}
	case <-time.After(18 * time.Second):
		t.Fatal("a blocked ExpressR call prevented the DSK deadline")
	}
	start := time.Now()
	if _, err := a.fetchDsk(c, f.workspace, private); err == nil || !strings.Contains(err.Error(), "previous DSK client operation") {
		t.Fatalf("another request started while its predecessor remained blocked: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("overlapping blocked retrieval did not fail promptly")
	}
}

func TestBrowserDskWaitsForPersistentResponse(t *testing.T) {
	f, a, client, _, reply := browserDskReply(t)
	api := js.Global().Get("__newPacketStore").Invoke(t.Name())
	store := storage.NewJsStore(api)
	c := dskStoreClient{Client: client, store: store}
	resume := js.Global().Get("__failPacketWrites").Invoke(api)
	pub := reply.Data.Name().At(-2).Val
	group := f.workspace.Append(enc.NewGenericComponent("root"))
	if wire := a.processDskRequest(c, group, pub, a.dsk); wire != nil {
		t.Fatal("reported a DSK response after its IndexedDB transaction failed")
	}
	resume.Invoke()
	wire := a.processDskRequest(c, group, pub, a.dsk)
	if wire == nil {
		t.Fatal("DSK response could not be stored after recovery")
	}
	command, err := spec_repo.ParseRepoCmd(enc.NewWireView(wire), false)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := readSingleData(enc.Wire{command.BlobFetch.Data[0]})
	if err != nil {
		t.Fatal(err)
	}
	store.ClearCache()
	if retained, err := store.Get(data.Name(), false); err != nil || !bytes.Equal(retained, command.BlobFetch.Data[0]) {
		t.Fatalf("DSK response was acknowledged before durable storage: %v", err)
	}
}

func TestBrowserDskStopCancelsPendingResponse(t *testing.T) {
	f, a, client, _, reply := browserDskReply(t)
	group := f.workspace.Append(enc.NewGenericComponent("root"))
	pub := reply.Data.Name().At(-2).Val
	if err := client.Store().Remove(reply.Data.Name()); err != nil {
		t.Fatal(err)
	}
	alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{Name: enc.Name{enc.NewKeywordComponent("owner")}, Svs: ndn_sync.SvSyncOpts{Client: client, GroupPrefix: group, BootTime: 100}})
	if err != nil {
		t.Fatal(err)
	}
	transport := &browserSubscriptionAlo{SvsALO: alo}
	persist := js.FuncOf(func(js.Value, []js.Value) any { return js.Global().Get("Promise").Call("resolve", nil) })
	defer persist.Release()
	api, err := a.SvsAloJs(client, transport, f.workspace, persist.Value, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jsutil.Await(api.Call("subscribe", js.Global().Get("Object").New())); err != nil {
		t.Fatal(err)
	}
	transport.receive(ndn_sync.SvsPub{
		Publisher: issuedCertTestName(t, "/ndn/bob"), BootTime: 10, SeqNum: 1,
		State:   checkpointTransport(t, enc.Name{enc.NewKeywordComponent("owner")}, issuedCertTestName(t, "/ndn/bob")),
		Content: (&tlv.Message{DSKRequest: &tlv.DSKRequest{X25519Pub: pub, Expiry: uint64(time.Now().Add(time.Hour).Unix())}}).Encode(),
	})
	if _, err := jsutil.Await(api.Call("stop")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3200 * time.Millisecond)
	if wire, err := client.Store().Get(reply.Data.Name().Prefix(-1), true); err != nil || len(wire) != 0 {
		t.Fatalf("stopped workspace produced a delayed DSK response: %v", err)
	}
}

type blockingDskStore struct {
	ndn.Store
	entered chan struct{}
	release chan struct{}
}

func (s blockingDskStore) Begin() (ndn.Store, error) {
	tx, err := s.Store.Begin()
	return blockingDskStore{Store: tx, entered: s.entered, release: s.release}, err
}

func (s blockingDskStore) Commit() error {
	close(s.entered)
	<-s.release
	return s.Store.Commit()
}

func TestBrowserDskConcurrentStopsWaitForActiveResponse(t *testing.T) {
	f, a, client, private, reply := browserDskReply(t)
	group, pub := f.workspace.Append(enc.NewGenericComponent("root")), reply.Data.Name().At(-2).Val
	if err := client.Store().Remove(reply.Data.Name()); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	c := dskStoreClient{Client: client, store: blockingDskStore{Store: client.Store(), entered: entered, release: release}}
	alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{Name: enc.Name{enc.NewKeywordComponent("owner")}, Svs: ndn_sync.SvSyncOpts{Client: c, GroupPrefix: group, BootTime: 100}})
	if err != nil {
		t.Fatal(err)
	}
	transport := &browserSubscriptionAlo{SvsALO: alo}
	persist := js.FuncOf(func(js.Value, []js.Value) any { return js.Global().Get("Promise").Call("resolve", nil) })
	defer persist.Release()
	api, err := a.SvsAloJs(c, transport, f.workspace, persist.Value, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jsutil.Await(api.Call("subscribe", js.Global().Get("Object").New())); err != nil {
		t.Fatal(err)
	}
	transport.receive(ndn_sync.SvsPub{
		Publisher: issuedCertTestName(t, "/ndn/bob"), BootTime: 10, SeqNum: 1,
		State:   checkpointTransport(t, enc.Name{enc.NewKeywordComponent("owner")}, issuedCertTestName(t, "/ndn/bob")),
		Content: (&tlv.Message{DSKRequest: &tlv.DSKRequest{X25519Pub: pub, Expiry: uint64(time.Now().Add(time.Hour).Unix())}}).Encode(),
	})
	original := append([]byte(nil), a.dsk...)
	a.dsk = bytes.Repeat([]byte{0x99}, 32)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("delayed response did not begin its storage transaction")
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := jsutil.Await(api.Call("stop")); first <- err }()
	go func() { _, err := jsutil.Await(api.Call("stop")); second <- err }()
	time.Sleep(10 * time.Millisecond)
	select {
	case <-first:
		t.Fatal("first stop returned before the response committed")
	case <-second:
		t.Fatal("concurrent stop returned before the response committed")
	default:
	}
	close(release)
	for _, finished := range []chan error{first, second} {
		select {
		case err := <-finished:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("stop did not finish after the active response completed")
		}
	}
	wire, err := client.Store().Get(reply.Data.Name().Prefix(-1), true)
	if err != nil {
		t.Fatal(err)
	}
	data, covered, err := readSingleData(enc.Wire{wire})
	if err != nil {
		t.Fatal(err)
	}
	fetched := dskReplyClient{Client: client, express: func(args ndn.ExpressRArgs) {
		args.Callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultData, Data: data, SigCovered: covered})
	}}
	key, err := a.fetchDsk(fetched, f.workspace, private)
	if err != nil || !bytes.Equal(key, original) {
		t.Fatalf("delayed response used the next workspace's DSK: %v", err)
	}
}
