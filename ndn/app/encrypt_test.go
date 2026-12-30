//go:build js && wasm

package app

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"reflect"
	"testing"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/ndn/mgmt_2022"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security/signer"
)

type dskTestClient struct {
	ndn.Client
	express  func(ndn.ExpressRArgs)
	validate func(ndn.ValidateExtArgs)
}

func (c dskTestClient) ExpressR(args ndn.ExpressRArgs) { c.express(args) }

func (c dskTestClient) ValidateExt(args ndn.ValidateExtArgs) { c.validate(args) }

func (dskTestClient) SuggestSigner(enc.Name) ndn.Signer { return signer.NewSha256Signer() }

func TestFetchDskRetriesAndValidatesResponse(t *testing.T) {
	wksp, err := enc.NameFromStr("/ndn/alice/dsk-test")
	if err != nil {
		t.Fatal(err)
	}
	root := wksp.Append(enc.NewGenericComponent("root"))
	guestKey, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	guestPublic := guestKey.PublicKey().Bytes()
	wantName := root.Append(enc.NewKeywordComponent("DSK"), enc.NewGenericBytesComponent(guestPublic))
	responder := &App{dsk: bytes.Repeat([]byte{7}, 32)}
	_, wire := responder.processDskRequest(dskTestClient{}, root, guestPublic)
	data, sigCovered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name     string
		failures []ndn.ExpressCallbackArgs
		reject   bool
	}{
		{
			name: "NoRoute and timeout before valid Data",
			failures: []ndn.ExpressCallbackArgs{
				{Result: ndn.InterestResultNack, NackReason: spec.NackReasonNoRoute},
				{Result: ndn.InterestResultTimeout},
			},
		},
		{name: "invalid signature", reject: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			attempts, validations := 0, 0
			client := dskTestClient{
				express: func(args ndn.ExpressRArgs) {
					attempt := attempts
					attempts++
					if attempt > len(test.failures) {
						t.Fatal("lookup retried after receiving Data")
					}
					if !args.Name.Equal(wantName) {
						t.Fatalf("attempt %d used Interest name %s, want %s", attempts, args.Name, wantName)
					}
					if !args.Config.CanBePrefix || !args.Config.MustBeFresh || args.Config.Lifetime.GetOr(0) != 2*time.Second {
						t.Fatalf("attempt %d changed the DSK Interest selectors", attempts)
					}
					if attempt < len(test.failures) {
						args.Callback(test.failures[attempt])
						return
					}
					args.Callback(ndn.ExpressCallbackArgs{
						Result: ndn.InterestResultData, Data: data, RawData: wire, SigCovered: sigCovered,
					})
				},
				validate: func(args ndn.ValidateExtArgs) {
					validations++
					if args.Data != data || !bytes.Equal(args.RawData.Join(), wire.Join()) ||
						!bytes.Equal(args.SigCovered.Join(), sigCovered.Join()) {
						t.Fatal("validation did not receive the response packet")
					}
					args.Callback(!test.reject, nil)
				},
			}

			dsk, err := (&App{}).fetchDsk(client, wksp, guestKey.Bytes())
			if test.reject {
				if dsk != nil || !errors.Is(err, ndn.ErrSecurity) {
					t.Fatalf("rejected response returned a key or wrong error: %v", err)
				}
			} else if err != nil || !bytes.Equal(dsk, responder.dsk) {
				t.Fatalf("did not recover expected DSK: %v", err)
			}
			if attempts != len(test.failures)+1 || validations != 1 {
				t.Fatalf("got %d attempts and %d validations", attempts, validations)
			}
		})
	}
}

type dskTestEngine struct {
	ndn.Engine
	handler     ndn.InterestHandler
	prefix      enc.Name
	events      []string
	onManage    func(string, *mgmt_2022.ControlArgs)
	registerErr error
}

func (e *dskTestEngine) AttachHandler(prefix enc.Name, handler ndn.InterestHandler) error {
	e.events = append(e.events, "attach")
	e.prefix, e.handler = prefix, handler
	return nil
}

func (e *dskTestEngine) DetachHandler(prefix enc.Name) error {
	e.events = append(e.events, "detach")
	if !e.prefix.Equal(prefix) {
		return errors.New("detached a different prefix")
	}
	e.handler = nil
	return nil
}

func (e *dskTestEngine) ExecMgmtCmd(module, command string, args any) (any, error) {
	e.events = append(e.events, module+"/"+command)
	e.onManage(command, args.(*mgmt_2022.ControlArgs))
	if command == "register" {
		return nil, e.registerErr
	}
	return nil, nil
}

func TestServeDskResponseLimitsRouteAndDisablesRepliesOnCancel(t *testing.T) {
	prefix, err := enc.NameFromStr("/ndn/alice/dsk-test/root/32=DSK/exchange")
	if err != nil {
		t.Fatal(err)
	}
	name := prefix.WithVersion(enc.VersionUnixMicro)
	packet, err := spec.Spec{}.MakeData(name, &ndn.DataConfig{}, enc.Wire{[]byte("test response")}, signer.NewSha256Signer())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	engine := &dskTestEngine{}
	checkReply := func(interestName enc.Name, canBePrefix, wantReply bool) {
		t.Helper()
		wire, err := spec.Spec{}.MakeInterest(interestName, &ndn.InterestConfig{CanBePrefix: canBePrefix}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		interest, _, err := spec.Spec{}.ReadInterest(enc.NewWireView(wire.Wire))
		if err != nil {
			t.Fatal(err)
		}
		replied := false
		engine.handler(ndn.InterestHandlerArgs{Interest: interest, Reply: func(wire enc.Wire) error {
			replied = true
			if !bytes.Equal(wire.Join(), packet.Wire.Join()) {
				t.Fatal("handler returned a different packet")
			}
			return nil
		}})
		if replied != wantReply {
			t.Fatalf("Interest %s: reply = %t, want %t", interestName, replied, wantReply)
		}
	}
	engine.onManage = func(command string, args *mgmt_2022.ControlArgs) {
		if !args.Name.Equal(prefix) || args.Origin.GetOr(0) != uint64(mgmt_2022.RouteOriginClient) {
			t.Fatalf("%s called with unexpected DSK route: %s", command, args.Name)
		}
		if command != "register" {
			return
		}
		if !engine.prefix.Equal(prefix) || args.ExpirationPeriod.GetOr(0) != uint64(dskResponseFreshness.Milliseconds()) {
			t.Fatal("wrong handler prefix or route expiration")
		}
		checkReply(prefix, true, true)
		checkReply(name, false, true)
		checkReply(prefix, false, false)
		checkReply(prefix.Prefix(-1).Append(enc.NewGenericComponent("other-exchange")), true, false)
		cancel()
		checkReply(prefix, true, false)
	}

	serveDskResponse(ctx, engine, name, packet.Wire)
	wantEvents := []string{"attach", "rib/register", "rib/unregister", "detach"}
	if !reflect.DeepEqual(engine.events, wantEvents) || engine.handler != nil {
		t.Fatalf("route or handler not cleaned up: %v", engine.events)
	}
	serveDskResponse(ctx, engine, name, packet.Wire)
	if !reflect.DeepEqual(engine.events, wantEvents) {
		t.Fatalf("canceled context registered another route: %v", engine.events)
	}

	t.Run("unregister after a lost register reply", func(t *testing.T) {
		engine := &dskTestEngine{
			onManage:    func(string, *mgmt_2022.ControlArgs) {},
			registerErr: errors.New("register reply lost"),
		}
		serveDskResponse(context.Background(), engine, name, packet.Wire)
		if !reflect.DeepEqual(engine.events, wantEvents) || engine.handler != nil {
			t.Fatalf("route or handler not cleaned up after register error: %v", engine.events)
		}
	})
}
