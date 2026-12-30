//go:build js && wasm

package app

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"fmt"
	math_rand "math/rand/v2"
	"regexp"
	"sync"
	"syscall/js"
	"time"

	"github.com/UCLA-IRL/ownly/ndn/app/tlv"
	"github.com/UCLA-IRL/ownly/ndn/historylog"
	spec_repo "github.com/named-data/ndnd/repo/tlv"
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
	"github.com/named-data/ndnd/std/object"
	"github.com/named-data/ndnd/std/security"
	sig "github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	"github.com/named-data/ndnd/std/types/optional"
	jsutil "github.com/named-data/ndnd/std/utils/js"
)

const (
	// TODO: find optimal value
	SnapshotThreshold = 100

	// Bound missing-key recovery so a peer cannot retain publications forever.
	maxPendingDecryptPubs = 256
	maxPendingDecryptAge  = 10 * time.Minute
)

// TODO: change this
var repoName, _ = enc.NameFromStr("/ndn/edu/ucla/ndnd/repo")

// TODO: this is testbed configuration
var multicastPrefix, _ = enc.NameFromStr("/ndn/multicast")

// Advertise file hint support to the TypeScript client.
const fileForwardingHint = true

//go:embed schema.tlv
var SchemaBytes []byte

// JoinWorkspace joins the workspace with the given name.
// If the workspace does not exist, it will be created if create is true.
func (a *App) JoinWorkspace(wkspStr_ string, create bool, payload []byte) (wkspStr string, err error) {
	wkspName, err := enc.NameFromStr(wkspStr_)
	if err != nil {
		return
	}
	wkspStr = wkspName.String()

	// Connect to network
	if err = a.WaitForConnectivity(time.Second * 5); err != nil {
		return
	}

	// TODO: fetch workspace "metadata" and check for existence
	// If not existing, check the create flag and proceed

	// Get a valid identity key to sign the certificate. For new workspaces
	// (`create=true`) the signer is always a regular self-signed identity
	// cert. For joining an existing workspace, fast-join participants get
	// their owner-signed ephemeral cert back from the local keychain; legacy
	// participants fall back to a regular self-signed identity cert.
	var idSigner ndn.Signer
	var fastJoin bool
	if create {
		idSigner, err = a.getIdentitySigner()
	} else {
		idSigner, fastJoin, err = a.getIdentitySignerForWorkspace(wkspName)
	}
	if err != nil {
		return
	}

	// Check if the workspace is outside our namespace. Legacy joins fetch and
	// cache the cross-schema invitation; fast joins already imported their
	// owner-signed ephemeral cert locally.
	idName, _ := security.GetIdentityFromKeyName(idSigner.KeyName())
	if !idName.IsPrefix(wkspName) {
		// Check if we are allowed to create the workspace
		if create {
			err = fmt.Errorf("cannot create workspace outside your namespace: %s", idName)
			return
		}

		if fastJoin {
			log.Info(a, "Using local fast-join authority", "name", wkspStr, "identity", idName)
		} else {
			// Other namespace - check for invitation
			inviteName := wkspName.
				Append(enc.NewKeywordComponent("boot")).
				Append(enc.NewKeywordComponent("INVITE")).
				Append(idName...)

			accessRequestPrefix, _ := enc.NameFromStr(wkspStr)

			// Name to request access from workspace initiator
			accessRequestName := accessRequestPrefix.
				Append(enc.NewKeywordComponent("boot")).
				Append(enc.NewKeywordComponent("INVITE")).
				Append(idName...)

			if invitationBytes, _ := a.store.Get(inviteName, true); invitationBytes != nil {
				log.Info(a, "Using local workspace invitation", "name", wkspStr, "invite", inviteName)
			} else {
				// Fetch the invitation from the repo
				log.Info(a, "Fetching workspace invite from repo", "name", inviteName)
				ch := make(chan ndn.ExpressCallbackArgs)
				object.ExpressR(a.engine, ndn.ExpressRArgs{
					Name: inviteName,
					Config: &ndn.InterestConfig{
						MustBeFresh:    true,
						CanBePrefix:    true,
						ForwardingHint: []enc.Name{repoName},
					},
					Retries:  1,
					Callback: func(args ndn.ExpressCallbackArgs) { ch <- args },
				})
				args := <-ch
				if args.Result != ndn.InterestResultData {
					// If the invite is not found, request access from the workspace initiator
					log.Info(a, "Fetching workspace invite from initiator", "name", inviteName)
					ch2 := make(chan ndn.ExpressCallbackArgs)
					object.ExpressR(a.engine, ndn.ExpressRArgs{
						Name: accessRequestName,
						Config: &ndn.InterestConfig{
							MustBeFresh: true,
							CanBePrefix: true,
						},
						Retries:  20,
						Callback: func(args ndn.ExpressCallbackArgs) { ch2 <- args },
					})
					args = <-ch2

					if args.Result != ndn.InterestResultData {
						// Failed if both attempts do not return data
						err = fmt.Errorf("failed to get invitation, make sure %s is invited to %s (%s)",
							idName, wkspName, args.Result)
						return
					}
				}

				// TODO: validate the invitation itself
				invitation := args.RawData
				invitationData, _, _ := spec.Spec{}.ReadData(enc.NewWireView(invitation))
				a.store.Put(invitationData.Name(), invitation.Join())

				log.Info(a, "Got workspace invitation", "name", wkspStr, "invite", args.Data.Name())
			}
		}
	} else {
		log.Info(a, "Joining workspace in own namespace", "name", wkspStr)
	}

	// Stash optional app payload so GetWorkspace can publish it in boot sync.
	if len(payload) == 0 {
		delete(a.joinPayloads, wkspStr)
	} else {
		a.joinPayloads[wkspStr] = payload
	}
	return
}

// IsWorkspaceOwner returns true if the current identity has owner permissions.
func (a *App) IsWorkspaceOwner(wkspStr string) (bool, error) {
	wkspName, err := enc.NameFromStr(wkspStr)
	if err != nil {
		return false, err
	}

	idSigner, err := a.getIdentitySigner()
	if err != nil {
		return false, err
	}

	// Currently this only checks if the workspace is in the identity namespace, but in the
	// future it should check for actual delegation (valid signer)
	// We don't support any owner-level delegation yet.
	idName, _ := security.GetIdentityFromKeyName(idSigner.KeyName())
	return idName.IsPrefix(wkspName), nil
}

// onAccessRequest handles incoming access requests if the user is owner of the workspace.
func (a *App) onAccessRequest(args ndn.InterestHandlerArgs) {
	interest := args.Interest

	// Reply with stored invitation. Interest may come from repo or new comer
	inviteBytes, _ := a.store.Get(interest.Name(), true)
	if inviteBytes != nil {
		if err := args.Reply(enc.Wire{inviteBytes}); err != nil {
			log.Warn(a, "Failed to reply with stored invitation", "name", interest.Name(), "err", err)
		}
		return
	}

	// Get list of access requests, add the new one if not a duplicate
	access_requests := js.Global().Get("_access_requests")
	name := interest.Name()
	requester := ""
	wksp := ""
	for c := 0; c < name.EncodingLength(); c++ {
		if name[c].Equal(enc.NewKeywordComponent("INVITE")) {
			requester = name[c+1:].String()
			wksp = name[:c-1].String()
			break
		}
	}

	r := 0
	duplicate := false

	for r < access_requests.Length() {
		if access_requests.Index(r).Index(0).Equal(js.ValueOf(wksp)) &&
			access_requests.Index(r).Index(1).Equal(js.ValueOf(requester)) {

			duplicate = true
		}
		r++
	}

	log.Info(nil, "Received access request", "requester", requester, "duplicate", duplicate)

	if !duplicate {
		wksp_data := append(make([]interface{}, 0), wksp, requester, false) // Creates an array of the wksp name and requester to pass to JS
		access_requests.Call("push", js.ValueOf(wksp_data))

		js.Global().Set("_access_requests", access_requests)

		log.Info(nil, "Access requests:", "requests", access_requests)
	}

}

func (a *App) resetWorkspaceKeys() {
	a.psk = nil
	a.dsk = nil
	a.aes = nil
	a.sessionId = ""
	a.keyRing = nil
}

// GetWorkspace returns a JS object representing the workspace with the given name.
func (a *App) GetWorkspace(groupStr string, allowMissingHistory bool) (api js.Value, err error) {
	if err = a.promoteIdentityAnchors(); err != nil {
		return
	}

	wkspName, _ := enc.NameFromStr(groupStr)

	// Get identity key to use. The fast-join bool is captured for symmetry
	// with JoinWorkspace; GetWorkspace's participant path detects fast-join
	// via the absence of a cross-schema invitation wire (see below).
	identitySigner, _, err := a.getIdentitySignerForWorkspace(wkspName)
	if err != nil {
		return
	}
	idName, _ := security.GetIdentityFromKeyName(identitySigner.KeyName())
	// Get testbed key to sign NFD management commands
	testbedSigner, _ := a.GetTestbedKey()
	if testbedSigner == nil {
		err = fmt.Errorf("No valid testbed key found")
		return
	}
	a.SetCmdKey(testbedSigner)

	// Announce testbed key prefix for mgmt/repo operations
	capture, err := a.historyCapture(idName)
	if err != nil {
		return api, err
	}
	client, err := a.historyReader(object.NewClient(a.engine, a.store, a.trust), idName, allowMissingHistory)
	if err != nil {
		return api, err
	}
	historyReader := client
	client = historylog.WrapClient(client, capture)

	detectUser := wkspName.Append(enc.NewKeywordComponent("KD"))
	detectRoot := wkspName.Append(enc.NewKeywordComponent("RD"))
	userSigner := a.trust.Suggest(detectUser)
	rootSigner := a.trust.Suggest(detectRoot)
	var nodeName enc.Name
	var preCertWire enc.Wire
	var identityCertWire enc.Wire
	var joinPayload []byte
	var bootSyncFunc func() error

	isOwner, _ := a.IsWorkspaceOwner(wkspName.String())
	if isOwner {
		nodeName, _ = enc.NameFromStr("32=owner")
		if rootSigner == nil || userSigner == nil {
			rootSigner, userSigner, err = a.setupOwner(wkspName, identitySigner)
			if err != nil {
				err = fmt.Errorf("Failed to setup workspace anchor and owner: %w", err)
				return
			}
		}
		bootSyncFunc = func() error {
			return a.StartBootSyncOwner(client, wkspName, rootSigner)
		}
	} else {
		nodeName = idName
		// Check local invitation first. The cross-schema invitation wire is
		// only present for legacy invites (published via sign_and_pub_invitation);
		// fast-join participants don't have one and proceed directly to
		// signPreCert with no CrossSchema attached (the regular schema rule
		// #user_precert <= #userid_cert | #ephemeral_cert validates the precert
		// via the trust-schema path).
		inviteName := wkspName.
			Append(enc.NewKeywordComponent("boot")).
			Append(enc.NewKeywordComponent("INVITE")).
			Append(idName...)
		invitation, _ := client.Store().Get(inviteName, true)
		// invitation may be nil for fast-join participants.
		// Prepare wksp user key
		if userSigner == nil {
			detect := wkspName.Append(enc.NewKeywordComponent("PD"))
			preUserSigner := a.trust.Suggest(detect)
			if preUserSigner != nil {
				preCertBytes, _ := a.store.Get(preUserSigner.KeyLocator(), true)
				preCertWire = enc.Wire{preCertBytes}

			} else {
				preCertWire, userSigner, err = a.signPreCert(wkspName, identitySigner, enc.Wire{invitation})
				if err != nil {
					err = fmt.Errorf("Failed to sign precert")
					return
				}
			}
		}
		// User always willing to help
		// Resolve the participant's IDCERT (self-signed /identity/<ver>)
		// separately from the fast-join signer. The fast-join signer (used
		// for signPreCert above) chains to the owner via the ephemeral cert,
		// but for the BootJoin payload we want the participant's own
		// /identity/<ver> cert so the owner can ingest it as a peer in the
		// Authenticated Peers UI.
		if wire, _, certErr := a.localIdCertWire(); certErr == nil {
			identityCertWire = wire
		} else {
			log.Warn(a, "Participant has no local IDCERT for boot join; falling back to fast-join cert", "err", certErr)
			certName := identitySigner.KeyLocator()
			if len(certName) == 0 || certName.Equal(identitySigner.KeyName()) {
				certName, err = a.identityCertNameForSigner(identitySigner)
			}
			if err == nil {
				if wire, _, certErr := a.certWireByName(certName); certErr == nil {
					identityCertWire = wire
				} else {
					log.Warn(a, "Failed to load participant identity cert for boot join", "name", certName, "err", certErr)
				}
			} else {
				log.Warn(a, "Failed to find participant identity cert for boot join", "err", err)
				err = nil
			}
		}
		joinPayload = a.joinPayloads[wkspName.String()]
		bootSyncFunc = func() error {
			return a.StartBootSyncParticipant(client, wkspName, idName, preCertWire, identityCertWire, joinPayload)
		}
	}

	// Announce testbed key prefix and wksp key prefix
	a.announceKeyPrefix(announceKeyPrefixArgs{
		Client:    client,
		Workspace: wkspName,
		Testbed:   testbedSigner,
		Root:      rootSigner,
		User:      userSigner,
		IsOwner:   isOwner,
	})
	// Reorder function calls to ensure key prefixes get registered first
	time.Sleep(100 * time.Millisecond)
	if err = bootSyncFunc(); err != nil {
		err = fmt.Errorf("Failed to start boot sync: %w", err)
		return
	}

	a.resetWorkspaceKeys()

	// After bootstrapping
	// Watch for directed request interests used by SOS and MLS reset.
	var refreshReqPrefix enc.Name
	exportWorkspaceCert := func() ([]byte, error) {
		signer := a.trust.Suggest(wkspName.Append(enc.NewKeywordComponent("KD")))
		if signer == nil {
			return nil, fmt.Errorf("workspace certificate not ready")
		}

		certName := signer.KeyLocator()
		if certName == nil {
			return nil, fmt.Errorf("workspace signer missing key locator")
		}

		wire, _ := a.store.Get(certName, false)
		if wire == nil && len(certName) > 0 {
			wire, _ = a.store.Get(certName.Prefix(-1), true)
		}
		if wire == nil {
			return nil, fmt.Errorf("workspace certificate not found in store")
		}

		return wire, nil
	}

	var workspaceJs map[string]any
	publishInvitation := func(invitee enc.Name) (enc.Wire, error) {
		// Make the invitation name under boot sync group:
		// /<wksp>/32=boot/32=INVITE/<invitee>/v=<time>
		inviteName := wkspName.
			Append(enc.NewKeywordComponent("boot")).
			Append(enc.NewKeywordComponent("INVITE")).
			Append(invitee...).
			WithVersion(enc.VersionUnixMicro)

		// Make sure we can make this invitation
		signer := client.SuggestSigner(inviteName)
		if signer == nil {
			return nil, fmt.Errorf("No valid signing key for invitation")
		}
		preCertNameRule := wkspName.
			Append(invitee...).
			Append(enc.NewGenericComponent("KEY")).
			Append(enc.NewGenericComponent("_")).
			Append(enc.NewGenericComponent("pre"))

		wire, err := trust_schema.SignCrossSchema(trust_schema.SignCrossSchemaArgs{
			Name:   inviteName,
			Signer: signer,
			Content: trust_schema.CrossSchemaContent{
				SimpleSchemaRules: []*trust_schema.SimpleSchemaRule{{
					NamePrefix: preCertNameRule,
					KeyLocator: &spec.KeyLocator{
						Name: invitee.Append(enc.NewGenericComponent("KEY")),
					},
				}},
			},
			NotBefore: time.Now().Add(-time.Hour),
			NotAfter:  time.Now().AddDate(50, 0, 0), // for now
			// Persist the returned wire before making it available for publication.
		})
		if err != nil {
			return nil, err
		}
		// Publish invitation to boot group with encapsulated Data so repo can store it immediately
		if err = historylog.PersistProducedData(client, wire); err != nil {
			return nil, err
		}
		if a.bootSyncSession != nil && a.bootSyncSession.alo != nil {
			cmd := spec_repo.RepoCmd{
				BlobFetch: &spec_repo.BlobFetch{
					Data: [][]byte{wire.Join()},
				},
			}
			if err := a.publishBoot(cmd.Encode()); err != nil {
				return nil, err
			}
		} else {
			return nil, fmt.Errorf("Boot Sync hasn't started yet")
		}
		return wire, nil
	}

	workspaceJs = map[string]any{
		// name: string;
		// Expose the real identity name to JS. The boot/SVS node label may be
		// "32=owner", which is not a signer identity and must not be used for
		// trust-schema-bound request naming such as SOS refresh requests.
		"name": js.ValueOf(idName.String()),

		// group: string;
		"group": js.ValueOf(wkspName.String()),

		// export_workspace_cert(): Promise<Uint8Array>;
		"export_workspace_cert": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			wire, err := exportWorkspaceCert()
			if err != nil {
				return nil, err
			}
			return jsutil.SliceToJsArray(wire), nil
		}),

		// set_encrypt_keys(psk: Uint8Array, dsk: Uint8Array): Promise<void>;
		"set_encrypt_keys": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			a.psk = jsutil.JsArrayToSlice(p[0])
			a.dsk = jsutil.JsArrayToSlice(p[1])
			if len(a.psk) == 0 || len(a.dsk) == 0 {
				return nil, fmt.Errorf("invalid keys")
			}

			symKey, err := hkdfSha256(append(a.psk, a.dsk...))
			if err != nil {
				return nil, err
			}
			// set Session ID to a static number for legacy path
			a.sessionId = LegacySessionID
			if err := a.installEncryptKey(a.sessionId, symKey); err != nil {
				return nil, err
			}

			return nil, nil
		}),

		// set_encrypt_key(sessionId: string, key: Uint8Array): Promise<void>;
		"set_encrypt_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			sessionID := p[0].String()
			key := jsutil.JsArrayToSlice(p[1])
			if sessionID == "" || len(key) == 0 {
				return nil, fmt.Errorf("invalid key")
			}

			if err := a.installEncryptKey(sessionID, key); err != nil {
				return nil, err
			}
			a.sessionId = sessionID
			return nil, nil
		}),

		// start(): Promise<void>;
		"start": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if err := client.Start(); err != nil {
				return nil, err
			}
			return nil, nil
		}),

		// wait_user_key(): Promise<void>;
		"wait_user_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return nil, a.WaitUserKey(wkspName.String())
		}),

		// stop(): Promise<void>;
		"stop": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(refreshReqPrefix) > 0 {
				_ = a.engine.DetachHandler(refreshReqPrefix)
				client.WithdrawPrefix(refreshReqPrefix, nil)
			}

			if err := client.Stop(); err != nil {
				return nil, err
			}
			bootGroup := wkspName.Append(enc.NewKeywordComponent("boot"))
			if a.bootSyncSession != nil && a.bootSyncSession.group.Equal(bootGroup) && a.bootSyncSession.alo != nil {
				_ = a.bootSyncSession.alo.Stop()
				routes := []enc.Name{
					a.bootSyncSession.alo.SyncPrefix(),
					a.bootSyncSession.alo.DataPrefix(),
				}
				for _, route := range routes {
					client.WithdrawPrefix(route, nil)
				}
				delete(a.bootSyncs, "boot-owner:"+bootGroup.String())
				delete(a.bootSyncs, "boot-pub:"+bootGroup.String())
				a.bootSyncSession = nil
			}
			jsutil.ReleaseMap(workspaceJs)
			return nil, nil
		}),

		// produce(name: string, data: Uint8Array): Promise<void>;
		"produce": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			name, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}

			data := jsutil.JsArrayToSlice(p[1])
			// A retry after a failed BlobFetch must reuse immutable signed Data.
			if len(p) > 2 && p[2].Truthy() {
				exists, err := hasFirstSegment(client.Store(), name)
				if err != nil {
					return nil, err
				}
				if exists {
					stored, signer, err := signedObject(historyReader, name, nil, false)
					if err != nil {
						return nil, err
					}
					if signer != wkspName.String()+nodeName.String() || !bytes.Equal(stored.Join(), data) {
						return nil, fmt.Errorf("conflicting stored object: %s", name)
					}
					return nil, nil
				}
			}
			_, err = client.Produce(ndn.ProduceArgs{Name: name, Content: enc.Wire{data}})

			return nil, err
		}),

		// Optional signed reads return the verified workspace identity.
		"consume": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			name, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}

			ch := make(chan ndn.ConsumeState)
			args := ndn.ConsumeExtArgs{
				Name: name, TryStore: true,
				Callback: func(state ndn.ConsumeState) { ch <- state },
			}
			if len(p) > 1 && p[1].Type() == js.TypeString {
				source, err := enc.NameFromStr(p[1].String())
				if err != nil || !wkspName.IsPrefix(name) || len(name) <= len(wkspName)+1 {
					return nil, fmt.Errorf("invalid project file name")
				}
				group := name.Prefix(len(wkspName) + 1)
				if !group.IsPrefix(source) || len(source) < len(group)+2 || !source.At(-1).IsTimestamp() ||
					!sharedObjectSuffix(name[len(group):]) {
					return nil, fmt.Errorf("invalid project object source")
				}
				args.ForwardingHint = []enc.Name{source}
			}
			if len(p) > 2 && p[2].Type() == js.TypeString {
				data, signer, err := signedObject(historyReader, name, args.ForwardingHint, p[2].String() == "header")
				if history, ok := historyReader.(*historyExpiryClient); ok {
					history.observeFetch(&args, err)
				}
				if err != nil {
					return nil, err
				}
				return js.ValueOf(map[string]any{"name": name.String(), "data": jsutil.SliceToJsArray(data.Join()), "signer": signer}), nil
			}
			client.ConsumeExt(args)
			state := <-ch
			if err := state.Error(); err != nil {
				return nil, err
			}

			return js.ValueOf(map[string]any{
				"data": jsutil.SliceToJsArray(state.Content().Join()),
				"name": js.ValueOf(state.Name().String()),
			}), nil
		}),

		// set_on_refresh_req(responder: string, cb: (requestId: string, requester: string) => Promise<void>): Promise<void>;
		"set_on_refresh_req": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			responderName, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			cb := p[1]
			if cb.Type() != js.TypeFunction {
				return nil, fmt.Errorf("refresh request callback must be a function")
			}

			if len(refreshReqPrefix) > 0 {
				_ = a.engine.DetachHandler(refreshReqPrefix)
				client.WithdrawPrefix(refreshReqPrefix, nil)
			}

			nextRefreshReqPrefix := wkspName.
				Append(enc.NewGenericComponent("root")).
				Append(enc.NewKeywordComponent("REFRESH_REQ")).
				Append(responderName...)

			refreshReqPrefix = nextRefreshReqPrefix

			if err := a.engine.AttachHandler(refreshReqPrefix, func(args ndn.InterestHandlerArgs) {
				name := args.Interest.Name()

				if len(name) < len(refreshReqPrefix)+2 {
					log.Warn(nil, "Invalid refresh request name", "name", name)
					return
				}

				requestId := name[len(refreshReqPrefix)].String()
				requester := name[len(refreshReqPrefix)+1:].String()

				go func() {
					replyStatus := func(status string) {
						signer := client.SuggestSigner(name)
						if signer == nil {
							log.Warn(nil, "No signer for refresh response", "name", name, "status", status)
							return
						}

						data, err := spec.Spec{}.MakeData(
							name,
							&ndn.DataConfig{
								Freshness: optional.Some(time.Second),
							},
							enc.Wire{[]byte(status)},
							signer,
						)
						if err != nil {
							log.Warn(nil, "Failed to make refresh response", "err", err, "status", status)
							return
						}

						if err := args.Reply(data.Wire); err != nil {
							log.Warn(nil, "Failed to reply to refresh request", "err", err, "status", status)
						}
					}

					_, err := jsutil.Await(cb.Invoke(
						js.ValueOf(requestId),
						js.ValueOf(requester),
					))
					if err != nil {
						log.Warn(nil, "Refresh request callback failed", "err", err)
						replyStatus("fail")
						return
					}

					replyStatus("ok")
				}()
			}); err != nil {
				return nil, err
			}

			client.AnnouncePrefix(ndn.Announcement{
				Name:    refreshReqPrefix,
				Expose:  true,
				OnError: nil,
			})

			return nil, nil
		}),

		// send_refresh_req(name: string): Promise<"ok" | "fail">;
		"send_refresh_req": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			name, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}

			type refreshResult struct {
				status string
				err    error
			}
			ch := make(chan refreshResult, 1)
			client.ExpressR(ndn.ExpressRArgs{
				Name: name,
				Config: &ndn.InterestConfig{
					MustBeFresh: true,
					Lifetime:    optional.Some(5 * time.Second),
				},
				Retries: 2,
				Callback: func(args ndn.ExpressCallbackArgs) {
					if args.Result == ndn.InterestResultError {
						ch <- refreshResult{err: fmt.Errorf("refresh request failed: %w", args.Error)}
						return
					}
					if args.Result != ndn.InterestResultData {
						ch <- refreshResult{err: fmt.Errorf("refresh request failed with result: %s", args.Result)}
						return
					}

					client.ValidateExt(ndn.ValidateExtArgs{
						Data:       args.Data,
						RawData:    args.RawData,
						SigCovered: args.SigCovered,
						Callback: func(valid bool, err error) {
							if !valid {
								if err != nil {
									ch <- refreshResult{err: fmt.Errorf("invalid refresh response: %w", err)}
								} else {
									ch <- refreshResult{err: fmt.Errorf("invalid refresh response")}
								}
								return
							}

							status := string(args.Data.Content().Join())
							if status != "ok" && status != "fail" {
								ch <- refreshResult{err: fmt.Errorf("invalid refresh response status: %q", status)}
								return
							}

							ch <- refreshResult{status: status}
						},
					})
				},
			})

			result := <-ch
			if result.err != nil {
				return nil, result.err
			}
			return js.ValueOf(result.status), nil
		}),

		"get_history_failures": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if observed, ok := historyReader.(*historyExpiryClient); ok {
				return js.ValueOf(observed.fetchDiagnostics()), nil
			}
			return js.ValueOf(map[string]any{"available": false, "failures": []any{}}), nil
		}),

		// svs_alo(group, state, persist_state, publisher): Promise<SvsAloApi>;
		"svs_alo": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			svsAloGroup, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}

			// Parse initial state
			var stateWire enc.Wire = nil
			if !p[1].IsUndefined() {
				stateWire = enc.Wire{jsutil.JsArrayToSlice(p[1])}
			}

			publisher := p[3]
			if saved := publisher.Get("state"); !saved.IsUndefined() {
				stateWire, err = ndn_sync.RestorePublisher(stateWire, enc.Wire{jsutil.JsArrayToSlice(saved)})
				if err != nil {
					return nil, err
				}
			}

			// Create new SVS ALO instance
			svsAlo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{
				Name:         nodeName,
				InitialState: stateWire,
				Unordered:    true,
				Svs: ndn_sync.SvSyncOpts{
					Client:      client,
					GroupPrefix: svsAloGroup,
				},

				Snapshot: &ndn_sync.SnapshotNodeHistory{
					Client:    client,
					Threshold: SnapshotThreshold,
					Compress:  a.CompressSnapshotYjs,
				},

				MulticastPrefix: multicastPrefix,
			})
			if err != nil {
				return nil, err
			}

			checkpoint, err := ndn_sync.NewCheckpoint(stateWire, func(state enc.Wire) error {
				_, err := jsutil.Await(p[2].Invoke(jsutil.SliceToJsArray(state.Join())))
				return err
			})
			if err != nil {
				return nil, err
			}
			// ALO publishes through the wrapped client. Its subscriber needs the fetch diagnostics.
			return a.SvsAloJs(historyReader, svsAlo, publisher.Get("persist"), checkpoint)
		}),

		// sign_and_pub_invitation(invitee: string): Promise<Uint8Array>;
		"sign_and_pub_invitation": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			invitee, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}

			wire, err := publishInvitation(invitee)
			if err != nil {
				return nil, err
			}
			return jsutil.SliceToJsArray(wire.Join()), nil
		}),

		// forget_peer_identity(invitee: string): Promise<void>;
		"forget_peer_identity": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			invitee, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			if !isOwner {
				return nil, fmt.Errorf("Only owner can forget peer identities")
			}
			bootGroup := wkspName.Append(enc.NewKeywordComponent("boot"))
			return nil, a.forgetPeerIdentityForGroup(invitee, bootGroup, nil)
		}),

		// make_fast_join_invitation(invitee: string): Promise<FastJoinInvitation>;
		"make_fast_join_invitation": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			invitee, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			if !isOwner {
				return nil, fmt.Errorf("Only owner can create fast join invitations")
			}

			fast, err := a.makeFastJoinIdentity(wkspName, invitee, identitySigner)
			if err != nil {
				return nil, err
			}
			bootGroup := wkspName.Append(enc.NewKeywordComponent("boot"))
			a.publishPendingBootFastJoinCerts()
			a.ExecWithConnectivity(func() {
				var dataPrefix enc.Name
				if a.bootSyncSession != nil && a.bootSyncSession.alo != nil && a.bootSyncSession.group.Equal(bootGroup) {
					dataPrefix = a.bootSyncSession.alo.DataPrefix()
				}
				a.NotifyRepoJoin(client, bootGroup, dataPrefix, false)
			})
			// Fast-join bundles do NOT carry a cross-schema invitation wire.
			// The ephemeral cert chains to the owner's #ownerid_cert (a trust
			// anchor on the invitee side via PromoteAnchor), so the regular
			// schema rule #user_precert <= #userid_cert | #ephemeral_cert
			// validates the precert without needing a fallback cross-schema.
			// Legacy invites still go through sign_and_pub_invitation +
			// signPreCert with the cross-schema attached, for backward
			// compatibility with the pre-fast-join flow.
			return fast.toJs(), nil
		}),

		// wait_for_dsk(key: Uint8Array): Promise<Uint8Array>;
		"wait_for_dsk": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			dsk, err := a.fetchDsk(client, wkspName, jsutil.JsArrayToSlice(p[0]))
			if err != nil {
				return nil, err
			}
			return jsutil.SliceToJsArray(dsk), nil
		}),
	}

	return js.ValueOf(workspaceJs), nil
}

type announceKeyPrefixArgs struct {
	Client    ndn.Client
	Workspace enc.Name
	Testbed   ndn.Signer
	Root      ndn.Signer
	User      ndn.Signer
	IsOwner   bool
}

func (a *App) announceKeyPrefix(args announceKeyPrefixArgs) {
	if args.User == nil || args.Testbed == nil {
		return
	}

	routes := []enc.Name{args.Testbed.KeyName(), args.User.KeyName()}
	// The repo uses command/config names as certificate forwarding hints.
	identity := args.Testbed.KeyName().Prefix(-2)
	routes = append(routes,
		identity.Append(enc.NewKeywordComponent("repo")),
		identity.Append(enc.NewKeywordComponent("repo-security")),
	)
	if args.IsOwner {
		accessRequestPrefix := args.Workspace.
			Append(enc.NewKeywordComponent("boot")).
			Append(enc.NewKeywordComponent("INVITE"))
		routes = append(routes, accessRequestPrefix)
		a.engine.AttachHandler(accessRequestPrefix, a.onAccessRequest)
		if args.Root != nil {
			routes = append(routes, args.Root.KeyName())
		}
	}

	for _, route := range routes {
		args.Client.AnnouncePrefix(ndn.Announcement{
			Name:   route,
			Expose: true,
			OnError: func(err error) {
				log.Warn(a, "Failed to announce prefix", "prefix", route, "err", err)
			},
		})
	}
}

func (a *App) signPreCert(wkspName enc.Name, identitySigner ndn.Signer, invitation enc.Wire) (enc.Wire, ndn.Signer, error) {
	// Generate key and certificate for this workspace
	idName, err := security.GetIdentityFromKeyName(identitySigner.KeyName())
	if err != nil {
		return nil, nil, err
	}
	userName := wkspName.Append(idName...)
	userKeyName := security.MakeKeyName(userName)
	userSigner, err := sig.KeygenEcc(userKeyName, elliptic.P256())
	if err != nil {
		return nil, nil, err
	}

	// Get key secret to sign certificate
	userSecret, err := sig.MarshalSecretToData(userSigner)
	if err != nil {
		return nil, userSigner, err
	}

	// Create certificate for this workspace
	// TODO: limit validity to same as invite validity
	signerName := identitySigner.KeyName()
	identityCertName := identitySigner.KeyLocator()
	if len(identityCertName) == 0 || identityCertName.Equal(signerName) {
		identityCertName, err = a.identityCertNameForSigner(identitySigner)
		if err != nil {
			return nil, userSigner, err
		}
	}
	identityCtxSigner := sig.WithKeyLocator(identitySigner, identityCertName)
	preCertWire, err := security.SignCert(security.SignCertArgs{
		Data:        userSecret,
		Signer:      identityCtxSigner,
		IssuerId:    enc.NewGenericComponent("pre"),
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().AddDate(0, 0, 14), // for two weeks
		CrossSchema: invitation,
	})
	if err != nil {
		return nil, userSigner, err
	}

	// Insert key and certificate into keychain
	if err = a.persistIdentityHistory(identitySigner, preCertWire); err != nil {
		return nil, userSigner, err
	}
	if err = a.keychain.InsertKey(userSigner); err != nil {
		return preCertWire, userSigner, err
	}
	if err = a.keychain.InsertCert(preCertWire.Join()); err != nil {
		return preCertWire, userSigner, err
	}
	return preCertWire, userSigner, nil
}

type fastJoinIdentity struct {
	OwnerCert       []byte
	EphemeralSecret []byte
	EphemeralCert   []byte
	// InviteeIdentity is the NDN name the inviter designated for this
	// fast-join invitation. Carried alongside the cert so the invitee can
	// display it without parsing the cert wire themselves.
	InviteeIdentity string
}

func (f fastJoinIdentity) toJs() map[string]any {
	return map[string]any{
		"owner_cert":       jsutil.SliceToJsArray(f.OwnerCert),
		"ephemeral_secret": jsutil.SliceToJsArray(f.EphemeralSecret),
		"ephemeral_cert":   jsutil.SliceToJsArray(f.EphemeralCert),
		"invitee_identity": f.InviteeIdentity,
	}
}

func (a *App) certWireByName(name enc.Name) (enc.Wire, ndn.Data, error) {
	if len(name) == 0 {
		return nil, nil, fmt.Errorf("empty certificate name")
	}
	wireBytes, _ := a.store.Get(name, false)
	if wireBytes == nil {
		wireBytes, _ = a.store.Get(name.Prefix(-1), true)
	}
	if wireBytes == nil {
		return nil, nil, fmt.Errorf("certificate not found: %s", name)
	}
	data, _, err := spec.Spec{}.ReadData(enc.NewWireView(enc.Wire{wireBytes}))
	if err != nil {
		return nil, nil, err
	}
	return enc.Wire{wireBytes}, data, nil
}

func (a *App) makeFastJoinIdentity(wkspName, invitee enc.Name, ownerIdentitySigner ndn.Signer) (fastJoinIdentity, error) {
	if ownerIdentitySigner == nil {
		return fastJoinIdentity{}, fmt.Errorf("No owner identity signer")
	}

	keyName := security.MakeKeyName(invitee)
	ephemeralSigner, err := sig.KeygenEcc(keyName, elliptic.P256())
	if err != nil {
		return fastJoinIdentity{}, err
	}

	ownerCertName, err := a.identityCertNameForSigner(ownerIdentitySigner)
	if err != nil {
		return fastJoinIdentity{}, err
	}
	ownerCertWire, _, err := a.certWireByName(ownerCertName)
	if err != nil {
		return fastJoinIdentity{}, err
	}

	certWire, certData, err := a.makeOwnerSignedIdentityCert(ephemeralSigner, ownerIdentitySigner, ownerCertName)
	if err != nil {
		return fastJoinIdentity{}, err
	}

	secretWire, err := sig.MarshalSecret(ephemeralSigner)
	if err != nil {
		return fastJoinIdentity{}, err
	}

	bootGroup := wkspName.Append(enc.NewKeywordComponent("boot"))
	if err := a.forgetFastJoinCertForGroup(invitee, bootGroup, certData.Name()); err != nil {
		return fastJoinIdentity{}, err
	}

	_, err = a.rememberFastJoinCert(certWire.Join(), peerCertImportOpts{
		Published: false,
		Group:     bootGroup,
	})
	if err != nil {
		return fastJoinIdentity{}, err
	}

	return fastJoinIdentity{
		OwnerCert:       ownerCertWire.Join(),
		EphemeralSecret: secretWire.Join(),
		EphemeralCert:   certWire.Join(),
		InviteeIdentity: invitee.String(),
	}, nil
}

func (a *App) setupOwner(wkspName enc.Name, identitySigner ndn.Signer) (ndn.Signer, ndn.Signer, error) {
	if identitySigner == nil {
		return nil, nil, fmt.Errorf("No identity signer")
	}
	// Prepare identitySigner
	identityKeylocator, err := a.identityCertNameForSigner(identitySigner)
	if err != nil {
		return nil, nil, fmt.Errorf("Find identity certificate: %w", err)
	}
	identityCtxSigner := sig.WithKeyLocator(identitySigner, identityKeylocator)

	// Generate a trust anchor key
	rootKeyName := security.MakeKeyName(wkspName)
	rootSigner, err := sig.KeygenEcc(rootKeyName, elliptic.P256())
	if err != nil {
		return nil, nil, fmt.Errorf("Generate root key: %w", err)
	}
	rootKeylocator := rootSigner.KeyName().Append(enc.NewGenericComponent("self"))
	rootCtxSigner := sig.WithKeyLocator(rootSigner, rootKeylocator)
	rootSecret, err := sig.MarshalSecretToData(rootSigner)
	if err != nil {
		return rootSigner, nil, fmt.Errorf("Marshal root secret: %w", err)
	}

	// Generate a pre trust anchor
	preAnchorWire, err := security.SignCert(security.SignCertArgs{
		Data:      rootSecret,
		Signer:    identityCtxSigner,
		IssuerId:  enc.NewGenericComponent("pre"),
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().AddDate(10, 0, 0),
	})
	if err != nil {
		return rootSigner, nil, fmt.Errorf("Sign pre-anchor cert: %w", err)
	}

	// Generate a trust anchor
	anchorWire, err := security.SelfSign(security.SignCertArgs{
		Signer:    rootCtxSigner,
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().AddDate(10, 0, 0), // for now
	})
	if err != nil {
		return rootSigner, nil, fmt.Errorf("Self-sign anchor cert: %w", err)
	}
	if err = a.persistIdentityHistory(identitySigner, preAnchorWire, anchorWire); err != nil {
		return rootSigner, nil, err
	}
	a.keychain.InsertKey(rootSigner)
	a.keychain.InsertCert(preAnchorWire.Join())
	a.keychain.InsertCert(anchorWire.Join())

	// Generate a cert list: we cannot client produce API since it always assumes an object
	preAnchor, _, _ := spec.Spec{}.ReadData(enc.NewWireView(preAnchorWire))
	listContent, _ := security.EncodeCertList([]enc.Name{preAnchor.Name()})
	listPrefix, _ := security.CertListPrefix(rootSigner.KeyName())
	listName := listPrefix.Append(enc.NewVersionComponent(uint64(time.Now().UnixMicro())))
	listWireEnc, _ := spec.Spec{}.MakeData(listName, &ndn.DataConfig{
		Freshness: optional.Some(time.Hour),
	}, listContent, rootSigner)
	if err = a.persistIdentityHistory(identitySigner, listWireEnc.Wire); err != nil {
		return rootSigner, nil, err
	}
	// Network should fetch from local store
	a.store.Put(listName, listWireEnc.Wire.Join())

	// Generate owner
	ownerName := wkspName.Append(enc.NewKeywordComponent("owner"))
	ownerKeyName := security.MakeKeyName(ownerName)
	ownerSigner, err := sig.KeygenEcc(ownerKeyName, elliptic.P256())
	if err != nil {
		return rootSigner, nil, fmt.Errorf("Generate owner key: %w", err)
	}
	ownerSecret, err := sig.MarshalSecretToData(ownerSigner)
	if err != nil {
		return rootSigner, ownerSigner, fmt.Errorf("Marshal owner secret: %w", err)
	}
	ownerCertWire, err := security.SignCert(security.SignCertArgs{
		Data:      ownerSecret,
		Signer:    rootCtxSigner,
		IssuerId:  enc.NewGenericComponent("anchor"),
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().AddDate(10, 0, 0), // for now
	})
	if err != nil {
		return rootSigner, ownerSigner, fmt.Errorf("Sign owner cert: %w", err)
	}
	// Insert key and certificate into keychain
	if err = a.persistIdentityHistory(identitySigner, ownerCertWire); err != nil {
		return rootSigner, ownerSigner, err
	}
	a.keychain.InsertKey(ownerSigner)
	a.keychain.InsertCert(ownerCertWire.Join())
	return rootSigner, ownerSigner, nil
}

// Shared objects sit outside the writer’s SVS prefix.
const objectUUID = `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`

var projectFileSuffix = regexp.MustCompile(`^/FILE/[A-Za-z0-9_-]{21}/v=[0-9]+$`)
var epochCKSuffix = regexp.MustCompile(`^/CK/[a-f0-9]{32}/ENCRYPTED-BY/([a-f0-9]{2})+/v=[0-9]+$`)
var ownerObjectSuffix = regexp.MustCompile(`^/(SNAPSHOT|CK-BATCH)/` + objectUUID + `/v=[0-9]+$`)

func sharedObjectSuffix(suffix enc.Name) bool {
	s := suffix.String()
	return projectFileSuffix.MatchString(s) || epochCKSuffix.MatchString(s) || ownerObjectSuffix.MatchString(s)
}

func localProjectFile(store ndn.Store, group, name enc.Name) (bool, error) {
	if len(group) == 0 || group.At(-1).String() == "root" || !group.IsPrefix(name) ||
		len(name) <= len(group) || !name.At(-1).IsVersion() ||
		!projectFileSuffix.MatchString(name[len(group):].String()) {
		return false, fmt.Errorf("invalid project file name: %s", name)
	}
	return hasFirstSegment(store, name)
}

func hasFirstSegment(store ndn.Store, name enc.Name) (bool, error) {
	packet, err := store.Get(name.Append(enc.NewSegmentComponent(0)), false)
	return len(packet) != 0, err
}

// Ownly publishes named BlobFetch commands only after producing the object.
// Check local availability before asking the repo to fetch from this writer.
func namedBlobFetch(store ndn.Store, group, publisher, name enc.Name) (*spec_repo.BlobFetch, error) {
	if !group.IsPrefix(publisher) || len(name) == 0 || !name.At(-1).IsVersion() {
		return nil, fmt.Errorf("invalid BlobFetch name or publisher: %s", name)
	}
	fetch := &spec_repo.BlobFetch{Name: &spec.NameContainer{Name: name}}
	var local bool
	var err error
	if publisher.IsPrefix(name) {
		local, err = hasFirstSegment(store, name)
	} else {
		if group.IsPrefix(name) && (epochCKSuffix.MatchString(name[len(group):].String()) ||
			ownerObjectSuffix.MatchString(name[len(group):].String())) {
			local, err = hasFirstSegment(store, name)
		} else {
			local, err = localProjectFile(store, group, name)
		}
		fetch.ForwardingHint = &spec.NameContainer{Name: publisher}
	}
	if err != nil {
		return nil, err
	}
	if !local {
		return nil, fmt.Errorf("cannot serve BlobFetch locally: %s", name)
	}
	return fetch, nil
}

func (a *App) SvsAloJs(
	client ndn.Client,
	alo *ndn_sync.SvsALO,
	persistPubState js.Value,
	checkpoint *ndn_sync.Checkpoint,
) (api js.Value, err error) {
	// List of SVS routes to announce
	routes := []enc.Name{
		alo.SyncPrefix(),
		alo.DataPrefix(),
	}

	// Serialize publisher state saves without waiting for the receive loop.
	var publishMu sync.Mutex
	publishLocked := func(content enc.Wire) (enc.Name, error) {
		name, pubState, err := alo.Publish(content)
		if err != nil {
			return nil, err
		}
		_, err = jsutil.Await(persistPubState.Invoke(jsutil.SliceToJsArray(pubState.Join())))
		return name, err
	}
	publish := func(content enc.Wire) (enc.Name, error) {
		publishMu.Lock()
		defer publishMu.Unlock()
		return publishLocked(content)
	}

	publishEncrypted := func(pub *tlv.Message) (any, error) {
		// Serialize encryption and publication for this group.
		publishMu.Lock()
		defer publishMu.Unlock()
		epub, err := a.encryptPub(pub, alo.SeqNo())
		if err != nil {
			return nil, err
		}

		name, err := publishLocked(epub.Encode())
		if err != nil {
			return nil, err
		}

		return js.ValueOf(name.String()), nil
	}

	// Wrap the SVS ALO instance in a JS API
	var svsAloJs map[string]any
	var retryPendingDecryptPubs func()
	getRecoveryStatus := func() map[string]any {
		return map[string]any{"pending": 0, "missing_sessions": []any{}, "received_at": 0}
	}
	// Keep local processing hooks only for deferred MLS refs and synthetic snapshot entries.
	pubKey := func(pub ndn_sync.SvsPub) string {
		return fmt.Sprintf("%s\x00%d\x00%d", pub.Publisher.String(), pub.BootTime, pub.SeqNum)
	}
	pubMarks := make(map[string][]func() error)
	markPub := func(pub ndn_sync.SvsPub) error {
		key := pubKey(pub)
		callbacks := pubMarks[key]
		delete(pubMarks, key)
		for i, mark := range callbacks {
			if err := mark(); err != nil {
				pubMarks[key] = append(pubMarks[key], callbacks[i:]...)
				return err
			}
		}
		return nil
	}
	markHandled := func(pub ndn_sync.SvsPub) {
		var err error
		if pub.IsSnapshot {
			err = markPub(pub)
		} else {
			err = checkpoint.Mark(pub)
		}
		if err != nil {
			log.Error(a, "Failed to record processed publication", "err", err)
		}
	}
	started := false
	stopped := false
	routesAnnounced := false
	dskCtx, stopDskResponses := context.WithCancel(context.Background())
	svsAloJs = map[string]any{
		"sync_prefix":          js.ValueOf(alo.SyncPrefix().String()),
		"data_prefix":          js.ValueOf(alo.DataPrefix().String()),
		"safe_stop_unstarted":  js.ValueOf(true),
		"file_forwarding_hint": js.ValueOf(fileForwardingHint),
		"epoch_keys":           js.ValueOf(true),

		// start(): Promise<void>;
		"start": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if stopped {
				return nil, fmt.Errorf("SVS instance has been stopped")
			}
			if started {
				return nil, nil
			}

			// Announce prefixes to the network
			for _, route := range routes {
				client.AnnouncePrefix(ndn.Announcement{
					Name:    route,
					Expose:  true,
					OnError: nil, // TODO
				})
				log.Info(nil, "Announcing prefix", "name", "prefix", route)
			}
			routesAnnounced = true

			if err := alo.Start(); err != nil {
				for _, route := range routes {
					client.WithdrawPrefix(route, nil)
				}
				routesAnnounced = false
				return nil, err
			}
			started = true

			// Notify repo to start
			a.ExecWithConnectivity(func() {
				a.NotifyRepoJoin(client, alo.GroupPrefix(), alo.DataPrefix(), true)
			})

			return nil, nil
		}),

		// stop(): Promise<void>;
		"stop": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if stopped {
				return nil, nil
			}
			stopped = true
			stopDskResponses()
			clear(pubMarks)

			var stopErr error
			if started {
				stopErr = alo.Stop()
				started = false
			}
			// A publisher callback may already be unwinding when Stop returns.
			// Leave it a safe callable target instead of replacing it with nil.
			retryPendingDecryptPubs = func() {}

			if routesAnnounced {
				for _, route := range routes {
					client.WithdrawPrefix(route, nil)
				}
				routesAnnounced = false
			}

			jsutil.ReleaseMap(svsAloJs)
			return nil, stopErr
		}),

		// set_on_error(): void;
		"set_on_error": js.FuncOf(func(this js.Value, p []js.Value) any {
			alo.SetOnError(func(err error) {
				p[0].Invoke(js.ValueOf(err.Error()))
			})
			return nil
		}),

		// names(): Promise<string[]>;
		"names": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			names := alo.SVS().GetNames()

			arr := js.Global().Get("Array").New()
			for _, name := range names {
				arr.Call("push", js.ValueOf(name.String()))
			}

			return arr, nil
		}),

		// Recovery state describes received publications, not offline peers.
		"get_recovery_status": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return js.ValueOf(getRecoveryStatus()), nil
		}),

		// pub_yjs_delta(binary: Uint8Array): Promise<void>;
		"pub_yjs_delta": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			pub := &tlv.Message{
				YjsDelta: &tlv.YjsDelta{
					UUID:   p[0].String(),
					Binary: jsutil.JsArrayToSlice(p[1]),
				},
			}

			return publishEncrypted(pub)
		}),

		"pub_object_ref": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return publishEncrypted(&tlv.Message{ObjectRef: jsutil.JsArrayToSlice(p[0])})
		}),

		// pub_refresh_ping(requestId: string, requester: string, sentAt: string): Promise<string>;
		"pub_refresh_ping": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			requestId := p[0].String()
			requester := p[1].String()
			sentAt := p[2].String()

			if requestId == "" || requester == "" {
				return nil, fmt.Errorf("invalid request parameters")
			}

			pub := &tlv.Message{
				RefreshPing: &tlv.RefreshPing{
					RequestId: requestId,
					Requester: requester,
					SentAt:    sentAt,
				},
			}

			name, err := publish(pub.Encode())
			if err != nil {
				return nil, err
			}

			return js.ValueOf(name.String()), nil
		}),

		// pub_refresh_pong(requestId: string, requester: string, responder: string, freshness: number, sentAt: string): Promise<string>;
		"pub_refresh_pong": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			requestId := p[0].String()
			requester := p[1].String()
			responder := p[2].String()
			freshness := uint64(p[3].Int())
			sentAt := p[4].String()

			if requestId == "" || requester == "" || responder == "" {
				return nil, fmt.Errorf("invalid request parameters")
			}

			pub := &tlv.Message{
				RefreshPong: &tlv.RefreshPong{
					RequestId: requestId,
					Requester: requester,
					Responder: responder,
					Freshness: freshness,
					SentAt:    sentAt,
				},
			}

			name, err := publish(pub.Encode())
			if err != nil {
				return nil, err
			}

			return js.ValueOf(name.String()), nil
		}),

		// pub_blob_fetch(name: string, encapsulate: Uint8Array | undefined): Promise<string>;
		"pub_blob_fetch": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			// This message is special, in the sense that it is purely intended for repo.
			// So subscribers will never see this message.
			var cmd spec_repo.RepoCmd
			if !p[1].IsUndefined() { // encapsulate
				// For now this only supports a single encapsulated Data
				cmd.BlobFetch = &spec_repo.BlobFetch{Data: [][]byte{jsutil.JsArrayToSlice(p[1])}}
			} else { // pointer only
				blobName, err := enc.NameFromStr(p[0].String())
				if err != nil {
					return nil, err
				}
				cmd.BlobFetch, err = namedBlobFetch(client.Store(), alo.GroupPrefix(), alo.DataPrefix(), blobName)
				if err != nil {
					return nil, err
				}
			}

			blobName, err := publish(cmd.Encode())
			if err != nil {
				return nil, err
			}

			return js.ValueOf(blobName.String()), nil
		}),

		// pub_dsk_request(key?: Uint8Array): Promise<Uint8Array>;
		"pub_dsk_request": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			var sk *ecdh.PrivateKey
			var err error
			if len(p) > 0 && !p[0].IsUndefined() {
				sk, err = ecdh.X25519().NewPrivateKey(jsutil.JsArrayToSlice(p[0]))
			} else {
				sk, err = ecdh.X25519().GenerateKey(rand.Reader)
			}
			if err != nil {
				return nil, err
			}
			pub := &tlv.Message{
				DSKRequest: &tlv.DSKRequest{
					X25519Pub: sk.PublicKey().Bytes(),
					Expiry:    uint64(time.Now().Add(24 * time.Hour).Unix()),
				},
			}
			_, err = publish(pub.Encode())
			if err != nil {
				return nil, err
			}

			return jsutil.SliceToJsArray(sk.Bytes()), nil
		}),

		// pub_dsk_ack(key: Uint8Array): Promise<void>;
		"pub_dsk_ack": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			sk, err := ecdh.X25519().NewPrivateKey(jsutil.JsArrayToSlice(p[0]))
			if err != nil {
				return nil, err
			}
			pub := &tlv.Message{
				DSKACK: &tlv.DSKACK{
					X25519Peer: sk.PublicKey().Bytes(),
				},
			}
			_, err = publish(pub.Encode())
			if err != nil {
				return nil, err
			}

			return nil, nil
		}),

		// pub_mls_kp_ref(invitee: string, blobName: string): Promise<string>;
		"pub_mls_kp_ref": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			invitee := p[0].String()
			blobName := p[1].String()
			sessionId := p[2].String()
			log.Info(nil, "MLS KP publish request", "invitee", invitee, "blob", blobName)
			if invitee == "" || blobName == "" {
				return nil, fmt.Errorf("invalid invitee or blob name")
			}

			pub := &tlv.Message{
				MlsKeyPackage: &tlv.MlsBlobRef{
					Invitee:   invitee,
					BlobName:  blobName,
					SessionId: sessionId,
				},
			}
			name, err := publish(pub.Encode())
			if err != nil {
				return nil, err
			}
			log.Info(nil, "MLS KP published", "name", name, "boot", alo.BootTime(), "seq", alo.SeqNo())

			return js.ValueOf(name.String()), nil
		}),

		// pub_mls_welcome_ref(invitee: string, blobName: string): Promise<string>;
		"pub_mls_welcome_ref": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			invitee := p[0].String()
			blobName := p[1].String()
			sessionId := p[2].String()
			if invitee == "" || blobName == "" || sessionId == "" {
				return nil, fmt.Errorf("invalid invitee, blob name, or session ID")
			}

			pub := &tlv.Message{
				MlsWelcome: &tlv.MlsBlobRef{
					Invitee:   invitee,
					BlobName:  blobName,
					SessionId: sessionId,
				},
			}
			name, err := publish(pub.Encode())
			if err != nil {
				return nil, err
			}

			return js.ValueOf(name.String()), nil
		}),

		// pub_mls_commit_ref(invitee: string, blobName: string): Promise<string>;
		"pub_mls_commit_ref": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			invitee := p[0].String()
			blobName := p[1].String()
			sessionId := p[2].String()
			if invitee == "" || blobName == "" || sessionId == "" {
				return nil, fmt.Errorf("invalid invitee, blob name, or session ID")
			}

			pub := &tlv.Message{
				MlsCommit: &tlv.MlsBlobRef{
					Invitee:   invitee,
					BlobName:  blobName,
					SessionId: sessionId,
				},
			}
			name, err := publish(pub.Encode())
			if err != nil {
				return nil, err
			}

			return js.ValueOf(name.String()), nil
		}),

		// Record a deferred MLS reference in Ownly after its consumer finishes.
		"mark_processed": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if stopped {
				return nil, fmt.Errorf("SVS instance has been stopped")
			}
			publisher, err := enc.NameFromStr(p[0].Get("publisher").String())
			if err != nil {
				return nil, err
			}
			return nil, markPub(ndn_sync.SvsPub{
				Publisher: publisher,
				BootTime:  uint64(p[0].Get("boot_time").Float()),
				SeqNum:    uint64(p[0].Get("seq_num").Float()),
			})
		}),

		// retry_pending_decrypts(): Promise<void>;
		"retry_pending_decrypts": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			// MLS state can be restored outside an SVS receive callback, so callers
			// need an explicit way to retry publications unlocked by that state.
			if retryPendingDecryptPubs != nil {
				retryPendingDecryptPubs()
			}
			return nil, nil
		}),

		// subscribe({
		//   on_yjs_delta,
		//   on_object_ref,
		//   on_mls_kp_ref,
		//   on_mls_welcome_ref,
		//   on_mls_commit_ref,
		//   on_refresh_ping,
		//   on_refresh_pong,
		// }): Promise<void>;
		"subscribe": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			type pendingDecryptPub struct {
				pub       ndn_sync.SvsPub
				sessionID string
				queuedAt  time.Time
			}

			pendingDecryptPubs := make([]pendingDecryptPub, 0)
			// Index exact publications for deduplication.
			pendingDecryptKeys := make(map[string]struct{})
			var receivedAt int64
			getRecoveryStatus = func() map[string]any {
				missing := make([]any, 0)
				seen := make(map[string]bool)
				for _, pending := range pendingDecryptPubs {
					if a.cipherForSession(pending.sessionID) == nil && !seen[pending.sessionID] {
						missing = append(missing, pending.sessionID)
						seen[pending.sessionID] = true
					}
				}
				return map[string]any{"pending": len(pendingDecryptPubs), "missing_sessions": missing, "received_at": receivedAt}
			}

			// Boot time distinguishes separate runs of the same publisher.
			pendingPubKey := func(pub ndn_sync.SvsPub) string {
				// A merged snapshot entry and a live delta can share a sequence number.
				return fmt.Sprintf("%s\x00%t", pubKey(pub), pub.IsSnapshot)
			}
			rebuildPendingDecryptIndex := func() {
				pendingDecryptKeys = make(map[string]struct{}, len(pendingDecryptPubs))
				for _, pending := range pendingDecryptPubs {
					pendingDecryptKeys[pendingPubKey(pending.pub)] = struct{}{}
				}
			}
			prunePendingDecryptPubs := func(now time.Time) {
				// Filter in place and clear discarded entries so their content buffers
				// are not retained by the queue's backing array.
				kept := pendingDecryptPubs[:0]
				for _, pending := range pendingDecryptPubs {
					if now.Sub(pending.queuedAt) <= maxPendingDecryptAge {
						kept = append(kept, pending)
					} else if pending.pub.IsSnapshot {
						// Leave Ownly processing incomplete for recovery after reload.
						delete(pubMarks, pubKey(pending.pub))
					}
				}
				clear(pendingDecryptPubs[len(kept):])
				pendingDecryptPubs = kept
				rebuildPendingDecryptIndex()
			}
			queuePendingDecryptPub := func(pub ndn_sync.SvsPub, sessionID string) {
				now := time.Now()
				prunePendingDecryptPubs(now)

				key := pendingPubKey(pub)
				if _, exists := pendingDecryptKeys[key]; exists {
					return
				}

				// Drop the oldest publication when the retry queue is full.
				if len(pendingDecryptPubs) >= maxPendingDecryptPubs {
					if pendingDecryptPubs[0].pub.IsSnapshot {
						delete(pubMarks, pubKey(pendingDecryptPubs[0].pub))
					}
					pendingDecryptPubs[0] = pendingDecryptPub{}
					pendingDecryptPubs = pendingDecryptPubs[1:]
					rebuildPendingDecryptIndex()
				}

				pendingDecryptPubs = append(pendingDecryptPubs, pendingDecryptPub{
					pub:       pub,
					sessionID: sessionID,
					queuedAt:  now,
				})
				pendingDecryptKeys[key] = struct{}{}
			}

			// Send a list of publications to the JS callback
			sendPub := func(pubs []ndn_sync.SvsPub) {
				yjsDeltas := js.Global().Get("Array").New()
				objectRefs := js.Global().Get("Array").New()
				mlsKpRefs := js.Global().Get("Array").New()
				mlsWelcomeRefs := js.Global().Get("Array").New()
				mlsCommitRefs := js.Global().Get("Array").New()
				refreshPings := js.Global().Get("Array").New()
				refreshPongs := js.Global().Get("Array").New()
				var yjsPubs, objectPubs, pingPubs, pongPubs []ndn_sync.SvsPub

				for _, pub := range pubs {
					pmsg, err := tlv.ParseMessage(enc.NewWireView(pub.Content), true)
					if err != nil {
						// Non-message publications, such as repo commands, are ignored.
						markHandled(pub)
						continue
					}

					encrypted := pmsg.AeadBlock != nil
					if encrypted {
						// Encrypted updates can arrive out of order. A missing older key
						// must not block recovery state encrypted with an available key.
						sessionID := pmsg.AeadBlock.SessionID
						if a.cipherForSession(sessionID) == nil {
							queuePendingDecryptPub(pub, sessionID)
							continue
						}
					}

					pmsg, err = a.decryptPub(pmsg)
					if err != nil {
						log.Error(nil, "Failed to decrypt publication", "err", err)
						continue
					}

					if !pub.IsSnapshot && (pmsg.MlsKeyPackage != nil ||
						pmsg.MlsWelcome != nil || pmsg.MlsCommit != nil) {
						key := pubKey(pub)
						pubMarks[key] = append(pubMarks[key], func() error { return checkpoint.Mark(pub) })
					}

					// All possible message type conversions listed here
					switch {
					case pmsg.YjsDelta != nil:
						yjsPubs = append(yjsPubs, pub)
						yjsDeltas.Call("push", js.ValueOf(map[string]any{
							"uuid":   pmsg.YjsDelta.UUID,
							"binary": jsutil.SliceToJsArray(pmsg.YjsDelta.Binary),
						}))

					case encrypted && pmsg.ObjectRef != nil:
						objectPubs = append(objectPubs, pub)
						objectRefs.Call("push", jsutil.SliceToJsArray(pmsg.ObjectRef))

					case pmsg.DSKRequest != nil:
						markHandled(pub) // Transient request; no retained application data.
						if pmsg.DSKRequest.Expiry < uint64(time.Now().Unix()) {
							continue
						}

						pub := pmsg.DSKRequest.X25519Pub
						if pub == nil {
							log.Warn(nil, "DSK request missing X25519 public key")
							continue
						}

						// Randomness for some crude suppression
						suppress := time.Duration(1+math_rand.IntN(3)) * time.Second

						pubHex := hex.EncodeToString(pub)
						a.dskReqs[pubHex] = time.AfterFunc(suppress, func() {
							delete(a.dskReqs, pubHex)
							if dskCtx.Err() != nil {
								return
							}

							name, wire := a.processDskRequest(client, alo.GroupPrefix(), pub)
							if wire == nil {
								return
							}
							go serveDskResponse(dskCtx, client.Engine(), name, wire)
							cmd := &spec_repo.RepoCmd{BlobFetch: &spec_repo.BlobFetch{Data: [][]byte{wire.Join()}}}
							if _, err := publish(cmd.Encode()); err != nil {
								log.Error(nil, "Failed to publish DSK response", "err", err)
							}
						})

					case pmsg.DSKACK != nil:
						markHandled(pub) // Transient request acknowledgement.
						if pmsg.DSKACK.X25519Peer == nil {
							log.Warn(nil, "DSK ACK missing X25519 public key")
							continue
						}

						// Remove the request that matches this ACK
						peerHex := hex.EncodeToString(pmsg.DSKACK.X25519Peer)
						if timer, ok := a.dskReqs[peerHex]; ok {
							timer.Stop()
							delete(a.dskReqs, peerHex)
						}

					// Handle incoming MLS KeyPackage reference
					case pmsg.MlsKeyPackage != nil:
						log.Info(nil, "Decoded MLS KP ref", "invitee", pmsg.MlsKeyPackage.Invitee, "blob", pmsg.MlsKeyPackage.BlobName)
						mlsKpRefs.Call("push", js.ValueOf(map[string]any{
							"invitee":    pmsg.MlsKeyPackage.Invitee,
							"blob_name":  pmsg.MlsKeyPackage.BlobName,
							"session_id": pmsg.MlsKeyPackage.SessionId,
							"publisher":  pub.Publisher.String(),
							"boot_time":  pub.BootTime,
							"seq_num":    pub.SeqNum,
						}))

					// Handle incoming MLS Welcome reference
					case pmsg.MlsWelcome != nil:
						mlsWelcomeRefs.Call("push", js.ValueOf(map[string]any{
							"invitee":    pmsg.MlsWelcome.Invitee,
							"blob_name":  pmsg.MlsWelcome.BlobName,
							"session_id": pmsg.MlsWelcome.SessionId,
							"publisher":  pub.Publisher.String(),
							"boot_time":  pub.BootTime,
							"seq_num":    pub.SeqNum,
						}))

					// Handle incoming MLS Commit reference
					case pmsg.MlsCommit != nil:
						mlsCommitRefs.Call("push", js.ValueOf(map[string]any{
							"invitee":    pmsg.MlsCommit.Invitee,
							"blob_name":  pmsg.MlsCommit.BlobName,
							"session_id": pmsg.MlsCommit.SessionId,
							"publisher":  pub.Publisher.String(),
							"boot_time":  pub.BootTime,
							"seq_num":    pub.SeqNum,
						}))

					case pmsg.RefreshPing != nil:
						pingPubs = append(pingPubs, pub)
						refreshPings.Call("push", js.ValueOf(map[string]any{
							"request_id": pmsg.RefreshPing.RequestId,
							"requester":  pmsg.RefreshPing.Requester,
							"sent_at":    pmsg.RefreshPing.SentAt,
							"publisher":  pub.Publisher.String(),
							"boot_time":  pub.BootTime,
							"seq_num":    pub.SeqNum,
						}))

					case pmsg.RefreshPong != nil:
						pongPubs = append(pongPubs, pub)
						refreshPongs.Call("push", js.ValueOf(map[string]any{
							"request_id": pmsg.RefreshPong.RequestId,
							"requester":  pmsg.RefreshPong.Requester,
							"responder":  pmsg.RefreshPong.Responder,
							"freshness":  pmsg.RefreshPong.Freshness,
							"sent_at":    pmsg.RefreshPong.SentAt,
							"publisher":  pub.Publisher.String(),
							"boot_time":  pub.BootTime,
							"seq_num":    pub.SeqNum,
						}))

					default:
						markHandled(pub)
						// This will be logged even for BlobFetch commands, which is fine
						// (can be fixed but avoid the extra parse that is unused)
						// log.Warn(a, "Ignoring unknown message", "publisher", pub.Publisher)
					}
				}

				invokeBatch := func(name string, arr js.Value, handled []ndn_sync.SvsPub) {
					if arr.Get("length").Int() == 0 {
						return
					}
					cb := p[0].Get(name)
					if cb.Type() != js.TypeFunction {
						return
					}
					if _, err := jsutil.Await(cb.Invoke(arr)); err != nil {
						log.Error(a, "Publication callback failed", "callback", name, "err", err)
						return
					}
					for _, pub := range handled {
						markHandled(pub)
					}
				}

				invokeBatch("on_yjs_delta", yjsDeltas, yjsPubs)
				invokeBatch("on_object_ref", objectRefs, objectPubs)
				invokeBatch("on_mls_kp_ref", mlsKpRefs, nil)
				invokeBatch("on_mls_welcome_ref", mlsWelcomeRefs, nil)
				invokeBatch("on_mls_commit_ref", mlsCommitRefs, nil)
				invokeBatch("on_refresh_ping", refreshPings, pingPubs)
				invokeBatch("on_refresh_pong", refreshPongs, pongPubs)
			}

			// Retry every publication whose key is available, retaining the rest.
			retryPendingDecryptPubs = func() {
				prunePendingDecryptPubs(time.Now())
				if len(pendingDecryptPubs) == 0 {
					return
				}

				ready := make([]ndn_sync.SvsPub, 0, len(pendingDecryptPubs))
				remaining := make([]pendingDecryptPub, 0, len(pendingDecryptPubs))
				for _, pending := range pendingDecryptPubs {
					if a.cipherForSession(pending.sessionID) == nil {
						remaining = append(remaining, pending)
						continue
					}
					ready = append(ready, pending.pub)
				}

				pendingDecryptPubs = remaining
				rebuildPendingDecryptIndex()
				if len(ready) > 0 {
					sendPub(ready)
				}

			}

			// Subscribe to the SVS instance
			alo.SubscribePublisher(enc.Name{}, func(pub ndn_sync.SvsPub) {
				retryPendingDecryptPubs()

				if !pub.IsSnapshot {
					sendPub([]ndn_sync.SvsPub{pub})
				} else {
					snapshot, err := svs_ps.ParseHistorySnap(enc.NewWireView(pub.Content), true)
					if err != nil {
						panic(err) // we encode this, so this never happens
					}
					if history, ok := client.(*historyExpiryClient); ok {
						history.clearCovered(alo.GroupPrefix(), pub.Coverage)
					}

					// MLS key transitions are published in plaintext. Process them before
					// encrypted snapshot entries so their callbacks can install any session
					// keys needed by the rest of this snapshot.
					remaining := len(snapshot.Entries)
					markEntry := func() error {
						if remaining > 0 {
							remaining--
						}
						if remaining == 0 {
							return checkpoint.Mark(pub)
						}
						return nil
					}
					mlsTransitionPubs := make([]ndn_sync.SvsPub, 0)
					otherPubs := make([]ndn_sync.SvsPub, 0, len(snapshot.Entries))
					for _, entry := range snapshot.Entries {
						snapshotPub := ndn_sync.SvsPub{
							Publisher:  pub.Publisher,
							Content:    entry.Content,
							BootTime:   pub.BootTime,
							SeqNum:     entry.SeqNo,
							IsSnapshot: true, // Complete this synthetic entry through its parent.
						}

						key := pubKey(snapshotPub)
						pubMarks[key] = append(pubMarks[key], markEntry)
						msg, parseErr := tlv.ParseMessage(enc.NewWireView(entry.Content), true)
						if parseErr == nil && (msg.MlsWelcome != nil || msg.MlsCommit != nil) {
							mlsTransitionPubs = append(mlsTransitionPubs, snapshotPub)
						} else {
							otherPubs = append(otherPubs, snapshotPub)
						}
					}

					sendPub(mlsTransitionPubs)
					retryPendingDecryptPubs()
					sendPub(otherPubs)
				}
				retryPendingDecryptPubs()
				receivedAt = time.Now().UnixMilli()

				return
			})
			return nil, nil
		}),

		// awareness(uuid: string): Promise<AwarenessApi>;
		"awareness": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			// One awareness instance per document
			suffix := enc.Name{
				enc.NewKeywordComponent("aware"),
				enc.NewGenericComponent(p[0].String()),
			}

			// Create new Awareness instance
			return a.AwarenessJs(&Awareness{
				Group:  alo.SyncPrefix().Append(suffix...),
				Name:   alo.DataPrefix().Append(suffix...),
				Client: client,
			}), nil
		}),
	}
	return js.ValueOf(svsAloJs), nil
}

func (a *App) AwarenessJs(awareness *Awareness) (api js.Value) {
	// Create JS API for Awareness
	var awarenessJs map[string]any
	awarenessJs = map[string]any{
		// start(): Promise<void>;
		"start": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			err := awareness.Start()
			return nil, err
		}),

		// stop(): Promise<void>;
		"stop": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if err := awareness.Stop(); err != nil {
				return nil, err
			}
			jsutil.ReleaseMap(awarenessJs)
			return nil, nil
		}),

		// publish(data: Uint8Array): Promise<void>;
		"publish": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return nil, awareness.Publish(enc.Wire{jsutil.JsArrayToSlice(p[0])})
		}),

		// subscribe(cb: (pub: Uint8Array) => void): Promise<void>;
		"subscribe": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			awareness.OnData = func(wire enc.Wire) {
				p[0].Invoke(jsutil.SliceToJsArray(wire.Join()))
			}
			return nil, nil
		}),
	}
	return js.ValueOf(awarenessJs)
}
