//go:build js && wasm

package app

import (
	"fmt"
	"sync"
	"time"

	"syscall/js"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security"
	sig "github.com/named-data/ndnd/std/security/signer"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	"github.com/named-data/ndnd/std/types/optional"
	jsutil "github.com/named-data/ndnd/std/utils/js"
	"github.com/pulsejet/ownly/ndn/app/tlv"
)

type bootSyncSession struct {
	group        enc.Name
	alo          *ndn_sync.SvsALO
	client       ndn.Client
	owner        bool
	checkpoint   *appliedCheckpoint
	persistMu    sync.Mutex
	revocationMu sync.Mutex
	receiveMu    sync.Mutex
	applyFailed  bool
	pendingMu    sync.Mutex
	failed       map[string]ndn_sync.SvsPub
}

func newBootSession(client ndn.Client, group enc.Name, alo *ndn_sync.SvsALO, initial enc.Wire) (*bootSyncSession, error) {
	checkpoint, err := newAppliedCheckpoint(initial)
	if err != nil {
		return nil, err
	}
	return &bootSyncSession{client: client, group: group, alo: alo, checkpoint: checkpoint, failed: make(map[string]ndn_sync.SvsPub)}, nil
}

func (a *App) NewBootSyncAlo(client ndn.Client, nodeName, group enc.Name, initialState enc.Wire) (*ndn_sync.SvsALO, []enc.Name, error) {
	initialState, bootTime, err := newProducerEpoch(initialState, time.Now())
	if err != nil {
		return nil, nil, err
	}
	alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{
		Name:         nodeName,
		InitialState: initialState,
		Svs: ndn_sync.SvSyncOpts{
			Client:           client,
			GroupPrefix:      group,
			BootTime:         bootTime,
			IgnoreValidity:   optional.Some(false),
			UseSignatureTime: optional.Some(true),
		},
		// Data in boot sync is small; no snapshot needed.
		Snapshot:        nil,
		MulticastPrefix: multicastPrefix,
	})
	if err != nil {
		return nil, nil, err
	}
	routes := []enc.Name{alo.SyncPrefix(), alo.DataPrefix()}
	return alo, routes, nil
}

func (a *App) startBootSyncAlo(client ndn.Client, alo *ndn_sync.SvsALO, routes []enc.Name) error {
	for _, route := range routes {
		client.AnnouncePrefix(ndn.Announcement{
			Name:   route,
			Expose: true,
		})
	}

	if err := alo.Start(); err != nil {
		for _, route := range routes {
			client.WithdrawPrefix(route, nil)
		}
		return err
	}
	a.ExecWithConnectivity(func() {
		if a.bootSyncSession != nil && a.bootSyncSession.alo == alo {
			a.NotifyRepoJoin(client, alo.GroupPrefix(), alo.DataPrefix(), false)
		}
	})
	return nil
}

func (a *App) publishPendingBootPeers() {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return
	}

	// Only owners should publish peer identities to the boot group.
	wkspName := a.bootSyncSession.group.Prefix(-1)
	isOwner, err := a.IsWorkspaceOwner(wkspName.String())
	if err != nil || !isOwner {
		return
	}

	peerIndex := a.loadPeerIndex()
	peers, err := a.peerIdentityEntries()
	if err != nil {
		log.Warn(a, "Failed to list peer entries for boot publish", "err", err)
		return
	}
	groupStr := a.bootSyncSession.group.String()

	for _, entry := range peers {
		certName, err := enc.NameFromStr(entry.CertName)
		if err != nil {
			continue
		}
		nameStr := certName.String()
		if peerIndex.publishedInGroup(nameStr, groupStr) {
			continue
		}

		wire, _ := a.store.Get(certName, false)
		if wire == nil && len(certName) > 0 {
			wire, _ = a.store.Get(certName.Prefix(-1), true)
		}
		if wire == nil {
			continue
		}

		if _, state, err := a.bootSyncSession.alo.Publish(enc.Wire{wire}); err != nil {
			log.Error(a, "Failed to publish identity cert to boot group", "err", err, "name", certName)
			continue
		} else {
			a.PersistBootState(state)
		}

		peerIndex.ensureGroup(nameStr, groupStr, true)
		log.Info(a, "Published identity/peer cert to boot sync", "name", certName, "group", a.bootSyncSession.group)
	}

	if err := a.persistPeerIndex(peerIndex); err != nil {
		log.Warn(a, "Failed to persist peer index", "err", err, "group", a.bootSyncSession.group)
	}
}

func (a *App) publishPendingBootFastJoinCerts() {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return
	}

	wkspName := a.bootSyncSession.group.Prefix(-1)
	isOwner, err := a.IsWorkspaceOwner(wkspName.String())
	if err != nil || !isOwner {
		return
	}

	groupStr := a.bootSyncSession.group.String()
	index := a.loadFastJoinIndex()

	for _, certName := range index.certNamesForGroup(groupStr) {
		if !index.knownLatestCertPrefixForGroup(certName, groupStr) {
			continue
		}
		nameStr := certName.String()
		if index.publishedInGroup(nameStr, groupStr) {
			continue
		}

		wire, _ := a.store.Get(certName, false)
		if wire == nil && len(certName) > 0 {
			wire, _ = a.store.Get(certName.Prefix(-1), true)
		}
		if wire == nil {
			continue
		}

		if _, state, err := a.bootSyncSession.alo.Publish(enc.Wire{wire}); err != nil {
			log.Error(a, "Failed to publish fast-join cert to boot group", "err", err, "name", certName)
			continue
		} else {
			a.PersistBootState(state)
		}

		index.ensureGroup(nameStr, groupStr, true)
		log.Info(a, "Published fast-join cert to boot sync", "name", certName, "group", a.bootSyncSession.group)
	}

	if err := a.persistFastJoinIndex(index); err != nil {
		log.Warn(a, "Failed to persist fast-join index", "err", err, "group", a.bootSyncSession.group)
	}
}

func (a *App) publishLocalIdentityCertsToBoot() {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return
	}

	entries, err := a.localIdentityEntries()
	if err != nil {
		log.Warn(a, "Failed to list local identity entries for boot publish", "err", err)
		return
	}

	index := a.loadPublishIndex(localIdentityPublishIndexKey)
	groupStr := a.bootSyncSession.group.String()

	for _, entry := range entries {
		if index.publishedInGroup(entry.CertName, groupStr) {
			continue
		}

		certName, err := enc.NameFromStr(entry.CertName)
		if err != nil {
			continue
		}

		wire, _ := a.store.Get(certName, false)
		if wire == nil && len(certName) > 0 {
			wire, _ = a.store.Get(certName.Prefix(-1), true)
		}
		if wire == nil {
			continue
		}

		if _, state, err := a.bootSyncSession.alo.Publish(enc.Wire{wire}); err != nil {
			log.Error(a, "Failed to publish local identity cert to boot group", "err", err, "name", certName)
			continue
		} else {
			a.PersistBootState(state)
		}

		index.ensureGroup(entry.CertName, groupStr, true)
		log.Info(a, "Published local identity cert to boot sync", "name", certName, "group", a.bootSyncSession.group)
	}

	if err := a.persistPublishIndex(localIdentityPublishIndexKey, index); err != nil {
		log.Warn(a, "Failed to persist local identity publish index", "err", err, "group", a.bootSyncSession.group)
	}
}

func (a *App) handleBootIdentityCert(data ndn.Data, dataWire enc.Wire) error {
	if data == nil || len(data.Name()) < 2 {
		return fmt.Errorf("invalid boot peer identity certificate")
	}

	wireBytes := dataWire.Join()
	_, err := a.importPeerCerts([][]byte{wireBytes}, peerCertImportOpts{
		Published: true,
		Group:     a.bootSyncSession.group,
	})
	if err != nil {
		return fmt.Errorf("import boot peer certificate %s: %w", data.Name(), err)
	}
	log.Info(a, "Accepted boot peer identity cert", "name", data.Name())
	return nil
}

func (a *App) participantSub(client ndn.Client) error {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return fmt.Errorf("Boot sync need to start first")
	}

	ownerName, _ := enc.NameFromStr("32=owner")
	session := a.bootSyncSession
	handler := a.withBootCheckpoint(session, func(pub ndn_sync.SvsPub) {
		if a.handleRevocationPub(client, session.group.Prefix(-1), pub) {
			return
		}
		// Parsing
		data, _, err := spec.Spec{}.ReadData(enc.NewWireView(pub.Content))
		if err != nil {
			return
		}

		// If not a cert, ignore (could be repo BlobFetch commands)
		ct, _ := data.ContentType().Get()
		if ct != ndn.ContentTypeKey {
			return
		}
		// Identity cert
		if len(data.Name()) > 1 && data.Name().At(-2).Equal(identityIssuer) {
			// Always accept owner-published peer identities from boot sync.
			if err := a.handleBootIdentityCert(data, pub.Content); err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to retain boot peer identity", "err", err)
			}
			return
		}

		if tlv.IsWkspKeyCertName(data.Name(), session.group.Prefix(-1)) {
			if err := a.retainWorkspaceCertificate(client, session.group.Prefix(-1), pub.Content); err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to retain final certificate", "name", data.Name(), "err", err)
			}
		}
	})
	session.alo.SubscribePublisher(ownerName, handler)
	a.startBootRetries(session, handler)
	return nil
}

func (a *App) StartBootSyncParticipant(client ndn.Client, wkspName, userName enc.Name, preCert enc.Wire, identityCert enc.Wire, appPayload []byte) error {
	// shortcut to check if we already started
	group := wkspName.Append(enc.NewKeywordComponent("boot"))
	key := "boot-pub:" + group.String()
	if a.bootSyncs[key] {
		return nil
	}
	a.bootSyncs[key] = true
	var session *bootSyncSession
	aloStarted := false
	fail := func(err error) error {
		delete(a.bootSyncs, key)
		if a.bootSyncSession == session {
			a.bootSyncSession = nil
		}
		if aloStarted {
			for _, route := range []enc.Name{session.alo.SyncPrefix(), session.alo.DataPrefix()} {
				client.WithdrawPrefix(route, nil)
			}
			// GetWorkspace holds the issuance lock until this call returns.
			// A running callback may need that lock before ALO can stop.
			go session.alo.Stop()
		}
		return err
	}
	initialState, err := a.LoadBootState(group)
	if err != nil {
		return fail(err)
	}

	alo, routes, err := a.NewBootSyncAlo(client, userName, group, initialState)
	if err != nil {
		log.Error(a, "Failed to create boot cert publisher ALO", "err", err, "group", group)
		return fail(err)
	}
	session, err = newBootSession(client, group, alo, initialState)
	if err != nil {
		return fail(err)
	}
	a.bootSyncSession = session
	if err := a.restoreWorkspaceCertificates(client, wkspName); err != nil {
		return fail(err)
	}

	if err := a.ensurePeerGroup(wkspName); err != nil {
		log.Warn(a, "Failed to update peer publish index for group", "group", wkspName, "err", err)
	}
	// Subscribe to updates
	err = a.participantSub(client)
	if err != nil {
		return fail(err)
	}
	if err := a.startBootSyncAlo(client, alo, routes); err != nil {
		log.Error(a, "Failed to start boot sync ALO", "err", err)
		return fail(err)
	}
	aloStarted = true

	// Rejoining the same workspace can reuse an existing final workspace cert.
	// In that case there is no local precert to publish again.
	if len(preCert) == 0 {
		log.Info(a, "Skipping boot precert publish; existing workspace cert already present", "group", group, "user", userName)
		return nil
	}
	// Publish or detect pending precert
	var preCertName enc.Name
	preData, _, err := spec.Spec{}.ReadData(enc.NewWireView(preCert))
	if err != nil {
		return fail(err)
	}
	preCertName = preData.Name().ToFullName(preCert)

	bootPayload := (&tlv.Message{
		BootJoin: &tlv.BootJoin{
			PreCertFullName: preCertName.Bytes(),
			InviteeIdCert:   identityCert.Join(),
			AppPayload:      appPayload,
		},
	}).Encode()
	if _, state, err := alo.Publish(bootPayload); err != nil {
		log.Error(a, "Failed to publish precert", "err", err)
		return fail(err)
	} else {
		if err := a.persistBootSessionState(session, state); err != nil {
			return fail(fmt.Errorf("boot join publication checkpoint: %w", err))
		}
		log.Info(a, "Published precert for signing", "name", preCertName, "app_payload_len", len(appPayload))
	}

	// Also publish the participant's IDCERT directly into the SVS boot group so
	// the owner and follower devices see it in their Authenticated Peers UI
	// without depending on parsing it back out of the BootJoin payload. The
	// owner's ownerSub Case 1 (identityIssuer) routes such certs through
	// handleBootIdentityCert → importPeerCerts, which writes them into
	// /local/peer-identities and promotes them as trust anchors.
	if len(identityCert) > 0 {
		if _, state, err := alo.Publish(identityCert); err != nil {
			log.Warn(a, "Failed to publish participant IDCERT to boot group", "err", err)
		} else {
			a.PersistBootState(state)
			log.Info(a, "Published participant IDCERT to boot sync")
		}
	}
	return nil
}

func (a *App) ownerSub(client ndn.Client, wkspName enc.Name, rootSigner ndn.Signer) error {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return fmt.Errorf("Boot sync need to start first")
	}
	session := a.bootSyncSession
	handler := a.ownerBootHandler(client, wkspName, rootSigner, session)
	session.alo.SubscribePublisher(enc.Name{}, handler)
	a.startBootRetries(session, handler)
	return nil
}

func (a *App) ownerBootHandler(client ndn.Client, wkspName enc.Name, rootSigner ndn.Signer, session *bootSyncSession) func(ndn_sync.SvsPub) {
	bootGroup := wkspName.Append(enc.NewKeywordComponent("boot"))

	// Owner should subscribe to everything and get three types of data
	// 1. participant join payload carrying user precert full name (+ optional app payload),
	// 2. user final cert, 3. repo command to fetch invitation
	return a.withBootCheckpoint(session, func(pub ndn_sync.SvsPub) {
		if a.handleRevocationPub(client, wkspName, pub) {
			return
		}
		content := pub.Content
		// Case 1: content is a final cert (encapsulated Data).
		contentData, _, err := spec.Spec{}.ReadData(enc.NewWireView(content))
		if err == nil {
			if ct, ok := contentData.ContentType().Get(); ok && ct == ndn.ContentTypeKey {
				if len(contentData.Name()) > 1 && contentData.Name().At(-2).Equal(identityIssuer) {
					if len(pub.Publisher) != 1 || !pub.Publisher[0].Equal(enc.NewKeywordComponent("owner")) {
						log.Warn(a, "Rejected peer identity update from non-owner publisher", "publisher", pub.Publisher)
						return
					}
					// Always accept owner-published peer identities from boot sync.
					if err := a.handleBootIdentityCert(contentData, pub.Content); err != nil {
						a.blockBootCheckpoint(session, pub)
						log.Error(a, "Failed to retain boot peer identity", "err", err)
					}
					return
				}

				if tlv.IsWkspKeyCertName(contentData.Name(), wkspName) {
					if err := a.retainWorkspaceCertificate(client, wkspName, content); err != nil {
						a.blockBootCheckpoint(session, pub)
						log.Error(a, "Failed to retain final certificate from boot sync", "err", err)
					}
					return
				}
			}
		}

		// Case 2: participant boot-join payload (strict TLV)
		msg, err := tlv.ParseMessage(enc.NewWireView(content), true)
		if err == nil && msg != nil && msg.BootJoin != nil {
			preCertName, err := enc.NameFromBytes(msg.BootJoin.PreCertFullName)
			if err != nil || len(preCertName) < 2 || preCertName.At(-1).Typ != enc.TypeImplicitSha256DigestComponent || len(preCertName.At(-1).Val) != 32 {
				log.Warn(a, "Ignoring boot join payload with invalid precert name", "err", err)
				return
			}
			keyName, err := security.GetKeyNameFromCertName(preCertName)
			if err != nil || keyName == nil {
				log.Warn(a, "Ignoring boot join payload with invalid precert key name", "err", err, "name", preCertName)
				return
			}
			userName, err := security.GetIdentityFromKeyName(keyName)
			if err != nil || !wkspName.IsPrefix(userName) {
				log.Warn(a, "Ignoring boot join payload with invalid precert identity", "err", err, "name", preCertName, "identity", userName)
				return
			}
			appPayload := msg.BootJoin.AppPayload
			member, ok := tlv.WkspKeyMember(keyName.Append(enc.NewGenericComponent("anchor"), enc.NewVersionComponent(0)), wkspName)
			if !ok || !pub.Publisher.Equal(member) {
				log.Warn(a, "Boot join publisher does not match member identity", "publisher", pub.Publisher, "precert", preCertName)
				return
			}

			// In most cases the fetching logic here is redundant since precert is in cache
			respCh := make(chan ndn.ExpressCallbackArgs, 1)
			client.ExpressR(ndn.ExpressRArgs{
				// Public stores index certificates by Data name. Verify the
				// digest from the boot join after fetching that exact version.
				Name:     preCertName.Prefix(-1),
				TryStore: client.Store(),
				Config: &ndn.InterestConfig{
					CanBePrefix:    false,
					MustBeFresh:    true,
					Lifetime:       optional.Some(time.Second),
					ForwardingHint: []enc.Name{pub.DataName},
				},
				Retries: 3,
				Callback: func(cb ndn.ExpressCallbackArgs) {
					respCh <- cb
				},
			})
			args := <-respCh
			if args.Result != ndn.InterestResultData || args.RawData == nil || args.Data == nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to fetch precert", "name", preCertName, "result", args.Result, "err", args.Error)
				return
			}
			args.Data, args.SigCovered, err = readBootJoinPrecertificate(preCertName, args.RawData)
			if err != nil {
				log.Warn(a, "Rejected mismatched boot precertificate", "name", preCertName, "err", err)
				return
			}
			a.membershipMu.Lock()
			defer a.membershipMu.Unlock()
			if a.bootSyncSession != session {
				return
			}
			allowed, err := a.authorizeBootJoin(wkspName, preCertName, keyName, appPayload)
			if err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Warn(a, "Boot join authorization failed", "err", err)
				return
			}
			if !allowed {
				log.Warn(a, "Boot join is not authorized", "name", preCertName)
				return
			}
			if len(msg.BootJoin.InviteeIdCert) > 0 {
				if err := validateBootJoinIdentity(wkspName, member, enc.Wire{msg.BootJoin.InviteeIdCert}); err != nil {
					log.Warn(a, "Rejected mismatched boot join identity", "err", err)
					return
				}
				if _, err := a.importBootJoinIdentityCert(msg.BootJoin.InviteeIdCert, bootGroup); err != nil {
					a.blockBootCheckpoint(session, pub)
					log.Warn(a, "Boot join identity intake failed; publication remains unapplied", "publisher", pub.Publisher, "name", preCertName, "err", err)
					return
				}
			}

			validCh := make(chan struct {
				valid bool
				err   error
			}, 1)
			client.ValidateExt(ndn.ValidateExtArgs{
				Data:              args.Data,
				SigCovered:        args.SigCovered,
				UseDataNameFwHint: optional.Some(true),
				IgnoreValidity:    optional.Some(false),
				Callback: func(valid bool, err error) {
					validCh <- struct {
						valid bool
						err   error
					}{valid: valid, err: err}
				},
			})
			validRes := <-validCh
			if validRes.err != nil || !validRes.valid {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to validate precert through trust schema", "name", preCertName, "valid", validRes.valid, "err", validRes.err)
				return
			}

			if len(appPayload) > 0 {
				log.Info(a, "Received boot join payload", "name", preCertName, "app_payload_len", len(appPayload))
			}
			userCert, err := a.finalCertificateForJoin(wkspName, keyName, args.RawData, rootSigner)
			if err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to sign final certificate", "err", err)
				return
			}
			userCertData, _, err := spec.Spec{}.ReadData(enc.NewWireView(userCert))
			if err != nil {
				log.Error(a, "Failed to sign final cert for", "err", err, "name", preCertName)
				return
			}

			if err := a.retainWorkspaceCertificate(client, wkspName, userCert); err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to retain issued final certificate", "err", err)
				return
			}

			_, state, err := session.alo.Publish(userCert)
			if err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Failed to publish final cert", "err", err, "name", userCertData.Name())
				return
			}
			if err := a.persistBootSessionState(session, state); err != nil {
				a.blockBootCheckpoint(session, pub)
				log.Error(a, "Final certificate publication checkpoint failed", "name", userCertData.Name(), "err", err)
				return
			}
			log.Info(a, "Published final certificate", "name", userCertData.Name())

		}
		// Case 3: Repo blob fetch command
	})
}

func (a *App) authorizeBootJoin(workspace, precert, key enc.Name, payload []byte) (bool, error) {
	if a.bootJoinPayloadCb.Type() != js.TypeFunction {
		return false, fmt.Errorf("boot join authorization is not initialized")
	}
	allowed, err := jsutil.Await(a.bootJoinPayloadCb.Invoke(workspace.String(), precert.String(), key.String(), jsutil.SliceToJsArray(payload)))
	if err != nil {
		return false, err
	}
	if allowed.Type() != js.TypeBoolean {
		return false, fmt.Errorf("boot join authorization did not return a boolean")
	}
	return allowed.Bool(), nil
}

// StartBootSyncOwner listens on the boot sync group for precerts, re-signs them with the
// workspace anchor/trust anchor, and republishes the final certs back into the group.
func (a *App) StartBootSyncOwner(client ndn.Client, wkspName enc.Name, rootSigner ndn.Signer) error {
	if rootSigner == nil {
		return fmt.Errorf("workspace anchor signing key is unavailable")
	}
	// shortcut to check if we already started
	group := wkspName.Append(enc.NewKeywordComponent("boot"))
	key := "boot-owner:" + group.String()
	if a.bootSyncs[key] {
		return nil
	}
	a.bootSyncs[key] = true
	started := false
	var session *bootSyncSession
	defer func() {
		if !started {
			delete(a.bootSyncs, key)
			if a.bootSyncSession == session {
				a.bootSyncSession = nil
			}
		}
	}()

	ownerName, _ := enc.NameFromStr("32=owner")
	initialState, err := a.LoadBootState(group)
	if err != nil {
		delete(a.bootSyncs, key)
		return err
	}

	alo, routes, err := a.NewBootSyncAlo(client, ownerName, group, initialState)
	if err != nil {
		log.Error(a, "Failed to create boot sync ALO", "err", err, "group", group)
		return err
	}
	session, err = newBootSession(client, group, alo, initialState)
	if err != nil {
		return err
	}
	session.owner = true
	a.bootSyncSession = session
	if err := a.restoreWorkspaceCertificates(client, wkspName); err != nil {
		return err
	}
	if err := a.ensurePeerGroup(wkspName); err != nil {
		log.Warn(a, "Failed to update peer publish index for group", "group", wkspName, "err", err)
	}
	// Subscribe to all updates
	if err := a.ownerSub(client, wkspName, rootSigner); err != nil {
		return err
	}
	if err := a.startBootSyncAlo(client, alo, routes); err != nil {
		log.Error(a, "Failed to start boot sync ALO", "err", err, "group", group)
		return err
	}
	a.publishLocalIdentityCertsToBoot()
	a.publishPendingBootPeers()
	a.publishPendingBootFastJoinCerts()
	if err := a.retryPendingRevocations(client, a.bootSyncSession); err != nil {
		log.Warn(a, "Revocation publications remain queued", "err", err)
	}
	a.ExecWithConnectivity(func() {
		if a.bootSyncSession == session {
			if err := a.retryPendingRevocations(client, session); err != nil {
				log.Warn(a, "Revocation retry failed", "err", err)
			}
		}
	})
	started = true
	return nil
}

func (a *App) SignFinalCert(appCert enc.Wire, rootSigner ndn.Signer) (enc.Wire, error) {
	certData, _, err := spec.Spec{}.ReadData(enc.NewWireView(appCert))
	if err != nil {
		return nil, err
	}
	rootCertName := rootSigner.KeyName().Append(enc.NewGenericComponent("self"))
	rootCtxSigner := sig.WithKeyLocator(rootSigner, rootCertName)

	return security.SignCert(security.SignCertArgs{
		Data:      certData,
		Signer:    rootCtxSigner,
		IssuerId:  enc.NewGenericComponent("anchor"),
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().AddDate(0, 0, 180), // for now
	})
}

func (a *App) LoadBootState(group enc.Name) (enc.Wire, error) {
	if a.bootStateLoad.IsUndefined() || a.bootStateLoad.IsNull() {
		return nil, fmt.Errorf("boot-state loading is not configured")
	}
	result, err := jsutil.Await(a.bootStateLoad.Invoke(js.ValueOf(group.String())))
	if err != nil {
		return nil, err
	}
	if result.IsUndefined() || result.IsNull() {
		return nil, nil
	}
	return enc.Wire{jsutil.JsArrayToSlice(result)}, nil
}

func (a *App) PersistBootState(state enc.Wire) {
	if err := a.persistBootSessionState(a.bootSyncSession, state); err != nil {
		log.Error(a, "Boot checkpoint was not persisted", "err", err)
	}
}
