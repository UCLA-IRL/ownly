//go:build js && wasm

package app

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"

	"syscall/js"

	"github.com/UCLA-IRL/ownly/ndn/app/tlv"
	"github.com/UCLA-IRL/ownly/ndn/historylog"
	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	sig "github.com/named-data/ndnd/std/security/signer"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	"github.com/named-data/ndnd/std/types/optional"
	jsutil "github.com/named-data/ndnd/std/utils/js"
)

type bootSyncSession struct {
	group      enc.Name
	alo        *ndn_sync.SvsALO
	publishMu  sync.Mutex
	checkpoint *ndn_sync.Checkpoint
}

func (a *App) NewBootSyncAlo(
	client ndn.Client, nodeName, group enc.Name, initialState enc.Wire,
) (*ndn_sync.SvsALO, []enc.Name, *ndn_sync.Checkpoint, error) {
	published, err := a.loadBootState(group.String() + "/publisher")
	if err != nil {
		return nil, nil, nil, err
	}
	initialState, err = ndn_sync.RestorePublisher(initialState, published)
	if err != nil {
		return nil, nil, nil, err
	}
	alo, err := ndn_sync.NewSvsALO(ndn_sync.SvsAloOpts{
		Name:         nodeName,
		InitialState: initialState,
		Unordered:    true,
		Svs: ndn_sync.SvSyncOpts{
			Client:      client,
			GroupPrefix: group,
		},
		// Data in boot sync is small; no snapshot needed.
		Snapshot:        nil,
		MulticastPrefix: multicastPrefix,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	checkpoint, err := ndn_sync.NewCheckpoint(initialState, func(state enc.Wire) error {
		return a.persistBootState(group.String(), state)
	})
	if err != nil {
		return nil, nil, nil, err
	}
	routes := []enc.Name{alo.SyncPrefix(), alo.DataPrefix()}
	return alo, routes, checkpoint, nil
}

func (a *App) publishBoot(content enc.Wire) error {
	session := a.bootSyncSession
	if session == nil || session.alo == nil {
		return fmt.Errorf("Boot sync need to start first")
	}
	session.publishMu.Lock()
	defer session.publishMu.Unlock()
	_, pubState, err := session.alo.Publish(content)
	if err != nil {
		return err
	}
	return a.persistBootState(session.group.String()+"/publisher", pubState)
}

func (a *App) markBootPub(checkpoint *ndn_sync.Checkpoint, pub ndn_sync.SvsPub) {
	if err := checkpoint.Mark(pub); err != nil {
		log.Error(a, "Failed to record processed boot publication", "err", err)
	}
}

func (a *App) publishBootCert(client ndn.Client, wire enc.Wire) error {
	if err := historylog.PersistProducedData(client, wire); err != nil {
		return err
	}
	if err := a.keychain.InsertCert(wire.Join()); err != nil {
		return err
	}
	if err := a.persistBootCert(wire); err != nil {
		return err
	}
	return a.publishBoot(wire)
}

// The SDK's browser keychain writes are fire-and-forget. Await the file write
// before marking a boot certificate or join request processed.
func (a *App) persistBootCert(wire enc.Wire) error {
	if _, ok := a.keychain.(*keychain.KeyChainJS); ok {
		blob := wire.Join()
		filename := fmt.Sprintf("%x%s", sha256.Sum256(blob), keychain.EXT_CERT)
		if _, err := jsutil.Await(_ndnd_keychain_js.Call(
			"write", filename, jsutil.SliceToJsArray(blob), true)); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) storeBootCert(name enc.Name, wire enc.Wire) error {
	if _, ok := a.store.(*storage.JsStore); ok {
		_, err := jsutil.Await(_ndnd_store_js.Call("put",
			jsutil.SliceToJsArray(name.BytesInner()),
			jsutil.SliceToJsArray(wire.Join()), 0))
		return err
	}
	return a.store.Put(name, wire.Join())
}

func (a *App) startBootSyncAlo(client ndn.Client, alo *ndn_sync.SvsALO, routes []enc.Name) error {
	for _, route := range routes {
		client.AnnouncePrefix(ndn.Announcement{
			Name:   route,
			Expose: true,
		})
	}

	a.ExecWithConnectivity(func() {
		a.NotifyRepoJoin(client, alo.GroupPrefix(), alo.DataPrefix(), false)
	})

	return alo.Start()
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

		if err := a.publishBoot(enc.Wire{wire}); err != nil {
			log.Error(a, "Failed to publish identity cert to boot group", "err", err, "name", certName)
			continue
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

		if err := a.publishBoot(enc.Wire{wire}); err != nil {
			log.Error(a, "Failed to publish fast-join cert to boot group", "err", err, "name", certName)
			continue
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

		if err := a.publishBoot(enc.Wire{wire}); err != nil {
			log.Error(a, "Failed to publish local identity cert to boot group", "err", err, "name", certName)
			continue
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
		return fmt.Errorf("invalid boot identity certificate")
	}

	_, err := a.importPeerCerts([][]byte{dataWire.Join()}, peerCertImportOpts{
		Published: true,
		Group:     a.bootSyncSession.group,
	})
	if err != nil {
		log.Warn(a, "Failed to import boot peer cert", "err", err, "name", data.Name())
		return err
	}
	if err := a.persistBootCert(dataWire); err != nil {
		log.Warn(a, "Failed to persist boot peer cert", "err", err, "name", data.Name())
		return err
	}
	log.Info(a, "Accepted boot peer identity cert", "name", data.Name())
	return nil
}

func (a *App) participantSub(client ndn.Client) error {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return fmt.Errorf("Boot sync need to start first")
	}

	ownerName, _ := enc.NameFromStr("32=owner")
	checkpoint := a.bootSyncSession.checkpoint
	a.bootSyncSession.alo.SubscribePublisher(ownerName, func(pub ndn_sync.SvsPub) {
		// Parsing
		data, _, err := spec.Spec{}.ReadData(enc.NewWireView(pub.Content))
		if err != nil {
			a.markBootPub(checkpoint, pub) // Non-certificate publications are deliberately ignored.
			return
		}

		// If not a cert, ignore (could be repo BlobFetch commands)
		ct, _ := data.ContentType().Get()
		if ct != ndn.ContentTypeKey {
			a.markBootPub(checkpoint, pub)
			return
		}

		// Ignore expired certs
		if security.CertIsExpired(data) {
			log.Info(a, "Ignoring expired cert from boot sync", "name", data.Name())
			a.markBootPub(checkpoint, pub)
			return
		}

		// Identity cert
		if len(data.Name()) > 1 && data.Name().At(-2).Equal(identityIssuer) {
			// Always accept owner-published peer identities from boot sync.
			if err := a.handleBootIdentityCert(data, pub.Content); err == nil {
				a.markBootPub(checkpoint, pub)
			}
			return
		}

		// We push every final cert we receive into the keychain, including those belong to others.
		log.Info(a, "Received final cert", "name", data.Name())
		if err := a.keychain.InsertCert(pub.Content.Join()); err != nil {
			log.Error(a, "Failed to insert cert", "err", err)
			return
		}
		if err := a.storeBootCert(data.Name(), pub.Content); err != nil {
			log.Warn(a, "Failed to store final cert in local store", "err", err, "name", data.Name())
			return
		}
		if err := a.persistBootCert(pub.Content); err != nil {
			log.Warn(a, "Failed to persist boot certificate", "err", err, "name", data.Name())
			return
		}
		log.Info(a, "Inserted and stored final cert", "name", data.Name())
		a.markBootPub(checkpoint, pub)
	})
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
	fail := func(err error) error {
		delete(a.bootSyncs, key)
		return err
	}
	initialState, err := a.loadBootState(group.String())
	if err != nil {
		return fail(err)
	}

	alo, routes, checkpoint, err := a.NewBootSyncAlo(client, userName, group, initialState)
	if err != nil {
		log.Error(a, "Failed to create boot cert publisher ALO", "err", err, "group", group)
		return fail(err)
	}
	a.bootSyncSession = &bootSyncSession{
		group:      group,
		alo:        alo,
		checkpoint: checkpoint,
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
	if err := a.publishBoot(bootPayload); err != nil {
		log.Error(a, "Failed to publish precert", "err", err)
		return fail(err)
	} else {
		log.Info(a, "Published precert for signing", "name", preCertName, "app_payload_len", len(appPayload))
	}

	// Also publish the participant's IDCERT directly into the SVS boot group so
	// the owner and follower devices see it in their Authenticated Peers UI
	// without depending on parsing it back out of the BootJoin payload. The
	// owner's ownerSub Case 1 (identityIssuer) routes such certs through
	// handleBootIdentityCert → importPeerCerts, which writes them into
	// /local/peer-identities and promotes them as trust anchors.
	if len(identityCert) > 0 {
		if err := a.publishBoot(identityCert); err != nil {
			log.Warn(a, "Failed to publish participant IDCERT to boot group", "err", err)
		} else {
			log.Info(a, "Published participant IDCERT to boot sync")
		}
	}
	return nil
}

// Fast join uses different keys for the precert and the long-term identity.
// Both subjects must name the participant who published the request.
func bootJoinKey(wksp, publisher, preCertName enc.Name, identityWire []byte) (enc.Name, error) {
	key, err := security.GetKeyNameFromCertName(preCertName)
	if err != nil || !preCertName.At(len(key)).Equal(enc.NewGenericComponent("pre")) {
		return nil, fmt.Errorf("invalid precertificate name")
	}
	if len(publisher) == 0 || !key.Prefix(-2).Equal(wksp.Append(publisher...)) {
		return nil, fmt.Errorf("precertificate identity does not match publisher")
	}
	if len(identityWire) > 0 {
		cert, _, err := spec.Spec{}.ReadData(enc.NewBufferView(identityWire))
		if err != nil || !bootIdentityMatches(cert.Name(), publisher) {
			return nil, fmt.Errorf("identity certificate does not match publisher")
		}
	}
	return key, nil
}

func bootIdentityMatches(certName, publisher enc.Name) bool {
	identity, err := security.GetIdentityFromCertName(certName)
	return err == nil && len(publisher) > 0 && identity.Equal(publisher)
}

func (a *App) ownerSub(client ndn.Client, wkspName enc.Name, rootSigner ndn.Signer) error {
	if a.bootSyncSession == nil || a.bootSyncSession.alo == nil {
		return fmt.Errorf("Boot sync need to start first")
	}
	bootGroup := wkspName.Append(enc.NewKeywordComponent("boot"))
	ownerName := enc.Name{enc.NewKeywordComponent("owner")}
	ownerPrefix := wkspName.Append(ownerName...)

	// Owner should subscribe to everything and get three types of data
	// 1. participant join payload carrying user precert full name (+ optional app payload),
	// 2. user final cert, 3. repo command to fetch invitation
	checkpoint := a.bootSyncSession.checkpoint
	a.bootSyncSession.alo.SubscribePublisher(enc.Name{}, func(pub ndn_sync.SvsPub) {
		content := pub.Content
		// Case 1: content is a final cert (encapsulated Data).
		contentData, _, err := spec.Spec{}.ReadData(enc.NewWireView(content))
		if err == nil {
			if ct, ok := contentData.ContentType().Get(); ok && ct == ndn.ContentTypeKey {
				if len(contentData.Name()) > 1 && contentData.Name().At(-2).Equal(identityIssuer) {
					if security.CertIsExpired(contentData) {
						a.markBootPub(checkpoint, pub)
						return
					}
					// Only owner devices relay other participants' identities.
					if !pub.Publisher.Equal(ownerName) && !bootIdentityMatches(contentData.Name(), pub.Publisher) {
						a.markBootPub(checkpoint, pub)
						log.Warn(a, "Ignoring mismatched boot identity", "publisher", pub.Publisher, "name", contentData.Name())
						return
					}
					if err := a.handleBootIdentityCert(contentData, pub.Content); err == nil {
						a.markBootPub(checkpoint, pub)
					}
					return
				}

				name := contentData.Name()
				if kl := contentData.Signature().KeyName(); kl != nil && ownerPrefix.IsPrefix(kl) {
					// Keep track of user certs issued by peer owners
					if err := a.storeBootCert(name, content); err != nil {
						log.Warn(a, "Failed to store final cert in store", "err", err, "name", name)
						return
					}
					a.markBootPub(checkpoint, pub)
					log.Info(a, "Stored final cert from boot sync", "name", name)
					return
				}
			}
		}

		// Case 2: participant boot-join payload (strict TLV)
		msg, err := tlv.ParseMessage(enc.NewWireView(content), true)
		if err == nil && msg != nil && msg.BootJoin != nil {
			preCertName, err := enc.NameFromBytes(msg.BootJoin.PreCertFullName)
			if err != nil || preCertName == nil {
				a.markBootPub(checkpoint, pub)
				log.Warn(a, "Ignoring boot join payload with invalid precert name", "err", err)
				return
			}
			keyName, err := bootJoinKey(wkspName, pub.Publisher, preCertName, msg.BootJoin.InviteeIdCert)
			if err != nil {
				a.markBootPub(checkpoint, pub)
				log.Warn(a, "Ignoring invalid boot join", "publisher", pub.Publisher, "name", preCertName, "err", err)
				return
			}
			appPayload := msg.BootJoin.AppPayload

			// A previous attempt may have stored the cert but failed to publish it.
			finalCertPrefix := keyName.Append(enc.NewGenericComponent("anchor"))
			wire, err := client.Store().Get(finalCertPrefix, true)
			if err != nil {
				log.Warn(a, "Failed to look up final cert", "err", err)
				return
			}
			if wire != nil {
				finalCert, _, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
				if err != nil {
					log.Warn(a, "Failed to parse stored final cert", "err", err)
					return
				}
				if !security.CertIsExpired(finalCert) {
					if err := a.publishBootCert(client, enc.Wire{wire}); err != nil {
						log.Warn(a, "Failed to republish final cert", "err", err, "name", finalCert.Name())
						return
					}
					a.markBootPub(checkpoint, pub)
					return
				}
			}

			// The participant stores the certificate by Data name. Verify the
			// requested full name, including any implicit digest, below.
			fetchName := preCertName
			if fetchName.At(-1).Typ == enc.TypeImplicitSha256DigestComponent {
				fetchName = fetchName.Prefix(-1)
			}
			respCh := make(chan ndn.ExpressCallbackArgs, 1)
			client.ExpressR(ndn.ExpressRArgs{
				Name: fetchName,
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
				log.Error(a, "Failed to fetch precert", "name", preCertName, "result", args.Result, "err", args.Error)
				return
			}
			if !args.Data.Name().Equal(preCertName) && !args.Data.Name().ToFullName(args.RawData).Equal(preCertName) {
				log.Warn(a, "Fetched precertificate does not match request", "name", preCertName)
				return
			}
			if len(msg.BootJoin.InviteeIdCert) > 0 {
				if _, err := a.importBootJoinIdentityCert(msg.BootJoin.InviteeIdCert, bootGroup); err != nil {
					log.Warn(a, "Ignoring boot join with invalid piggybacked identity cert", "publisher", pub.Publisher, "name", preCertName, "err", err)
					return
				}
				if err := a.persistBootCert(enc.Wire{msg.BootJoin.InviteeIdCert}); err != nil {
					log.Warn(a, "Failed to persist boot join identity", "err", err)
					return
				}
			}

			validCh := make(chan struct {
				valid bool
				err   error
			}, 1)
			client.ValidateExt(ndn.ValidateExtArgs{
				Data:              args.Data,
				RawData:           args.RawData,
				SigCovered:        args.SigCovered,
				UseDataNameFwHint: optional.Some(true),
				Callback: func(valid bool, err error) {
					validCh <- struct {
						valid bool
						err   error
					}{valid: valid, err: err}
				},
			})
			validRes := <-validCh
			if validRes.err != nil || !validRes.valid {
				log.Error(a, "Failed to validate precert through trust schema", "name", preCertName, "valid", validRes.valid, "err", validRes.err)
				return
			}

			if len(appPayload) > 0 {
				log.Info(a, "Received boot join payload", "name", preCertName, "app_payload_len", len(appPayload))
			}
			if !a.bootJoinPayloadCb.IsUndefined() && !a.bootJoinPayloadCb.IsNull() {
				if _, cbErr := jsutil.Await(a.bootJoinPayloadCb.Invoke(
					js.ValueOf(wkspName.String()),
					js.ValueOf(preCertName.String()),
					js.ValueOf(keyName.String()),
					jsutil.SliceToJsArray(appPayload),
				)); cbErr != nil {
					log.Warn(a, "Boot join payload callback failed", "err", cbErr, "name", preCertName)
				}
			}
			preWire := args.RawData

			userCert, err := a.SignFinalCert(preWire, rootSigner)
			if err != nil {
				log.Error(a, "Failed to sign final cert for", "err", err, "name", preCertName)
				return
			}
			if err := a.publishBootCert(client, userCert); err != nil {
				log.Error(a, "Failed to persist and publish final cert", "err", err, "name", preCertName)
				return
			}
			a.markBootPub(checkpoint, pub)
			return
		}
		// Case 3: Repo commands and other unrecognized publications are ignored.
		a.markBootPub(checkpoint, pub)
	})
	return nil
}

// StartBootSyncOwner listens on the boot sync group for precerts, re-signs them with the
// workspace anchor/trust anchor, and republishes the final certs back into the group.
func (a *App) StartBootSyncOwner(client ndn.Client, wkspName enc.Name, rootSigner ndn.Signer) error {
	if rootSigner == nil {
		return nil
	}
	// shortcut to check if we already started
	group := wkspName.Append(enc.NewKeywordComponent("boot"))
	key := "boot-owner:" + group.String()
	if a.bootSyncs[key] {
		return nil
	}
	a.bootSyncs[key] = true
	fail := func(err error) error {
		delete(a.bootSyncs, key)
		return err
	}

	ownerName, _ := enc.NameFromStr("32=owner")
	initialState, err := a.loadBootState(group.String())
	if err != nil {
		return fail(err)
	}

	alo, routes, checkpoint, err := a.NewBootSyncAlo(client, ownerName, group, initialState)
	if err != nil {
		log.Error(a, "Failed to create boot sync ALO", "err", err, "group", group)
		return fail(err)
	}
	a.bootSyncSession = &bootSyncSession{
		group:      group,
		alo:        alo,
		checkpoint: checkpoint,
	}
	if err := a.ensurePeerGroup(wkspName); err != nil {
		log.Warn(a, "Failed to update peer publish index for group", "group", wkspName, "err", err)
	}
	// Subscribe to all updates
	if err := a.ownerSub(client, wkspName, rootSigner); err != nil {
		return fail(err)
	}
	if err := a.startBootSyncAlo(client, alo, routes); err != nil {
		log.Error(a, "Failed to start boot sync ALO", "err", err, "group", group)
		return fail(err)
	}
	a.publishLocalIdentityCertsToBoot()
	a.publishPendingBootPeers()
	a.publishPendingBootFastJoinCerts()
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

func (a *App) loadBootState(key string) (enc.Wire, error) {
	if a.bootStateLoad.IsUndefined() || a.bootStateLoad.IsNull() {
		return nil, nil
	}
	result, err := jsutil.Await(a.bootStateLoad.Invoke(js.ValueOf(key)))
	if err != nil {
		return nil, err
	}
	if result.IsUndefined() || result.IsNull() {
		return nil, nil
	}
	return enc.Wire{jsutil.JsArrayToSlice(result)}, nil
}

func (a *App) persistBootState(key string, state enc.Wire) error {
	if a.bootStatePersist.IsUndefined() || a.bootStatePersist.IsNull() {
		return nil
	}
	_, err := jsutil.Await(a.bootStatePersist.Invoke(
		js.ValueOf(key), jsutil.SliceToJsArray(state.Join())))
	return err
}
