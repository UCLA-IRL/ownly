//go:build js && wasm

package app

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"syscall/js"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/object/storage"
	"github.com/named-data/ndnd/std/security"
	"github.com/named-data/ndnd/std/security/keychain"
	"github.com/named-data/ndnd/std/security/trust_schema"
	jsutil "github.com/named-data/ndnd/std/utils/js"
)

// logOnce guards the one-time legacy-cert warning emitted from
// resolveCertWire so it doesn't spam the log on every call.
var logOnce sync.Once
var errCertificateNotFound = errors.New("certificate not found")

type SessionCipher struct {
	SessionId string
	AES       cipher.Block
}

type App struct {
	face         ndn.Face
	engine       ndn.Engine
	store        ndn.Store
	keychain     ndn.KeyChain
	revocations  security.RevocationStore
	securityDb   js.Value
	membershipMu sync.Mutex
	dskFetchMu   sync.Mutex

	// Trust config for testbed certs only
	// In practice all trust configs are currently the same, but
	// each workspace could theoretically have a different trust config.
	trust *security.TrustConfig

	// Encryption keys
	psk []byte
	dsk []byte
	aes cipher.Block
	ivb uint64

	// Session ID
	sessionId string
	// 5 session ciphers for decryption
	keyRing []SessionCipher

	// Tracks boot sync groups we have already joined to avoid duplicates
	bootSyncs map[string]bool

	// Active boot owner session (owners open one workspace at a time)
	bootSyncSession *bootSyncSession

	// Optional app-defined payload to publish with participant boot sync join.
	joinPayloads map[string][]byte

	// JS callbacks to load/persist boot SVS state
	bootStateLoad    js.Value
	bootStatePersist js.Value

	// JS callback for owner-side participant boot join payloads.
	bootJoinPayloadCb js.Value
	// JS callback for cert-revoked events.
	certRevokedCb          js.Value
	workspaceCertificateCb js.Value
}

var _ndnd_store_js = js.Global().Get("_ndnd_store_js")
var _ndnd_keychain_js = js.Global().Get("_ndnd_keychain_js")

// function(connected: boolean, router: string): void
var _ndnd_conn_change_js = js.Global().Get("_ndnd_conn_change_js")

func NewApp() *App {
	// Setup JS shim store
	store := storage.NewJsStore(_ndnd_store_js)

	// Setup JS shim keychain
	kc, err := keychain.NewKeyChainJS(_ndnd_keychain_js, store)
	if err != nil {
		panic(err)
	}

	a := &App{
		store:        store,
		keychain:     kc,
		bootSyncs:    make(map[string]bool),
		joinPayloads: make(map[string][]byte),
	}
	a.initialize()
	return a
}

func NewNodeApp() *App {
	// NodeApp currently only supports consumer mode.
	// If we want producer mode, we need a real store implementation.
	// FS already works but badger may be too slow.
	store := storage.NewMemoryStore()

	// Setup directory keychain
	// TODO: make this path configurable, maybe env variable
	kc, err := keychain.NewKeyChainDir("./keychain", store)
	if err != nil {
		panic(err)
	}

	a := &App{
		store:        store,
		keychain:     kc,
		bootSyncs:    make(map[string]bool),
		joinPayloads: make(map[string][]byte),
	}

	a.initialize()
	return a
}

// Common initialization for both Node and WASM apps
func (a *App) initialize() {
	var err error

	// Insert trust anchor
	if err = a.keychain.InsertCert(testbedRootCert); err != nil {
		panic(err)
	}

	// trust config
	a.trust, err = getTrustConfig(a.keychain)
	if err != nil {
		panic(err)
	}
	a.securityDb = js.Global().Get("_ownly_security_js")
	a.revocations, err = security.NewJsRevocationStore(a.securityDb)
	if err != nil {
		panic(err)
	}
	a.trust.SetRevocationStore(a.revocations)
}

func (a *App) String() string {
	return "app"
}

func (a *App) JsApi() js.Value {
	api := map[string]any{
		// debug_memory(gc?: boolean): Promise<Record<string, number>>;
		"debug_memory": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) > 0 && p[0].Truthy() {
				runtime.GC()
			}

			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)

			return map[string]any{
				"alloc":         float64(mem.Alloc),
				"totalAlloc":    float64(mem.TotalAlloc),
				"sys":           float64(mem.Sys),
				"heapAlloc":     float64(mem.HeapAlloc),
				"heapSys":       float64(mem.HeapSys),
				"heapInuse":     float64(mem.HeapInuse),
				"heapIdle":      float64(mem.HeapIdle),
				"heapReleased":  float64(mem.HeapReleased),
				"stackInuse":    float64(mem.StackInuse),
				"stackSys":      float64(mem.StackSys),
				"gcSys":         float64(mem.GCSys),
				"otherSys":      float64(mem.OtherSys),
				"numGC":         float64(mem.NumGC),
				"lastGCPauseNs": float64(mem.PauseNs[(mem.NumGC+255)%256]),
				"nextGC":        float64(mem.NextGC),
			}, nil
		}),

		// has_testbed_key(): Promise<boolean>;
		"has_testbed_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			key, _ := a.GetTestbedKey()
			return key != nil, nil
		}),

		// is_testbed_cert_expiring_soon(): Promise<boolean>;
		"is_testbed_cert_expiring_soon": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			// Check if certificate expires within one week
			_, notAfter := a.GetTestbedKey()
			return notAfter.Before(time.Now().Add(7 * 24 * time.Hour)), nil
		}),

		// get_testbed_key(): Promise<string>;
		"get_testbed_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			key, _ := a.GetTestbedKey()
			if key == nil {
				return nil, fmt.Errorf("no testbed key")
			}
			return js.ValueOf(key.KeyName().String()), nil
		}),

		// connect_testbed(): Promise<void>;
		"connect_testbed": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return nil, a.ConnectTestbed()
		}),

		// ndncert_email(email: string, code: (status: string) => Promise<string>): Promise<void>;
		"ndncert_email": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return nil, a.NdncertEmail(p[0].String(), func(status string) string {
				code, err := jsutil.Await(p[1].Invoke(status))
				if err != nil {
					return ""
				}
				return code.String()
			})
		}),

		// ndncert_dns(domain: string, confirm: (recordName: string, recordValue: string, status: string) => Promise<string>): Promise<void>;
		"ndncert_dns": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return nil, a.NdncertDns(p[0].String(), func(recordName, expectedValue, status string) string {
				confirmation, err := jsutil.Await(p[1].Invoke(recordName, expectedValue, status))
				if err != nil {
					return ""
				}
				return confirmation.String()
			})
		}),

		// join_workspace(wksp: string, create: boolean, payload: Uint8Array | null): Promise<string>;
		"join_workspace": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) < 3 || p[2].IsUndefined() {
				return nil, fmt.Errorf("payload argument required: pass Uint8Array or null")
			}
			payload := []byte(nil)
			if arg := p[2]; !arg.IsNull() {
				payload = jsutil.JsArrayToSlice(arg)
			}
			return a.JoinWorkspace(p[0].String(), p[1].Bool(), payload)
		}),

		// is_workspace_owner(wksp: string): Promise<boolean>;
		"is_workspace_owner": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return a.IsWorkspaceOwner(p[0].String())
		}),

		// get_workspace(name: string, ignore: boolean): Promise<WorkspaceAPI>;
		"get_workspace": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return a.GetWorkspace(p[0].String(), p[1].Bool())
		}),

		// wait_user_key(wksp: string): Promise<void>;
		"wait_user_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return nil, a.WaitUserKey(p[0].String())
		}),

		// load_boot_state(load: () => Promise<Uint8Array|undefined>, persist: (state: Uint8Array) => Promise<void>): Promise<void>;
		"load_boot_state": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			// p[0]: load callback, p[1]: persist callback
			a.bootStateLoad = p[0]
			a.bootStatePersist = p[1]
			return nil, nil
		}),

		// on_boot_join_payload(cb: (workspace: string, preCertFullName: string, preCertKeyName: string, payload: Uint8Array) => Promise<boolean>): Promise<void>;
		"on_boot_join_payload": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) == 0 || p[0].IsUndefined() || p[0].IsNull() {
				a.bootJoinPayloadCb = js.Undefined()
				return nil, nil
			}
			a.bootJoinPayloadCb = p[0]
			return nil, nil
		}),
		"on_workspace_certificate": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			a.workspaceCertificateCb = p[0]
			return nil, nil
		}),
		"reconcile_workspace_certs": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if a.bootSyncSession == nil {
				return nil, fmt.Errorf("no active workspace")
			}
			workspace := a.bootSyncSession.group.Prefix(-1)
			return nil, a.restoreWorkspaceCertificates(a.bootSyncSession.client, workspace)
		}),

		// list_identity_keys(): Promise<{identity: string; local: any[]; peers: any[]}>;
		"list_identity_keys": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			return a.identityOverview()
		}),

		// list_workspace_certs(identity): Promise<string[]>;
		"list_workspace_certs": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) == 0 || p[0].String() == "" {
				return nil, fmt.Errorf("missing member identity")
			}
			if a.bootSyncSession == nil {
				return nil, fmt.Errorf("no active workspace")
			}
			identity, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, fmt.Errorf("invalid member identity: %w", err)
			}
			wkspName := a.bootSyncSession.group.Prefix(-1)
			out := js.Global().Get("Array").New()
			names, err := a.issuedWorkspaceCertNames(wkspName, identity)
			if err != nil {
				return nil, err
			}
			for _, certName := range names {
				out.Call("push", certName.String())
			}
			return out, nil
		}),

		// generate_identity_key(): Promise<any>;
		"generate_identity_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			entry, err := a.generateIdentityKey()
			if err != nil {
				return nil, err
			}
			return entry.toJs(), nil
		}),

		// import_identity_key(secret: Uint8Array): Promise<any>;
		"import_identity_key": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			entry, err := a.importIdentityKey(jsutil.JsArrayToSlice(p[0]))
			if err != nil {
				return nil, err
			}
			return entry.toJs(), nil
		}),

		// import_fast_join_identity(secret: Uint8Array, cert: Uint8Array, ownerCert: Uint8Array): Promise<any>;
		"import_fast_join_identity": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			entry, err := a.importFastJoinIdentity(
				jsutil.JsArrayToSlice(p[0]),
				jsutil.JsArrayToSlice(p[1]),
				jsutil.JsArrayToSlice(p[2]),
			)
			if err != nil {
				return nil, err
			}
			return entry.toJs(), nil
		}),

		// import_peer_certs(blobs: Uint8Array[]): Promise<any[]>;
		"import_peer_certs": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			blobArr := p[0]
			blobs := make([][]byte, blobArr.Length())
			for i := range blobs {
				blobs[i] = jsutil.JsArrayToSlice(blobArr.Index(i))
			}

			group := enc.Name(nil)
			if a.bootSyncSession != nil {
				group = a.bootSyncSession.group
			}
			entries, err := a.importPeerCerts(blobs, peerCertImportOpts{
				Published: false,
				Group:     group,
			})
			if err != nil {
				return nil, err
			}
			return entriesToJs(entries), nil
		}),

		// delete_identity_entry(certName: string): Promise<void>;
		"delete_identity_entry": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			name, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			return nil, a.deleteIdentityEntry(name)
		}),

		// export_identity_secret(keyName: string): Promise<Uint8Array>;
		"export_identity_secret": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			keyName, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			secret, err := a.exportIdentitySecret(keyName)
			if err != nil {
				return nil, err
			}
			return jsutil.SliceToJsArray(secret), nil
		}),

		// export_peer_certs(names: string[]): Promise<Uint8Array[]>;
		"export_peer_certs": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			raw := p[0]
			names := make([]enc.Name, 0, raw.Length())
			for i := 0; i < raw.Length(); i++ {
				name, err := enc.NameFromStr(raw.Index(i).String())
				if err != nil {
					return nil, err
				}
				names = append(names, name)
			}

			certs, err := a.exportPeerCerts(names)
			if err != nil {
				return nil, err
			}

			out := js.Global().Get("Array").New(len(certs))
			for i, wire := range certs {
				out.SetIndex(i, jsutil.SliceToJsArray(wire))
			}
			return out, nil
		}),

		// export_identity_cert(): Promise<Uint8Array>;
		"export_identity_cert": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			wire, err := a.exportIdentityCert()
			if err != nil {
				return nil, err
			}
			return jsutil.SliceToJsArray(wire), nil
		}),

		// export_identity_cert_by_name(certName: string): Promise<Uint8Array>;
		"export_identity_cert_by_name": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			certName, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			wire, err := a.exportIdentityCertByName(certName)
			if err != nil {
				return nil, err
			}
			return jsutil.SliceToJsArray(wire), nil
		}),

		// on_cert_revoked(cb): Promise<void>;
		"on_cert_revoked": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) == 0 || p[0].IsUndefined() || p[0].IsNull() {
				a.certRevokedCb = js.Undefined()
				return nil, nil
			}
			a.certRevokedCb = p[0]
			return nil, nil
		}),

		// list_revocations(workspace): Promise<Array<{cert_name; reason; invalidity_time; cert_hash; status}>>;
		"list_revocations": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) == 0 {
				return nil, fmt.Errorf("workspace is required")
			}
			workspace, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, err
			}
			entries, err := a.knownRevocations(workspace)
			if err != nil {
				return nil, err
			}
			out := js.Global().Get("Array").New()
			for _, e := range entries {
				out.Call("push", js.ValueOf(map[string]any{
					"cert_name":       e.Name.String(),
					"reason":          int(e.Rec.Reason),
					"invalidity_time": float64(e.Rec.InvalidityTime),
					"cert_hash":       encHex(e.Rec.CertHash),
					"status":          e.Rec.Status,
				}))
			}
			return out, nil
		}),

		// revoke_cert(certName, reason, invalidityTime): Promise<RevocationPublication>;
		"revoke_cert": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if len(p) < 3 || p[0].Type() != js.TypeString || !jsUnsignedInteger(p[1], 255) || !jsUnsignedInteger(p[2], 9007199254740991) {
				return nil, fmt.Errorf("invalid revocation arguments")
			}
			certName, err := enc.NameFromStr(p[0].String())
			if err != nil {
				return nil, fmt.Errorf("invalid cert name: %w", err)
			}
			result, err := a.revokeWorkspaceCertificate(certName, uint8(p[1].Int()), uint64(p[2].Float()))
			if err != nil {
				return nil, err
			}
			return js.ValueOf(result), nil
		}),
		"check_revocation_owner": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			if a.bootSyncSession == nil {
				return nil, fmt.Errorf("no active workspace")
			}
			_, err := a.workspaceOwnerSigner(a.bootSyncSession.group.Prefix(-1))
			return nil, err
		}),
		"begin_member_removal": jsutil.AsyncFunc(func(this js.Value, p []js.Value) (any, error) {
			session := a.bootSyncSession
			if session == nil {
				return nil, fmt.Errorf("no active workspace")
			}
			if _, err := a.workspaceOwnerSigner(a.bootSyncSession.group.Prefix(-1)); err != nil {
				return nil, err
			}
			a.membershipMu.Lock()
			if a.bootSyncSession != session {
				a.membershipMu.Unlock()
				return nil, fmt.Errorf("workspace changed before member removal")
			}
			var release js.Func
			release = js.FuncOf(func(this js.Value, args []js.Value) any {
				a.membershipMu.Unlock()
				release.Release()
				return nil
			})
			return release, nil
		}),
	}

	return js.ValueOf(api)
}

func jsUnsignedInteger(value js.Value, max float64) bool {
	if value.Type() != js.TypeNumber {
		return false
	}
	number := value.Float()
	return !math.IsNaN(number) && number >= 0 && number <= max && math.Trunc(number) == number
}

// resolveCertWire prefers retained evidence, then the public store. The legacy
// combined-name fallback is logged once and must still match the exact version.
func (a *App) resolveCertWire(certName enc.Name) ([]byte, error) {
	if !a.securityDb.IsUndefined() && !a.securityDb.IsNull() {
		stored, err := jsutil.Await(a.securityDb.Call("get_cert", certName.String()))
		if err != nil {
			return nil, err
		}
		if !stored.IsUndefined() && !stored.IsNull() {
			return exactCertificateWire(certName, jsutil.JsArrayToSlice(stored))
		}
	}
	wire, err := a.store.Get(certName, false)
	if err != nil {
		return nil, err
	}
	if wire != nil {
		return exactCertificateWire(certName, wire)
	}
	if len(certName) > 0 {
		wire, err = a.store.Get(certName.Prefix(-1), true)
		if err != nil {
			return nil, err
		}
		if wire != nil {
			cert, _, err := readSingleData(enc.Wire{wire})
			if err != nil {
				return nil, err
			}
			// A prefix hit for another version is an absent exact target, not
			// evidence that this record's certificate has been observed.
			if !cert.Name().Equal(certName) {
				return nil, fmt.Errorf("%w: %s (legacy lookup returned %s)", errCertificateNotFound, certName, cert.Name())
			}
			logOnce.Do(func() {
				log.Info(nil, "resolveCertWire: legacy combined-name cert hit", "name", certName)
			})
			return wire, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", errCertificateNotFound, certName)
}

func exactCertificateWire(name enc.Name, wire []byte) ([]byte, error) {
	cert, _, err := readSingleData(enc.Wire{wire})
	if err != nil {
		return nil, err
	}
	if !cert.Name().Equal(name) {
		return nil, fmt.Errorf("certificate name mismatch: wanted %s, got %s", name, cert.Name())
	}
	return wire, nil
}

func getTrustConfig(keychain ndn.KeyChain) (trust *security.TrustConfig, err error) {
	schema, err := trust_schema.NewLvsSchema(SchemaBytes)
	if err != nil {
		return
	}

	trust, err = security.NewTrustConfig(keychain, schema, []enc.Name{testbedRootName})
	if err != nil {
		return
	}
	trust.UseDataNameFwHint = true

	return
}

// WaitUserKey blocks until trust schema suggests a valid user key for the workspace.
func (a *App) WaitUserKey(groupStr string) error {
	group, err := enc.NameFromStr(groupStr)
	if err != nil {
		return err
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if err == nil && a.trust.Suggest(group.Append(enc.NewKeywordComponent("KD"))) != nil {
			return nil
		}
		<-ticker.C
	}
}

func (a *App) GatherAnchors() [][]byte {
	anchors := make([][]byte, 0)
	seen := make(map[string]struct{})

	add := func(nameStr string) {
		name, err := enc.NameFromStr(nameStr)
		if err != nil {
			log.Warn(a, "Failed to parse cert name for repo anchor", "name", nameStr, "err", err)
			return
		}
		key := name.String()
		if _, ok := seen[key]; ok {
			return
		}

		wire, _ := a.store.Get(name, false)
		if wire == nil && len(name) > 0 {
			wire, _ = a.store.Get(name.Prefix(-1), true)
		}
		if wire == nil {
			log.Warn(a, "Missing cert wire for repo anchor", "name", name)
			return
		}

		anchors = append(anchors, wire)
		seen[key] = struct{}{}
	}

	if local, err := a.localIdentityEntries(); err == nil {
		for _, entry := range local {
			add(entry.CertName)
		}
	} else {
		log.Warn(a, "Failed to list local identity certs for repo anchor set", "err", err)
	}

	if peers, err := a.peerIdentityEntries(); err == nil {
		for _, entry := range peers {
			add(entry.CertName)
		}
	} else {
		log.Warn(a, "Failed to list peer identity certs for repo anchor set", "err", err)
	}

	return anchors
}
