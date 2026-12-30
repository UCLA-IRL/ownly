//go:build js && wasm

package app

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"sync"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/merklelog"
	"github.com/named-data/ndnd/std/ndn"
	merkledef "github.com/named-data/ndnd/std/ndn/merklelog"
	"github.com/named-data/ndnd/std/object"
	"github.com/named-data/ndnd/std/security"
	ndn_sync "github.com/named-data/ndnd/std/sync"
)

// The endpoint is routing configuration. Response authorization and append
// signing are defined by schema.trust.
var historyLogName, _ = enc.NameFromStr("/ndn/edu/ucla/ndnd/merkle")

// historyLogScopeID binds durable rows to the endpoint and LVS signer policy.
// A future signer or endpoint change must use a new ID, never retarget rows.
const historyLogScopeID = "ucla-ndnd-merkle/site-issued-v1"

// historyReader returns a client for retained workspace Data.
func (a *App) historyReader(client ndn.Client, requester enc.Name, allowMissingHistory bool) (ndn.Client, error) {
	if len(historyLogName) == 0 {
		return client, nil
	}

	proofClient, err := a.historyLogClient(requester)
	if err != nil {
		return nil, err
	}
	policy := merklelog.NewCertExpiredPolicy(proofClient)
	if allowMissingHistory {
		policy = allowMissingHistoryPolicy(proofClient, policy)
	}
	return withHistoryExpiry(client, policy), nil
}

// Magic only waives expiry after an authenticated NotFound response.
// Included packets still use the SDK's ingestion-time policy.
func allowMissingHistoryPolicy(proofClient *merklelog.Client, historyPolicy ndn.CertExpiredCallback) ndn.CertExpiredCallback {
	return func(args ndn.CertExpiredCallbackArgs, complete func(error)) {
		if args.Data == nil || args.RawData.Length() == 0 {
			historyPolicy(args, complete)
			return
		}
		hash := sha256.Sum256(args.RawData.Join())
		proofClient.Check(hash[:], func(response *merkledef.CheckResponse, err error) {
			if err != nil {
				complete(fmt.Errorf("Merkle log check failed: %w", err))
				return
			}
			if response.Result.Status == merkledef.CheckStatusNotFound {
				security.IgnoreExpiredCert(args, complete)
				return
			}
			// A second check keeps proof and ingestion-time handling in the SDK.
			historyPolicy(args, complete)
		})
	}
}

// historyLogClient constructs a client whose requests and responses use ordinary
// current-validity trust. Historical expiry is only applied by historyReader.
func (a *App) historyLogClient(requester enc.Name) (*merklelog.Client, error) {
	// The log client uses the application's unmodified SchemaBytes trust setup.
	// It deliberately has no history policy: proof responses require a currently
	// valid signer and cannot be justified by another proof.
	trust, err := getTrustConfig(a.keychain)
	if err != nil {
		return nil, err
	}
	return merklelog.NewClient(
		object.NewClient(a.engine, a.store, trust), historyLogName, requester,
	)
}

// historyExpiryClient adds the history policy only to object consumption.
// Direct validation, live SVS, and command traffic retain current-validity checks.
type historyExpiryClient struct {
	ndn.Client
	onCertExpired ndn.CertExpiredCallback
	failureMu     sync.Mutex
	failures      map[string]historyFetchFailure
	pendingPubs   map[*ndn.ConsumeExtArgs]bool // true if a snapshot covered the in-flight fetch
	truncated     bool
}

type historyFetchFailure struct {
	Name        enc.Name
	Count       int
	FirstFailed int64
	LastFailed  int64
	Error       string
}

const historyFailureLimit = 64

// Keep bounded observations only; this does not alter validation or retries.
func (c *historyExpiryClient) observeFetch(args *ndn.ConsumeExtArgs, err error) {
	c.failureMu.Lock()
	defer c.failureMu.Unlock()
	covered := c.pendingPubs[args]
	delete(c.pendingPubs, args)
	if covered {
		return
	}
	name := args.Name.String()
	if err == nil {
		delete(c.failures, name)
		return
	}
	if c.failures == nil {
		c.failures = make(map[string]historyFetchFailure)
	}
	entry, exists := c.failures[name]
	if !exists && len(c.failures) >= historyFailureLimit {
		oldest := ""
		for key, failure := range c.failures {
			if oldest == "" || failure.LastFailed < c.failures[oldest].LastFailed {
				oldest = key
			}
		}
		delete(c.failures, oldest)
		c.truncated = true
	}
	now := time.Now().UnixMilli()
	if entry.Count == 0 {
		entry.Name = args.Name.Clone()
		entry.FirstFailed = now
	}
	entry.Count++
	entry.LastFailed = now
	entry.Error = err.Error()
	c.failures[name] = entry
}

// ALO stops retrying publications covered by a history snapshot.
func (c *historyExpiryClient) clearCovered(group enc.Name, coverage []ndn_sync.SvsPubRange) {
	c.failureMu.Lock()
	defer c.failureMu.Unlock()
	for _, span := range coverage {
		prefix := group.Append(span.Publisher...).Append(enc.NewTimestampComponent(span.BootTime))
		covered := func(name enc.Name) bool {
			seq := name.At(-2).NumberVal()
			return len(name) == len(prefix)+2 && prefix.IsPrefix(name) &&
				name.At(-2).IsSequenceNum() && span.First <= seq && seq <= span.Last &&
				name.At(-1).Equal(enc.NewVersionComponent(enc.VersionImmutable))
		}
		for key, failure := range c.failures {
			if covered(failure.Name) {
				delete(c.failures, key)
			}
		}
		for args := range c.pendingPubs {
			if covered(args.Name) {
				c.pendingPubs[args] = true
			}
		}
	}
}

func (c *historyExpiryClient) fetchDiagnostics() map[string]any {
	c.failureMu.Lock()
	defer c.failureMu.Unlock()
	names := make([]string, 0, len(c.failures))
	for name := range c.failures {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]any, 0, len(names))
	for _, name := range names {
		entry := c.failures[name]
		rows = append(rows, map[string]any{
			"name": name, "failures": entry.Count, "first_failed": entry.FirstFailed,
			"last_failed": entry.LastFailed, "error": entry.Error,
		})
	}
	return map[string]any{"available": true, "failures": rows, "limit": historyFailureLimit, "truncated": c.truncated}
}

func withHistoryExpiry(client ndn.Client, onCertExpired ndn.CertExpiredCallback) ndn.Client {
	return &historyExpiryClient{
		Client: client, onCertExpired: onCertExpired,
		pendingPubs: make(map[*ndn.ConsumeExtArgs]bool),
	}
}

func (c *historyExpiryClient) Consume(name enc.Name, callback func(ndn.ConsumeState)) {
	c.ConsumeExt(ndn.ConsumeExtArgs{Name: name, Callback: callback})
}

func (c *historyExpiryClient) ConsumeExt(args ndn.ConsumeExtArgs) {
	if args.Name.At(-2).IsSequenceNum() {
		c.failureMu.Lock()
		c.pendingPubs[&args] = false
		c.failureMu.Unlock()
	}
	args.OnCertExpired = c.onCertExpired
	onComplete := args.Callback
	args.Callback = func(status ndn.ConsumeState) {
		c.observeFetch(&args, status.Error())
		if err := status.Error(); err != nil {
			log.Warn(nil, "History object fetch failed", "name", status.Name(), "err", err)
		}
		onComplete(status)
	}
	c.Client.ConsumeExt(args)
}
