//go:build js && wasm

package app

import (
	"fmt"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	ndn_sync "github.com/named-data/ndnd/std/sync"
	jsutil "github.com/named-data/ndnd/std/utils/js"
)

func bootPublicationKey(pub ndn_sync.SvsPub) string {
	return fmt.Sprintf("%s:%d:%d", pub.Publisher.TlvStr(), pub.BootTime, pub.SeqNum)
}

func (a *App) blockBootCheckpoint(session *bootSyncSession, pub ndn_sync.SvsPub) {
	if session != nil {
		session.applyFailed = true
		session.pendingMu.Lock()
		if len(session.failed) < 1024 {
			session.failed[bootPublicationKey(pub)] = pub
		} else {
			session.checkpoint.freeze()
			log.Error(a, "Boot retry queue is full; restart to refetch the uncommitted range")
		}
		session.pendingMu.Unlock()
	}
}

func (a *App) withBootCheckpoint(session *bootSyncSession, handler func(ndn_sync.SvsPub)) func(ndn_sync.SvsPub) {
	return func(pub ndn_sync.SvsPub) {
		session.receiveMu.Lock()
		defer session.receiveMu.Unlock()
		if a.bootSyncSession != session {
			return
		}
		session.applyFailed = false
		session.pendingMu.Lock()
		delete(session.failed, bootPublicationKey(pub))
		session.pendingMu.Unlock()
		handler(pub)
		session.pendingMu.Lock()
		_, failed := session.failed[bootPublicationKey(pub)]
		session.pendingMu.Unlock()
		if !failed && !session.applyFailed {
			session.checkpoint.complete(pub)
		}
		if err := a.persistBootSessionState(session, pub.State); err != nil {
			log.Error(a, "Boot checkpoint was not persisted", "err", err)
		}
	}
}

func (a *App) persistBootSessionState(session *bootSyncSession, state enc.Wire) error {
	if session == nil || len(state) == 0 {
		return nil
	}
	if a.bootStatePersist.IsUndefined() || a.bootStatePersist.IsNull() {
		return fmt.Errorf("boot-state persistence is not configured")
	}
	session.persistMu.Lock()
	defer session.persistMu.Unlock()
	wire, err := session.checkpoint.encode(state)
	if err != nil {
		return err
	}
	_, err = jsutil.Await(a.bootStatePersist.Invoke(session.group.String(), jsutil.SliceToJsArray(wire.Join())))
	return err
}

func (a *App) startBootRetries(session *bootSyncSession, handler func(ndn_sync.SvsPub)) {
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		lastPublicationError := ""
		for range ticker.C {
			if a.bootSyncSession != session {
				return
			}
			session.pendingMu.Lock()
			pending := make([]ndn_sync.SvsPub, 0, len(session.failed))
			for _, pub := range session.failed {
				pending = append(pending, pub)
			}
			session.pendingMu.Unlock()
			for _, pub := range pending {
				handler(pub)
			}
			if session.owner {
				if err := a.retryPendingRevocations(session.client, session); err != nil {
					if err.Error() != lastPublicationError {
						log.Warn(a, "Revocation publication remains queued", "err", err)
						lastPublicationError = err.Error()
					}
				} else {
					lastPublicationError = ""
				}
			}
		}
	}()
}
