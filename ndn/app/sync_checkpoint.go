package app

import (
	"fmt"
	"sync"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
	ndn_sync "github.com/named-data/ndnd/std/sync"
)

// appliedCheckpoint excludes fetched publications whose application writes
// have not completed. ALO's transport cursor alone cannot establish that.
type appliedCheckpoint struct {
	mutex     sync.Mutex
	applied   ndn_sync.SvMap[uint64]
	completed map[string]map[uint64]bool
	frozen    bool
}

func newAppliedCheckpoint(initial enc.Wire) (*appliedCheckpoint, error) {
	c := &appliedCheckpoint{applied: ndn_sync.NewSvMap[uint64](0), completed: make(map[string]map[uint64]bool)}
	if len(initial) != 0 {
		state, err := svs_ps.ParseInstanceState(enc.NewWireView(initial), true)
		if err != nil {
			return nil, err
		}
		if state.StateVector == nil {
			return nil, fmt.Errorf("boot checkpoint has no state vector")
		}
		for _, entry := range state.StateVector.Entries {
			for _, seq := range entry.SeqNoEntries {
				c.applied.Set(entry.Name.TlvStr(), seq.BootstrapTime, seq.SeqNo)
			}
		}
	}
	return c, nil
}

func (c *appliedCheckpoint) complete(pub ndn_sync.SvsPub) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	known := c.applied.Get(pub.Publisher.TlvStr(), pub.BootTime)
	if c.frozen || pub.SeqNum <= known {
		return
	}
	stream := fmt.Sprintf("%s:%d", pub.Publisher.TlvStr(), pub.BootTime)
	pending := c.completed[stream]
	if pending == nil {
		if len(c.completed) >= 128 {
			c.frozen = true
			return
		}
		pending = make(map[uint64]bool)
		c.completed[stream] = pending
	}
	if len(pending) >= 4096 {
		c.frozen = true
		return
	}
	pending[pub.SeqNum] = true
	for pending[known+1] {
		delete(pending, known+1)
		known++
	}
	c.applied.Set(pub.Publisher.TlvStr(), pub.BootTime, known)
	if len(pending) == 0 {
		delete(c.completed, stream)
	}
}

func (c *appliedCheckpoint) hasCompleted(pub ndn_sync.SvsPub) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if pub.SeqNum <= c.applied.Get(pub.Publisher.TlvStr(), pub.BootTime) {
		return true
	}
	if pub.IsSnapshot {
		return false
	}
	stream := fmt.Sprintf("%s:%d", pub.Publisher.TlvStr(), pub.BootTime)
	return c.completed[stream][pub.SeqNum]
}

// A history snapshot represents the complete prefix, including entries merged
// by compression. Call this only after every retained entry has been applied.
func (c *appliedCheckpoint) completeSnapshot(pub ndn_sync.SvsPub) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.frozen && pub.SeqNum > c.applied.Get(pub.Publisher.TlvStr(), pub.BootTime) {
		c.applied.Set(pub.Publisher.TlvStr(), pub.BootTime, pub.SeqNum)
		delete(c.completed, fmt.Sprintf("%s:%d", pub.Publisher.TlvStr(), pub.BootTime))
	}
}

func (c *appliedCheckpoint) freeze() {
	c.mutex.Lock()
	c.frozen = true
	c.mutex.Unlock()
}

func (c *appliedCheckpoint) encode(transport enc.Wire) (enc.Wire, error) {
	state, err := svs_ps.ParseInstanceState(enc.NewWireView(transport), true)
	if err != nil {
		return nil, err
	}
	if state.StateVector == nil {
		return nil, fmt.Errorf("transport checkpoint has no state vector")
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.frozen {
		return nil, fmt.Errorf("application checkpoint is frozen; restart to refetch the uncommitted range")
	}
	// The local producer advances only after its object commit succeeds.
	for _, entry := range state.StateVector.Entries {
		if c.frozen || !entry.Name.Equal(state.Name) {
			continue
		}
		for _, seq := range entry.SeqNoEntries {
			if seq.BootstrapTime == state.BootstrapTime {
				known := c.applied.Get(entry.Name.TlvStr(), seq.BootstrapTime)
				if seq.SeqNo > known {
					c.applied.Set(entry.Name.TlvStr(), seq.BootstrapTime, seq.SeqNo)
				}
			}
		}
	}
	state.StateVector = c.applied.Encode(func(seq uint64) uint64 { return seq })
	return state.Encode(), nil
}

func newProducerEpoch(initial enc.Wire, now time.Time) (enc.Wire, uint64, error) {
	// SVS v3 defines BootstrapTime in Unix seconds and rejects epochs more
	// than one day in the future. Keep that unit when advancing a restart.
	epoch := uint64(now.Unix())
	if len(initial) == 0 {
		return nil, epoch, nil
	}
	state, err := svs_ps.ParseInstanceState(enc.NewWireView(initial), true)
	if err != nil {
		return nil, 0, err
	}
	if epoch <= state.BootstrapTime {
		if state.BootstrapTime == ^uint64(0) {
			return nil, 0, fmt.Errorf("producer epoch overflow")
		}
		epoch = state.BootstrapTime + 1
	}
	if epoch > uint64(now.Unix())+86400 {
		return nil, 0, fmt.Errorf("producer epoch exceeds the SVS one-day clock-skew limit; check the persisted state and system clock")
	}
	state.BootstrapTime = epoch
	return state.Encode(), epoch, nil
}
