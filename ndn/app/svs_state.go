//go:build js && wasm

package app

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	svsv3 "github.com/named-data/ndnd/std/ndn/svs/v3"
	"github.com/named-data/ndnd/std/ndn/svs_ps"
)

// Restore only the local producer cursor from the publish checkpoint. Its
// receive progress may predate the separately saved acknowledgement state.
func restorePublishState(wire, published enc.Wire) (enc.Wire, error) {
	if published.Length() == 0 {
		return wire, nil
	}
	producer, err := svs_ps.ParseInstanceState(enc.NewWireView(published), true)
	if err != nil {
		return nil, err
	}
	state := &svs_ps.InstanceState{
		Name: producer.Name, BootstrapTime: producer.BootstrapTime,
		StateVector: &svsv3.StateVector{},
	}
	if wire.Length() > 0 {
		state, err = svs_ps.ParseInstanceState(enc.NewWireView(wire), true)
		if err != nil {
			return nil, err
		}
	}
	if !state.Name.Equal(producer.Name) || state.BootstrapTime != producer.BootstrapTime {
		return nil, fmt.Errorf("publish checkpoint identity or boot mismatch")
	}
	if state.StateVector == nil || producer.StateVector == nil {
		return nil, fmt.Errorf("SVS checkpoint is missing its state vector")
	}

	var seq uint64
	for _, node := range producer.StateVector.Entries {
		if node.Name.Equal(producer.Name) {
			for _, entry := range node.SeqNoEntries {
				if entry.BootstrapTime == producer.BootstrapTime {
					seq = max(seq, entry.SeqNo)
				}
			}
		}
	}
	if seq == 0 {
		return nil, fmt.Errorf("publish checkpoint is missing its producer sequence")
	}
	for _, node := range state.StateVector.Entries {
		if node.Name.Equal(state.Name) {
			for _, entry := range node.SeqNoEntries {
				if entry.BootstrapTime == state.BootstrapTime {
					entry.SeqNo = max(entry.SeqNo, seq)
					return state.Encode(), nil
				}
			}
			node.SeqNoEntries = append(node.SeqNoEntries, &svsv3.SeqNoEntry{
				BootstrapTime: state.BootstrapTime, SeqNo: seq,
			})
			return state.Encode(), nil
		}
	}
	state.StateVector.Entries = append(state.StateVector.Entries, &svsv3.StateVectorEntry{
		Name:         state.Name,
		SeqNoEntries: []*svsv3.SeqNoEntry{{BootstrapTime: state.BootstrapTime, SeqNo: seq}},
	})
	return state.Encode(), nil
}
