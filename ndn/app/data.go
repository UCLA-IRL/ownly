package app

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
)

// ReadData requires a single envelope. Enforce that before retaining evidence
// or passing an untrusted certificate to an importer that accepts multiple packets.
func readSingleData(wire enc.Wire) (ndn.Data, enc.Wire, error) {
	reader := enc.NewWireView(wire)
	if _, err := reader.ReadTLNum(); err != nil {
		return nil, nil, err
	}
	length, err := reader.ReadTLNum()
	if err != nil || uint64(length) != uint64(reader.Length()-reader.Pos()) {
		return nil, nil, fmt.Errorf("expected exactly one Data envelope")
	}
	return spec.Spec{}.ReadData(enc.NewWireView(wire))
}
