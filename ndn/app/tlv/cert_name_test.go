package tlv

import (
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
)

func TestIsWkspKeyCertName(t *testing.T) {
	workspace, _ := enc.NameFromStr("/ndn/alice/research")
	for _, test := range []struct {
		name string
		want bool
	}{
		{"/ndn/alice/research/ndn/bob/KEY/k1/anchor/v=1", true},
		{"/ndn/alice/research/ndn/edu/ucla/bob/KEY/k1/anchor/v=2", true},
		{"/ndn/alice/research/32=owner/KEY/k1/anchor/v=1", false},
		{"/ndn/alice/research/KEY/k1/self/v=1", false},
		{"/ndn/bob/KEY/k1/identity/v=1", false},
		{"/ndn/alice/research/ndn/bob/KEY/k1/pre/v=1", false},
		{"/ndn/alice/research/ndn/bob/KEY/k1/ephemeral/v=1", false},
		{"/ndn/alice/research/ndn/bob/KEY/k1/anchor/v=1/extra", false},
		{"/ndn/alice/research/ndn/bob/KEY/k1/anchor/not-version", false},
		{"/ndn/alice/research2/ndn/bob/KEY/k1/anchor/v=1", false},
		{"/ndn/alice/research/bob/KEY/k1/anchor/v=1", false},
		{"/ndn/alice/research/ndn/KEY/bob/KEY/k1/anchor/v=1", false},
		{"/ndn/alice/research/ndn/bob/not-KEY/k1/anchor/v=1", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			name, err := enc.NameFromStr(test.name)
			if err != nil {
				t.Fatal(err)
			}
			if got := IsWkspKeyCertName(name, workspace); got != test.want {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
	name, _ := enc.NameFromStr("/ndn/alice/research/ndn/bob/KEY/k1/anchor/v=1")
	member, ok := WkspKeyMember(name, workspace)
	if !ok || member.String() != "/ndn/bob" {
		t.Fatalf("unexpected member: %s", member)
	}
	name[len(name)-1] = enc.Component{Typ: enc.TypeVersionNameComponent, Val: []byte{1, 2, 3}}
	if IsWkspKeyCertName(name, workspace) {
		t.Fatal("accepted malformed version NNI")
	}
}
