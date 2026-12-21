package tlv

import (
	enc "github.com/named-data/ndnd/std/encoding"
)

// WkspKeyMember returns the full personal identity in a final member certificate.
// Workspace names are user-chosen; neither interior marker searches nor string
// prefixes identify the workspace/member boundary.
func WkspKeyMember(name, workspace enc.Name) (enc.Name, bool) {
	if len(workspace) < 3 || len(workspace) > 8 || !workspace[0].IsGeneric("ndn") ||
		len(name) < len(workspace)+6 || !workspace.IsPrefix(name) ||
		!name.At(-4).IsGeneric("KEY") || name.At(-3).Typ != enc.TypeGenericNameComponent || len(name.At(-3).Val) == 0 ||
		!name.At(-2).IsGeneric("anchor") || !name.At(-1).IsVersion() {
		return nil, false
	}
	for _, comp := range workspace[1:] {
		if comp.Typ != enc.TypeGenericNameComponent || len(comp.Val) == 0 || comp.IsGeneric("KEY") {
			return nil, false
		}
	}
	versionLength := len(name.At(-1).Val)
	if versionLength != 1 && versionLength != 2 && versionLength != 4 && versionLength != 8 {
		return nil, false
	}
	member := name[len(workspace) : len(name)-4]
	if len(member) < 2 || len(member) > 7 || !member[0].IsGeneric("ndn") {
		return nil, false
	}
	for _, comp := range member[1:] {
		if comp.Typ != enc.TypeGenericNameComponent || len(comp.Val) == 0 || comp.IsGeneric("KEY") {
			return nil, false
		}
	}
	return member, true
}

func IsWkspKeyCertName(name, workspace enc.Name) bool {
	_, ok := WkspKeyMember(name, workspace)
	return ok
}
