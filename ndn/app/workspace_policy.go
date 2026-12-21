package app

import enc "github.com/named-data/ndnd/std/encoding"

// The invitation document controls admission and removal. Ordinary members
// may update collaborative documents, but cannot change owner authorization.
func workspaceDocumentAllowed(publisher enc.Name, document string) bool {
	return document != "invite" || (len(publisher) == 1 && publisher[0].Equal(enc.NewKeywordComponent("owner")))
}
