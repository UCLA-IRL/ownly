package app

import "testing"

func TestWorkspaceAuthorizationDocumentIsOwnerOnly(t *testing.T) {
	member := issuedCertTestName(t, "/ndn/bob")
	owner := issuedCertTestName(t, "/32=owner")
	if workspaceDocumentAllowed(member, "invite") {
		t.Fatal("member can change admission state")
	}
	if !workspaceDocumentAllowed(owner, "invite") {
		t.Fatal("owner cannot replicate admission state")
	}
	if !workspaceDocumentAllowed(member, "notes") {
		t.Fatal("member cannot edit ordinary documents")
	}
	if workspaceDocumentAllowed(issuedCertTestName(t, "/owner"), "invite") {
		t.Fatal("generic owner component bypasses publisher check")
	}
	if workspaceDocumentAllowed(issuedCertTestName(t, "/32=owner/extra"), "invite") {
		t.Fatal("owner prefix bypasses publisher check")
	}
}
