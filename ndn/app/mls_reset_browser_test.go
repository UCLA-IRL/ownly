//go:build js && wasm

package app

import (
	"strings"
	"syscall/js"
	"testing"

	jsutil "github.com/named-data/ndnd/std/utils/js"
)

func TestBrowserRemoteMlsResetDisabled(t *testing.T) {
	called := false
	callback := js.FuncOf(func(js.Value, []js.Value) any {
		called = true
		return nil
	})
	defer callback.Release()
	handler := jsutil.AsyncFunc(rejectRemoteMlsReset)
	defer handler.Release()
	for _, test := range []struct {
		name string
		args []any
	}{
		{"registration", []any{"/ndn/alice/device/owner", callback}},
		{"sending", []any{"/ndn/alice/research/root/32=MLS_RST_REQ/ndn/alice/device/owner/request/ndn/bob"}},
		{"missing arguments", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := jsutil.Await(handler.Invoke(test.args...)); err == nil || !strings.Contains(err.Error(), "remote MLS reset is disabled") {
				t.Fatalf("disabled reset did not reject: %v", err)
			}
			if called {
				t.Fatal("disabled reset invoked the destructive callback")
			}
		})
	}
}
