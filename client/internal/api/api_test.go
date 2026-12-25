package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A GitHub Mac, whose hostname is longer than 64 characters, could not connect
// at all: the control plane refused the registration over its name.
func TestRegisterSendsAnAcceptableDeviceName(t *testing.T) {
	var got RegisterReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = RegisterReq{}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	for in, want := range map[string]string{
		"laptop":                "laptop",
		"":                      "unnamed",
		strings.Repeat("é", 70): strings.Repeat("é", 64),
	} {
		if _, err := New(srv.URL, "T").Register(RegisterReq{DeviceName: in}); err != nil {
			t.Fatal(err)
		}
		if got.DeviceName != want {
			t.Errorf("device name %q was sent as %q, want %q", in, got.DeviceName, want)
		}
	}
}
