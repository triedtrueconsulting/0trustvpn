package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The tunnel changes the route between two requests, so a second request must
// never travel on the first one's connection.
func TestEveryRequestOpensItsOwnConnection(t *testing.T) {
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.RemoteAddr] = true
		w.Write([]byte("{}"))
	}))
	defer srv.Close()
	c := New(srv.URL, "t")
	for i := 0; i < 3; i++ {
		if err := c.do("GET", "/", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 3 {
		t.Errorf("3 requests used %d connections", len(seen))
	}
}
