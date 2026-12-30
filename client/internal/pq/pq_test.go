package pq

import (
	"crypto/mlkem"
	"encoding/base64"
	"testing"
)

func TestExchange(t *testing.T) {
	o, err := NewOffer()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(o.Public())
	ek, err := mlkem.NewEncapsulationKey768(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, ct := ek.Encapsulate()
	answer := base64.StdEncoding.EncodeToString(ct)
	a, err := o.PSK(answer, "device-a")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := o.PSK(answer, "device-b")
	if a == b {
		t.Error("the key does not depend on the device")
	}
	if k, _ := base64.StdEncoding.DecodeString(a); len(k) != 32 {
		t.Errorf("%d bytes is not a WireGuard key", len(k))
	}
	if _, err := o.PSK("AAAA", "device-a"); err == nil {
		t.Error("accepted a short answer")
	}
	if KeyID(a) == KeyID(b) || KeyID(a) == a {
		t.Error("the id does not identify the key")
	}
}
