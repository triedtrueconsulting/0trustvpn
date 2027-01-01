// Package pq agrees the WireGuard pre-shared key with ML-KEM-768, the
// key exchange NIST standardised against quantum computers (FIPS 203).
//
// WireGuard's own handshake is X25519, which a large enough quantum computer
// breaks, and traffic recorded today can wait for one. WireGuard mixes the
// pre-shared key into every session key, so while that key is out of reach the
// recording stays closed. Sending it over HTTPS would only move the problem,
// because that connection can be recorded too. So the client sends an ML-KEM
// public key, the control plane answers with a ciphertext, and the key itself
// never crosses the network. The exit node gets it the same way.
//
// What it does not do: authentication is still classical everywhere, so this
// protects against somebody recording now and decrypting later, and not
// against somebody who has a quantum computer while the connection is being
// set up.
package pq

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// These strings and the ones in api/pq.py have to be the same.
const (
	labelDevice = "0trust device psk v1"
	labelNode   = "0trust node psk box v1"
	labelID     = "0trust psk id v1"
)

// Offer is one exchange, client side.
type Offer struct{ key *mlkem.DecapsulationKey768 }

// NewOffer starts an exchange.
func NewOffer() (*Offer, error) {
	k, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Offer{k}, nil
}

// Public is what to send, base64.
func (o *Offer) Public() string {
	return base64.StdEncoding.EncodeToString(o.key.EncapsulationKey().Bytes())
}

// PSK turns the answer into the pre-shared key for the device with this
// WireGuard public key.
func (o *Offer) PSK(answer, devicePubkey string) (string, error) {
	shared, err := open(o.key, answer)
	if err != nil {
		return "", err
	}
	k, err := hkdf.Key(sha256.New, shared, nil, labelDevice+" "+devicePubkey, 32)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k), nil
}

func open(k *mlkem.DecapsulationKey768, answer string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(answer)
	if err != nil {
		return nil, fmt.Errorf("pq: answer is not base64: %w", err)
	}
	return k.Decapsulate(ct)
}

// KeyID names a pre-shared key without revealing it, so that client and
// control plane can find out they already share one.
func KeyID(psk string) string {
	h := sha256.Sum256([]byte(labelID + " " + psk))
	return base64.StdEncoding.EncodeToString(h[:16])
}

// NewNodeKey makes a node's long-term key pair: the public half to register,
// and the seed the node keeps in memory.
func NewNodeKey() (public, seed string, err error) {
	k, err := mlkem.GenerateKey768()
	if err != nil {
		return "", "", err
	}
	e := base64.StdEncoding.EncodeToString
	return e(k.EncapsulationKey().Bytes()), e(k.Bytes()), nil
}

// Box is a set of pre-shared keys sealed for one node.
type Box struct {
	Answer string `json:"psk_kem_ct"`
	Box    string `json:"psk_box"`
}

// OpenBox returns the keys in a box, by device public key.
func OpenBox(seed string, b Box) (map[string]string, error) {
	raw, err := base64.StdEncoding.DecodeString(seed)
	if err != nil {
		return nil, fmt.Errorf("pq: seed is not base64: %w", err)
	}
	k, err := mlkem.NewDecapsulationKey768(raw)
	if err != nil {
		return nil, err
	}
	shared, err := open(k, b.Answer)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, shared, nil, labelNode, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed, err := base64.StdEncoding.DecodeString(b.Box)
	if err != nil {
		return nil, err
	}
	// A zero nonce is right here: the key is used for this one box.
	plain, err := g.Open(nil, make([]byte, g.NonceSize()), sealed, nil)
	if err != nil {
		return nil, errors.New("pq: the box was sealed for a different key")
	}
	var out map[string]string
	return out, json.Unmarshal(plain, &out)
}
