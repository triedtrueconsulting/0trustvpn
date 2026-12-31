package obfs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"time"

	"golang.org/x/crypto/acme"
)

// LetsEncrypt is where public certificates come from.
const LetsEncrypt = acme.LetsEncryptURL

// KeepPublic replaces the self-signed certificate with one a browser accepts,
// and renews it. For a node with a name of its own: a stranger who looks then
// finds a website like any other, where a bare address with a self-signed
// certificate is merely nothing special.
//
// The key stays the same, so customers, who check only the key, notice
// nothing, and until this succeeds the self-signed one is served.
func (c *Certificate) KeepPublic(name, directory string) {
	wait := time.Minute
	for {
		ctx, done := context.WithTimeout(context.Background(), 5*time.Minute)
		until, err := c.obtain(ctx, name, directory)
		done()
		if err == nil {
			log.Printf("%s has a public certificate until %s", name, until.Format(time.DateOnly))
			wait = max(time.Until(until)*2/3, time.Hour)
		} else {
			// The authority refuses a name that asks too often.
			log.Printf("no public certificate for %s: %v", name, err)
			wait = min(wait*4, 12*time.Hour)
		}
		time.Sleep(wait)
	}
}

func (c *Certificate) obtain(ctx context.Context, name, directory string) (time.Time, error) {
	var none time.Time
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return none, err
	}
	cl := &acme.Client{Key: account, DirectoryURL: directory}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		return none, err
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		return none, err
	}
	defer c.challenge.Store(nil)
	for _, u := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return none, err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var ch *acme.Challenge
		for _, x := range z.Challenges {
			if x.Type == "tls-alpn-01" {
				ch = x
			}
		}
		if ch == nil {
			return none, errors.New("the authority offers no check over TLS")
		}
		proof, err := cl.TLSALPN01ChallengeCert(ch.Token, name)
		if err != nil {
			return none, err
		}
		c.challenge.Store(&proof)
		if _, err := cl.Accept(ctx, ch); err != nil {
			return none, err
		}
		if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
			return none, err
		}
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return none, err
	}
	key := c.cur.Load().PrivateKey
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{name}}, key.(crypto.Signer))
	if err != nil {
		return none, err
	}
	chain, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return none, err
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return none, err
	}
	c.cur.Store(&tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf})
	return leaf.NotAfter, nil
}
