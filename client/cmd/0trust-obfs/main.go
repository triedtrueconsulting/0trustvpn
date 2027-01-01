// Command 0trust-obfs is the node half of the stealth transport.
//
// It listens on one port, over UDP and over HTTPS, opens what customers
// sealed, and hands the WireGuard datagrams inside to the node's own tunnel
// listener. For a two-country route it seals them again and sends them to the
// exit node's relay. Replies go back the same way.
//
// It is deliberately a separate process from meshd. meshd runs as root
// because it drives `wg syncconf`, `nft` and `ip route`; this parses
// attacker-supplied bytes off a public port and needs none of that, so it
// runs unprivileged under its own systemd unit and can be stopped without
// touching the data plane.
//
// The port allowlist is not optional and not inferred. Every customer on a
// node holds the same key, so a relay that forwarded to whatever a packet
// named would be an open proxy with a published password.
//
// The -new-* and -open-psks modes are helpers for the scripts beside it,
// which have no ML-KEM and no certificate tooling of their own.
package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0trust/cli/internal/obfs"
	"github.com/0trust/cli/internal/pq"
)

func main() {
	var (
		listen   = flag.String("listen", ":443", "comma-separated addresses to listen on, for UDP and TCP")
		ports    = flag.String("wg-ports", "", "comma-separated local WireGuard ports to forward to, e.g. 51820,52000-52099")
		hops     = flag.String("hops", "", "file naming the exit for each entry port, kept by meshd")
		control  = flag.String("control", "", "host:port of the control plane, reachable through this node; empty for not")
		idle     = flag.Duration("idle", 3*time.Minute, "forget a client after this long with no traffic")
		genkey   = flag.Bool("genkey", false, "print a fresh relay key and exit")
		newCert  = flag.String("new-cert", "", "print the pin and the certificate for this name or address, and exit")
		newKEM   = flag.Bool("new-kem", false, "print a fresh ML-KEM public key and seed, and exit")
		openPSKs = flag.Bool("open-psks", false, "read a box of pre-shared keys on stdin, print them, and exit")
		acmeFor  = flag.String("acme", "", "comma-separated names to get a public certificate for; each must lead to one of the addresses")
		acmeDir  = flag.String("acme-dir", cmp.Or(os.Getenv("ZTV_ACME_DIR"), obfs.LetsEncrypt), "the certificate authority")
		version  = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	log.SetPrefix("0trust-obfs: ")

	two := func(a, b string, err error) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s %s\n", a, b)
	}
	switch {
	case *version:
		fmt.Println("0trust-obfs (relay v2)")
		return
	case *genkey:
		k, err := obfs.NewKey()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(k)
		return
	case *newCert != "":
		two(obfs.NewCertificate(*newCert))
		return
	case *newKEM:
		two(pq.NewNodeKey())
		return
	case *openPSKs:
		var b pq.Box
		if err := json.NewDecoder(os.Stdin).Decode(&b); err != nil {
			log.Fatal(err)
		}
		m, err := pq.OpenBox(os.Getenv("ZTV_NODE_KEM_SEED"), b)
		if err != nil {
			log.Fatal(err)
		}
		json.NewEncoder(os.Stdout).Encode(m)
		return
	}

	// Secrets come from the environment, never a flag: an argument is visible
	// in `ps` to every account on the box.
	key := os.Getenv("ZTV_OBFS_KEY")
	if key == "" {
		log.Fatal("ZTV_OBFS_KEY is empty — refusing to start without a key")
	}
	allowed, err := parsePorts(*ports)
	if err != nil {
		log.Fatalf("--wg-ports: %v", err)
	}
	srv, err := obfs.NewServer(key, allowed, *idle, *hops)
	if err != nil {
		log.Fatal(err)
	}

	// Say what is actually running, so that an operator who believes a path
	// is on and is wrong can tell from the journal.
	addrs := splitList(*listen)
	var certs []*obfs.Certificate
	for _, blob := range splitList(os.Getenv("ZTV_OBFS_TLS")) {
		cert, err := obfs.ParseCertificate(blob)
		if err != nil {
			log.Fatal(err)
		}
		certs = append(certs, cert)
	}
	https := "no HTTPS (ZTV_OBFS_TLS is empty)"
	if len(certs) > 0 {
		if len(certs) != len(addrs) {
			log.Fatalf("%d address(es) and %d certificate(s); they have to match", len(addrs), len(certs))
		}
		https = "HTTPS on tcp"
	}
	errs := make(chan error, 2*len(addrs))
	readers := runtime.GOMAXPROCS(0)
	if len(addrs) > 1 {
		readers = max(1, readers/2)
	}
	for i, a := range addrs {
		if len(certs) > 0 {
			go func() { errs <- srv.ServeHTTPS(a, certs[i], *control) }()
		}
		go func() { errs <- srv.ListenAndServe(a, readers) }()
	}
	for _, name := range splitList(*acmeFor) {
		if c := certFor(name, addrs, certs); c != nil {
			go c.KeepPublic(name, *acmeDir)
		} else {
			log.Printf("%s does not lead to this node, so it gets no public certificate", name)
		}
	}
	log.Printf("listening on %s, sealed UDP and %s, forwarding to %d local port(s), idle %s",
		*listen, https, len(allowed), *idle)
	log.Fatal(<-errs)
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// certFor finds the certificate of the address a name leads to.
func certFor(name string, addrs []string, certs []*obfs.Certificate) *obfs.Certificate {
	ips, _ := net.LookupHost(name)
	for i := range certs {
		host, _, _ := net.SplitHostPort(addrs[i])
		if slices.Contains(ips, host) || (len(certs) == 1 && len(ips) > 0) {
			return certs[i]
		}
	}
	return nil
}

// parsePorts turns "51820,52000-52099" into a list.
//
// Ranges are here because multi-hop gives every device its own entry port on
// the entry node (52000-59999), and enumerating eight thousand flags is not
// a configuration format.
func parsePorts(spec string) ([]uint16, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("no ports given")
	}
	var out []uint16
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		first, last, isRange := strings.Cut(part, "-")
		a, err := port(first)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = port(last); err != nil {
				return nil, err
			}
		}
		if b < a {
			return nil, fmt.Errorf("range %q runs backwards", part)
		}
		if b-a > 16384 {
			return nil, fmt.Errorf("range %q is %d ports; that is not a configuration, it is a mistake", part, b-a+1)
		}
		for p := a; p <= b; p++ {
			out = append(out, uint16(p))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports given")
	}
	return out, nil
}

func port(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%q is not a port", s)
	}
	return n, nil
}
