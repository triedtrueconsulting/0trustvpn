// wgpeer is a throwaway WireGuard node for tests/desktop/connect.py.
//
// It runs entirely in userspace, so it needs no driver, no root and no
// interface, and works the same on a macOS or Windows CI runner. Like a real
// node it learns its peers by polling /api/v1/wg/peers. Inside the tunnel it
// answers http://10.64.0.1/ with its own name, which is how the test tells
// WHICH node a customer's traffic really reached.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type manifest struct {
	Peers []struct {
		PublicKey    string `json:"public_key"`
		AllowedIPs   string `json:"allowed_ips"`
		PresharedKey string `json:"preshared_key"`
	} `json:"peers"`
}

func hexKey(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		log.Fatalf("bad key from the control plane")
	}
	return hex.EncodeToString(raw)
}

// forwardDNS answers queries that arrive in the tunnel, as a real node does.
func forwardDNS(pc net.PacketConn, upstream string) {
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		go func() {
			c, err := net.Dial("udp", upstream)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
			if n, err := c.Read(buf); err == nil {
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}
}

func main() {
	node := flag.String("node", "", "node id")
	api := flag.String("api", "", "control plane base URL")
	psk := flag.String("psk", "", "node credential")
	port := flag.Int("port", 0, "UDP port to listen on")
	dns := flag.String("dns", "", "resolver to pass the tunnel's DNS queries to")
	flag.Parse()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tun, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.64.0.1")}, nil, 1420)
	if err != nil {
		log.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, *node+": "))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n",
		hex.EncodeToString(priv.Bytes()), *port)); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	ln, err := tnet.ListenTCPAddrPort(netip.MustParseAddrPort("10.64.0.1:80"))
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		log.Fatal(http.Serve(ln, http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, *node) })))
	}()

	if *dns != "" {
		pc, err := tnet.ListenUDPAddrPort(netip.MustParseAddrPort("10.64.0.1:53"))
		if err != nil {
			log.Fatal(err)
		}
		go forwardDNS(pc, net.JoinHostPort(*dns, "53"))
	}

	// Go away with the test, however the test ends: it holds our stdin.
	go func() {
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		os.Exit(0)
	}()

	// The test reads this line: it seeds the node's row with the key.
	fmt.Println(base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()))

	client := &http.Client{Timeout: 5 * time.Second}
	last := ""
	for ; ; time.Sleep(500 * time.Millisecond) {
		req, _ := http.NewRequest("GET", *api+"/api/v1/wg/peers?node_id="+*node, nil)
		req.Header.Set("X-Node-PSK", *psk)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		var m manifest
		err = json.NewDecoder(resp.Body).Decode(&m)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			log.Printf("%s: peers answered %d: %v", *node, resp.StatusCode, err)
			continue
		}
		var b strings.Builder
		b.WriteString("replace_peers=true\n")
		for _, p := range m.Peers {
			fmt.Fprintf(&b, "public_key=%s\n", hexKey(p.PublicKey))
			if p.PresharedKey != "" {
				fmt.Fprintf(&b, "preshared_key=%s\n", hexKey(p.PresharedKey))
			}
			for _, a := range strings.Split(p.AllowedIPs, ",") {
				fmt.Fprintf(&b, "allowed_ip=%s\n", strings.TrimSpace(a))
			}
		}
		if b.String() == last {
			continue
		}
		if err := dev.IpcSet(b.String()); err != nil {
			log.Fatal(err)
		}
		last = b.String()
	}
}
