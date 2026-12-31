// Package api is a thin HTTP client for the 0trust control plane.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0trust/cli/internal/obfs"
	"github.com/0trust/cli/internal/pq"
)

// The largest response this API produces is a device list — 8 devices of a
// few hundred bytes each. 1 MB is three orders of magnitude of headroom and
// still small enough to be harmless.
const maxResponseBytes = 1 << 20

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// Transport opens a new connection for every request. The app stays running
// while the tunnel comes up, moves and goes down, and a connection opened
// before that is stuck on the old route: the next request used it, waited the
// full timeout and failed, so changing region right after connecting did not
// work.
var Transport http.RoundTripper = func() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableKeepAlives = true
	// Short, because a blocked address gives no answer at all and there may
	// be another way through. See viaRelays.
	t.DialContext = (&net.Dialer{Timeout: 6 * time.Second}).DialContext
	t.TLSHandshakeTimeout = 6 * time.Second
	return t
}()

// viaRelays reaches the control plane directly or through a node, whichever
// is right to try first.
//
// Directly, the network sees the service's name, twice: in the DNS lookup and
// in the TLS greeting. That is all a filter needs, and it comes before there
// is a tunnel to hide it. So while the tunnel is down a customer with stealth
// on goes through a node they used before. With the tunnel up the direct way
// is inside it. Whichever fails to connect, the other is tried, except that
// maximum stealth never goes direct.
type viaRelays struct {
	relays      []obfs.Endpoint
	first, only bool
}

// errSent marks a request that went out and may have been acted on. Asking
// again could open a second invoice.
type errSent struct{ error }

func (e errSent) Unwrap() error { return e.error }

func (v viaRelays) RoundTrip(req *http.Request) (*http.Response, error) {
	relays := v.relays
	// Only HTTPS goes through a node: it must not be able to read the token.
	if req.URL.Scheme != "https" {
		relays = nil
	}
	var direct error
	if !v.first || len(relays) == 0 {
		var resp *http.Response
		if resp, direct = attempt(req, Transport); direct == nil || isSent(direct) {
			return resp, direct
		}
	} else if len(relays) > 2 {
		// The direct way has to get its turn before the request times out.
		relays = relays[:2]
	}
	for _, ep := range relays {
		if req.Context().Err() != nil {
			break
		}
		t := Transport.(*http.Transport).Clone()
		t.Proxy = nil
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return obfs.DialControl(ctx, ep)
		}
		if resp, err := attempt(req, t); err == nil || isSent(err) {
			return resp, err
		}
	}
	switch {
	case direct != nil:
		return nil, direct
	case v.only:
		return nil, errors.New("no node you used before answers, and with maximum stealth on " +
			"the app does not contact the service directly, because the network would see its name")
	}
	return attempt(req, Transport)
}

func isSent(err error) bool {
	var s errSent
	return errors.As(err, &s)
}

func attempt(req *http.Request, t http.RoundTripper) (*http.Response, error) {
	var sent atomic.Bool
	trace := &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }}
	again := req.Clone(httptrace.WithClientTrace(req.Context(), trace))
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		again.Body = body
	}
	resp, err := t.RoundTrip(again)
	if err != nil && sent.Load() {
		return nil, errSent{err}
	}
	return resp, err
}

// New makes a client. relays are nodes to go through if the control plane
// cannot be reached directly. See also RelaysFirst.
func New(baseURL, token string, relays ...obfs.Endpoint) *Client {
	return &Client{
		BaseURL: baseURL,
		Token:   token,
		HTTP: &http.Client{
			Timeout:   30 * time.Second,
			Transport: viaRelays{relays: relays},
		},
	}
}

// RelaysFirst makes the client go through a node before it tries directly, or
// with only set, instead of trying directly. It does nothing when no node is
// known yet, as on the first connection a device ever makes.
func (c *Client) RelaysFirst(only bool) *Client {
	v := c.HTTP.Transport.(viaRelays)
	v.first, v.only = true, only
	c.HTTP.Transport = v
	return c
}

func (c *Client) do(method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(buf)
	}

	req, err := http.NewRequest(method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.Token != "" {
		req.Header.Set("X-Account-Token", c.Token)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("api request: %w", err)
	}
	defer resp.Body.Close()

	// Cap what we are willing to read. Every response this API sends is a
	// small JSON object — the largest is a device list, a few KB — but
	// io.ReadAll and json.Decoder will both consume whatever arrives, and
	// the 20s client timeout is a lot of bytes on a fast link. The endpoint
	// is not always ours in practice: ZTV_API_BASE points elsewhere in
	// testing, and a captive portal will happily answer with a page of its
	// own. Bounding it turns "the client ate all the memory on the laptop"
	// into an ordinary parse error.
	limited := io.LimitReader(resp.Body, maxResponseBytes)

	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(limited)
		return &APIError{Status: resp.StatusCode, Body: string(b)}
	}

	if out == nil {
		return nil
	}
	return json.NewDecoder(limited).Decode(out)
}

// --- Types ---

type APIError struct {
	Status int
	Body   string
}

// Error renders what the customer should read, not what the wire carried.
//
// FastAPI answers a rejected field with a nested list — {"detail":[{"loc":
// ["body","months"],"msg":"Value error, months must be one of [1, 3, 12]",
// ...}]} — and the CLI printed that verbatim, so asking to top up for seven
// months answered with a wall of JSON containing the one sentence that
// mattered. Both of FastAPI's shapes carry a human message; this finds it.
func (e *APIError) Error() string {
	if msg := detailOf(e.Body); msg != "" {
		return msg
	}
	return fmt.Sprintf("api %d: %s", e.Status, e.Body)
}

// detailOf pulls the readable half out of a FastAPI error body, or "" when
// the body is not one — a proxy's HTML 502 page, say, which is better shown
// with its status code than paraphrased.
func detailOf(body string) string {
	var envelope struct {
		Detail json.RawMessage `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &envelope) != nil || len(envelope.Detail) == 0 {
		return ""
	}
	var plain string
	if json.Unmarshal(envelope.Detail, &plain) == nil {
		return plain
	}
	var items []struct {
		Loc []json.RawMessage `json:"loc"`
		Msg string            `json:"msg"`
	}
	if json.Unmarshal(envelope.Detail, &items) != nil {
		return ""
	}
	var parts []string
	for _, it := range items {
		if it.Msg == "" {
			continue
		}
		// "Value error, " is framework noise in front of the real sentence.
		msg := strings.TrimPrefix(it.Msg, "Value error, ")
		// The last path element names the field; "body" alone names nothing.
		if field := lastField(it.Loc); field != "" && !strings.HasPrefix(msg, field) {
			msg = field + ": " + msg
		}
		parts = append(parts, msg)
	}
	return strings.Join(parts, "; ")
}

func lastField(loc []json.RawMessage) string {
	for i := len(loc) - 1; i >= 0; i-- {
		var s string
		if json.Unmarshal(loc[i], &s) == nil && s != "body" && s != "query" {
			return s
		}
	}
	return ""
}

type Status struct {
	Status        string `json:"status"`
	ExpiresAt     int64  `json:"expires_at"`
	DaysRemaining int    `json:"days_remaining"`
	Plan          string `json:"plan"`
	MaxDevices    int    `json:"max_devices"`
	DeviceCount   int    `json:"device_count"`
}

type RegisterReq struct {
	// HeldPSK is the key from an earlier exchange, to reuse it. It is never
	// sent, only a hash that names it.
	HeldPSK string `json:"-"`

	Pubkey     string `json:"pubkey"`
	DeviceName string `json:"device_name"`
	Region     string `json:"region"`
	ExitRegion string `json:"exit_region,omitempty"`
	pskFields
}

type RotateReq struct {
	Pubkey     string `json:"pubkey"`
	Region     string `json:"region"`
	ExitRegion string `json:"exit_region,omitempty"`
	pskFields
}

// supportsPSK says whether THIS build writes PresharedKey into the WireGuard
// config. wg.buildConfig does, so it is true.
//
// Register and Rotate set it themselves rather than leaving it to callers.
// A PSK is all-or-nothing — WireGuard refuses the handshake when one side
// has one and the other does not — so a call site that forgot the flag would
// tell the control plane this client cannot use a PSK, have the stored key
// cleared, and leave the exit node dropping it on the next sync. There are
// three call sites (connect, rotate, the GUI's connect handler) and rotate is
// the reason this is not their decision: that is precisely how rotate once
// shipped configs without the kill switch.
const supportsPSK = true

// pskFields is the post-quantum half of a register or rotate, filled in by
// Register and Rotate and never by a caller.
type pskFields struct {
	SupportsPSK bool   `json:"supports_psk"`
	KEMKey      string `json:"kem_ek,omitempty"` // ML-KEM-768 public key
	PSKID       string `json:"psk_id,omitempty"` // the key this device already has
}

// agree sends a request with an ML-KEM offer and puts the resulting key where
// the config is built from. held may be "".
func (c *Client) agree(path, pubkey, held string, f *pskFields, body any) (*RegisterResp, error) {
	offer, err := pq.NewOffer()
	if err != nil {
		return nil, err
	}
	f.SupportsPSK, f.KEMKey = supportsPSK, offer.Public()
	if held != "" {
		f.PSKID = pq.KeyID(held)
	}
	var r RegisterResp
	if err := c.do("POST", path, body, &r); err != nil {
		return nil, err
	}
	switch {
	case r.PSKHeld && held != "":
		r.PSK = held
	case r.PSKAnswer != "":
		if r.PSK, err = offer.PSK(r.PSKAnswer, pubkey); err != nil {
			return nil, err
		}
	default:
		return &r, nil // an older control plane
	}
	r.PostQuantum = true
	for i := range r.Peers {
		r.Peers[i].PresharedKey = r.PSK
	}
	return &r, nil
}

type Peer struct {
	ID                  string   `json:"id"`
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
	// WireGuard's per-peer pre-shared key, mixed into the handshake on top
	// of the Curve25519 exchange so that breaking the curve is not on its
	// own enough to read recorded traffic. Empty when the control plane has
	// none for this device, which is the normal case for a client that did
	// not ask for one.
	PresharedKey string `json:"preshared_key,omitempty"`
}

type RegisterResp struct {
	InterfaceIP string `json:"interface_ip"`
	// Set only when the exit node has working IPv6 egress. Empty means v6
	// stays blackholed by the ::/0 AllowedIPs below — which is the point:
	// the tunnel always claims v6 so it cannot leak around us, and only
	// carries it where there is somewhere for it to go.
	InterfaceIP6 string   `json:"interface_ip6"`
	DNS          []string `json:"dns"`
	Peers        []Peer   `json:"peers"`
	Multihop     bool     `json:"multihop"`
	EntryNode    string   `json:"entry_node"`
	ExitNode     string   `json:"exit_node"`
	// SameHost is set when the control plane resolved entry and exit to the
	// same machine — a single-VPS test deployment. The route is real; the
	// privacy property multi-hop exists for is not, and the client says so
	// rather than printing the usual claim.
	SameHost bool `json:"same_host"`
	// MTU for this config. Differs between the direct and obfuscated
	// transports, so it is answered per response rather than assumed — see
	// the note on WG_MTU in the API. Zero means an older control plane said
	// nothing; leave the interface MTU to wg-quick in that case.
	MTU int `json:"mtu"`
	// Obfuscation is non-nil when the node this config points at runs the
	// relay. Its presence is a capability, not an instruction: whether to
	// use it is the customer's choice, made locally, with no round trip.
	Obfuscation *Obfuscation `json:"obfuscation"`

	// The answer to the ML-KEM offer, or that the key named in the request is
	// still the right one.
	PSKAnswer string `json:"psk_kem_ct"`
	PSKHeld   bool   `json:"psk_held"`
	// Worked out here, not received.
	PSK         string `json:"-"`
	PostQuantum bool   `json:"-"`
}

// Obfuscation describes a node's relay. Nil means that node does not run
// one — which is a normal state, not an error, and must not stop a client
// connecting directly.
type Obfuscation struct {
	Kind string `json:"kind"` // "relay2"
	obfs.Endpoint
	Target string `json:"target"` // what the relay forwards to, on its loopback
	MTU    int    `json:"mtu"`    // interface MTU to use with this transport
	// The same node at other addresses, for when this one is blocked.
	Others []obfs.Endpoint `json:"others"`
}

// --- Calls ---

func (c *Client) Status() (*Status, error) {
	var s Status
	return &s, c.do("GET", "/api/v1/account/status", nil, &s)
}

// maxDeviceName is the control plane's limit, in characters.
const maxDeviceName = 64

// deviceName makes a name the control plane will accept. It is usually the
// machine's hostname, which on macOS can run past the limit, and refusing to
// connect over a label the customer never typed helps nobody.
func deviceName(name string) string {
	r := []rune(name)
	if len(r) == 0 {
		return "unnamed"
	}
	return string(r[:min(len(r), maxDeviceName)])
}

func (c *Client) Register(req RegisterReq) (*RegisterResp, error) {
	req.DeviceName = deviceName(req.DeviceName)
	return c.agree("/api/v1/wg/register", req.Pubkey, req.HeldPSK, &req.pskFields, &req)
}

func (c *Client) Rotate(req RotateReq) (*RegisterResp, error) {
	return c.agree("/api/v1/wg/rotate", req.Pubkey, "", &req.pskFields, &req)
}

// Notice is a message waiting for this account. There is no email address on
// file — that is the product — so this is the only channel the service has to
// reach a customer, and the only warning they get before a subscription ends.
type Notice struct {
	ID        int64  `json:"id"`
	Severity  string `json:"severity"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	CreatedAt int64  `json:"created_at"`
}

func (c *Client) Notices() ([]Notice, error) {
	var n []Notice
	return n, c.do("GET", "/api/v1/notices", nil, &n)
}

// MarkNoticeRead stops a notice coming back on the next status check.
func (c *Client) MarkNoticeRead(id int64) error {
	return c.do("POST", fmt.Sprintf("/api/v1/notices/%d/read", id), nil, nil)
}

// Device is one registered device on the account.
type Device struct {
	Pubkey     string `json:"pubkey"`
	DeviceName string `json:"device_name"`
	MeshIP     string `json:"mesh_ip"`
	CreatedAt  int64  `json:"created_at"`
	LastSeen   int64  `json:"last_seen"`
	Multihop   bool   `json:"multihop"`
	EntryNode  string `json:"entry_node"`
	ExitNode   string `json:"exit_node"`
}

// TopupReq opens another invoice against the account this client holds.
type TopupReq struct {
	Months int `json:"months"`
	// Empty asks the control plane for its default coin. Naming one this
	// deployment cannot issue an address for is refused server-side rather
	// than sending the customer to an address that does not exist.
	Currency string `json:"currency,omitempty"`
}

// TopupResp is the same shape as signup, minus the token: a top-up never
// mints one, because the caller already holds theirs and the control plane
// does not store it in a form it could echo back.
type TopupResp struct {
	InvoiceID   string  `json:"invoice_id"`
	CheckoutURL string  `json:"checkout_url"`
	AmountUSD   float64 `json:"amount_usd"`
}

// PayMethod is one way to pay an invoice.
type PayMethod struct {
	Currency string `json:"currency"`
	Address  string `json:"address"`
	Amount   string `json:"amount"`
	// URI is the wallet-app link. Worth preferring over the bare address:
	// it carries the amount, and the amount is the half a customer gets
	// wrong when retyping.
	URI string `json:"uri"`
}

type PayMethods struct {
	Methods     []PayMethod `json:"methods"`
	CheckoutURL string      `json:"checkout_url"`
}

// PayStatus is the invoice's settlement state.
type PayStatus struct {
	Status        string `json:"status"`
	Confirmations int    `json:"confirmations"`
	Required      int    `json:"required"`
}

// Topup opens an invoice that extends this account.
// Config is the public /api/v1/config, narrowed to what the CLI needs. The
// terms and their prices belong to the control plane: an operator can change
// PRICING, and a client that has them written down starts quoting a price
// nobody can pay (bug class #11, which has already shipped three times with
// the device cap).
type Config struct {
	Pricing []struct {
		Months int     `json:"months"`
		USD    float64 `json:"usd"`
	} `json:"pricing"`
}

func (c *Client) Config() (*Config, error) {
	var out Config
	err := c.do("GET", "/api/v1/config", nil, &out)
	return &out, err
}

func (c *Client) Topup(req TopupReq) (*TopupResp, error) {
	var out TopupResp
	if err := c.do("POST", "/api/v1/account/topup", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PaymentMethods lists how to pay an invoice. No auth: the invoice id is the
// only secret needed, which is why nothing may log the path it appears in.
func (c *Client) PaymentMethods(invoiceID string) (*PayMethods, error) {
	var out PayMethods
	if err := c.do("GET", "/api/v1/payment/"+invoiceID+"/methods", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PaymentStatus polls an invoice.
func (c *Client) PaymentStatus(invoiceID string) (*PayStatus, error) {
	var out PayStatus
	if err := c.do("GET", "/api/v1/payment/"+invoiceID+"/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Devices() ([]Device, error) {
	var d []Device
	return d, c.do("GET", "/api/v1/devices", nil, &d)
}

// DeleteDevice deregisters a device by its WireGuard public key, freeing the
// account slot and releasing the mesh IP.
func (c *Client) DeleteDevice(pubkey string) error {
	// Public keys are standard base64 and routinely contain '/' and '+', so
	// the key has to be escaped rather than pasted into the path.
	return c.do("DELETE", "/api/v1/devices/"+url.PathEscape(pubkey), nil, nil)
}
