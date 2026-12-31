// Package config handles local state: the account token, device pubkey,
// and any cached server info.
//
// State lives in:
//
//	Linux/macOS:  ~/.config/0trust/state.json   (mode 0600)
//	Windows:      %APPDATA%\0trust\state.json
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/0trust/cli/internal/obfs"
)

type State struct {
	Token       string `json:"token"`
	DeviceName  string `json:"device_name,omitempty"`
	PrivateKey  string `json:"private_key,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	InterfaceIP string `json:"interface_ip,omitempty"`
	APIBase     string `json:"api_base,omitempty"`

	// Multi-hop session state — populated after connect/rotate
	EntryRegion string `json:"entry_region,omitempty"`
	ExitRegion  string `json:"exit_region,omitempty"`
	// The control plane resolved entry and exit to the same machine — a
	// single-VPS test deployment. Persisted because the window renders the
	// multi-hop privacy claim from it, and after a reload it would otherwise
	// go back to making that claim on a deployment that cannot keep it.
	SameHost bool `json:"same_host,omitempty"`

	// MTUOverride: the tunnel MTU this device was told to use, instead of the
	// one the control plane publishes.
	//
	// Sticky, for the same reason the kill switch is: the customer who needs
	// it is on a network that cannot carry a full-size packet, and a setting
	// they have to remember on every connect is a setting that silently stops
	// applying. Rotate honours it too — rotate rewrites the config, so a
	// value it dropped would come back as "it worked until I changed region".
	//
	// Zero means "use what the control plane publishes", which is the normal
	// case and the right default: a client that picks its own MTU is bug
	// class #11, and getting it wrong is invisible until large packets vanish.
	MTUOverride int `json:"mtu_override,omitempty"`

	// KillSwitch: block traffic that is not going through the tunnel.
	// Sticky, because a kill switch you have to remember to re-enable on
	// every connect is not a kill switch.
	KillSwitch bool `json:"kill_switch,omitempty"`

	// The IPv6 mesh address the last connect was given, if any. Empty means
	// the exit node had no v6 egress, so v6 is blackholed rather than
	// carried. Recorded so `0trust status` can say which it is instead of
	// leaving the customer to guess.
	InterfaceIP6 string `json:"interface_ip6,omitempty"`

	// Obfuscate: route the tunnel through the node's relay so it does not
	// look like WireGuard on the wire. Sticky, and on unless the customer
	// turned it off: Load fills in true when the file says nothing.
	Obfuscate bool `json:"obfuscate"`

	// MaxStealth: HTTPS only, every packet the same size, and no connection to
	// the service or a node that shows what it is. Slower, so never a default.
	// Means nothing while Obfuscate is off.
	MaxStealth bool `json:"max_stealth,omitempty"`

	// The pre-shared key agreed with ML-KEM and when, so that a reconnect
	// does not need a new one. A new one costs a wait: the exit node has to
	// hear of it first.
	PSK   string `json:"psk,omitempty"`
	PSKAt int64  `json:"psk_at,omitempty"`

	// Relays of the nodes used lately, newest first. If a network blocks the
	// control plane, it can be reached through one of these.
	Relays []obfs.Endpoint `json:"relays,omitempty"`

	// State of the relay the last connect started. RelayActive distinguishes
	// "the customer asked for obfuscation" (Obfuscate) from "the tunnel is
	// actually running through a relay right now", which are different
	// whenever the node they landed on does not offer one. Reporting the
	// wish as though it were the fact is the single worst thing this feature
	// could do: someone would believe their traffic is unrecognizable when
	// it is plain WireGuard.
	RelayActive bool   `json:"relay_active,omitempty"`
	RelayPID    int    `json:"relay_pid,omitempty"`
	RelayLocal  string `json:"relay_local,omitempty"`
	RelayServer string `json:"relay_server,omitempty"`
}

func configDir() (string, error) {
	if runtime.GOOS == "windows" {
		appdata := os.Getenv("APPDATA")
		if appdata == "" {
			return "", errors.New("APPDATA not set")
		}
		return filepath.Join(appdata, "0trust"), nil
	}
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if xdg == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		xdg = filepath.Join(home, ".config")
	}
	return filepath.Join(xdg, "0trust"), nil
}

func statePath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state.json"), nil
}

// Load reads state from disk. Returns an empty State (not an error) if
// the file doesn't exist yet.
func Load() (*State, error) {
	path, err := statePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &State{APIBase: defaultAPIBase(), Obfuscate: true}, nil
	}
	if err != nil {
		return nil, err
	}
	s := State{Obfuscate: true}
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	if s.APIBase == "" {
		s.APIBase = defaultAPIBase()
	}
	return &s, nil
}

// Save writes state to disk atomically with mode 0600.
func (s *State) Save() error {
	path, err := statePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Clear wipes the local state file (logout).
func Clear() error {
	path, err := statePath()
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func defaultAPIBase() string {
	if v := os.Getenv("ZTV_API_BASE"); v != "" {
		return v
	}
	return "https://0trustvpn.com"
}

// ---------------------------------------------------------------------------
// Account tokens
//
// The control plane normalizes before hashing (hash_token in api/main.py:
// upper, then strip "-" and " "), so the server accepts a token in any case,
// with or without its group separators. Every other surface of the product
// already matched that: the browser GUI's input handler re-groups a dashless
// paste, the iOS app uppercases and trims, the Android app strips whitespace.
// The CLI was the one that did not — it demanded exactly XXXX-XXXX-XXXX-XXXX
// and refused a token the server would have accepted, with no way forward for
// the customer holding it. This is the single definition all Go surfaces use.
// ---------------------------------------------------------------------------

// TokenAlphabet mirrors TOKEN_ALPHABET in api/main.py: no I, O, 0 or 1, so a
// token read off a screen cannot be mistyped into a different valid one.
const TokenAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// tokenLen is the number of alphabet characters, separators excluded.
const tokenLen = 16

// NormalizeToken canonicalizes whatever the customer pasted or typed and
// reports whether it is a well-formed account token. Case, whitespace anywhere
// in the string, and the group separators are all discarded before checking;
// what comes back is the canonical XXXX-XXXX-XXXX-XXXX form, which is what
// gets stored and sent. ok is false for anything that is not exactly sixteen
// alphabet characters — that check stays strict, because a typo caught here is
// a clear message instead of a 401 from the server.
//
// There is deliberately no length bound inside the loop. One was here and a
// mutation could not kill it: the trailing length check rejects the same
// inputs either way, so it guarded nothing while its comment claimed a memory
// bound it did not provide. The bound belongs where the bytes arrive —
// maxRequestBytes in the GUI, and the limited stdin read in `0trust login`.
func NormalizeToken(raw string) (token string, ok bool) {
	var b strings.Builder
	b.Grow(tokenLen)
	for _, ch := range raw {
		switch {
		case ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			continue
		case ch >= 'a' && ch <= 'z':
			ch -= 'a' - 'A'
		}
		if !strings.ContainsRune(TokenAlphabet, ch) {
			return "", false
		}
		b.WriteRune(ch)
	}
	raw = b.String()
	if len(raw) != tokenLen {
		return "", false
	}
	var out strings.Builder
	out.Grow(tokenLen + 3)
	for i := 0; i < tokenLen; i += 4 {
		if i > 0 {
			out.WriteByte('-')
		}
		out.WriteString(raw[i : i+4])
	}
	return out.String(), true
}

// MaskToken renders a token for display: enough of it to recognize which
// account this is, not enough to use. It takes the canonical form.
func MaskToken(t string) string {
	if len(t) < 9 {
		return t
	}
	return t[:4] + "-****-****-" + t[len(t)-4:]
}

// pskMaxAge is how long an agreed key is reused before a connect asks for a
// new one.
const pskMaxAge = 7 * 24 * time.Hour

// HeldPSK is the key to reuse on the next connect, or "".
func (s *State) HeldPSK() string {
	if age := time.Since(time.Unix(s.PSKAt, 0)); age < 0 || age > pskMaxAge {
		return ""
	}
	return s.PSK
}

// KeepPSK records the key a connect or rotate ended up with.
func (s *State) KeepPSK(psk string, agreed bool) {
	switch {
	case !agreed:
		s.PSK, s.PSKAt = "", 0
	case psk != s.PSK:
		s.PSK, s.PSKAt = psk, time.Now().Unix()
	}
}

// KeepRelay remembers a node's relay, newest first.
func (s *State) KeepRelay(ep obfs.Endpoint) {
	keep := []obfs.Endpoint{ep}
	for _, r := range s.Relays {
		if r.Addr != ep.Addr && len(keep) < 4 {
			keep = append(keep, r)
		}
	}
	s.Relays = keep
}
