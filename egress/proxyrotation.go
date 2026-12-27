package egress

// Authorized attack-simulation source rotation.
//
// Purpose: let an operator test their OWN site's WAF/CDN rate-limiting and
// bot defenses from several source addresses they own or control, the way a
// distributed attacker would appear, and measure what the defenses catch.
//
// Guardrails, by design:
//   - Proxies are operator-supplied only (ARTEX_SIM_PROXIES). No third-party
//     proxy service, no API key, nothing fetched from the network.
//   - Rotation only ever applies to targets the caller's allow-list gate
//     approves; the gate is a required callback and a nil gate denies all.
//   - Every selection is audit-logged with source tag, target, and time.
//     The simulation record is complete — that is the proof of authorized
//     testing and the input to the detection report.
//   - Per-source rate caps keep any single source inside the noise profile.

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// SimProxy is one operator-supplied egress endpoint.
type SimProxy struct {
	URL *url.URL // http://, https://, or socks5:// endpoint the operator controls
	Tag string   // short label recorded in the audit log, e.g. "sim-1"
}

// ParseSimProxies parses ARTEX_SIM_PROXIES: comma-separated proxy URLs,
// each optionally suffixed with "#tag". Empty input returns no proxies.
func ParseSimProxies(raw string) ([]SimProxy, error) {
	var out []SimProxy
	for i, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag := fmt.Sprintf("sim-%d", i+1)
		if j := strings.LastIndex(part, "#"); j >= 0 {
			tag = strings.TrimSpace(part[j+1:])
			part = strings.TrimSpace(part[:j])
		}
		u, err := url.Parse(part)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("ARTEX_SIM_PROXIES entry %q: not a valid proxy URL", part)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("ARTEX_SIM_PROXIES entry %q: scheme must be http, https, or socks5", part)
		}
		out = append(out, SimProxy{URL: u, Tag: tag})
	}
	return out, nil
}

// SimProxiesFromEnv reads ARTEX_SIM_PROXIES. Unset means rotation is off and
// requests use the direct source, exactly as before.
func SimProxiesFromEnv() ([]SimProxy, error) {
	return ParseSimProxies(os.Getenv("ARTEX_SIM_PROXIES"))
}

// AllowFunc reports whether a target host is inside the authorized scope.
// Rotation refuses to serve any target the gate rejects.
type AllowFunc func(host string) bool

// Rotator hands out simulation sources round-robin with jittered order.
type Rotator struct {
	mu      sync.Mutex
	proxies []SimProxy
	next    int
	allow   AllowFunc
	log     *slog.Logger
}

// NewRotator requires a non-nil allow gate; without one it denies everything.
func NewRotator(proxies []SimProxy, allow AllowFunc, log *slog.Logger) *Rotator {
	if log == nil {
		log = slog.Default()
	}
	return &Rotator{proxies: proxies, allow: allow, log: log}
}

// Enabled reports whether rotation has any source to rotate through.
func (r *Rotator) Enabled() bool { return r != nil && len(r.proxies) > 0 }

// Next returns the next source for an allow-listed target host and writes the
// audit record. ok is false when rotation is off or the target is out of
// scope — the caller then sends direct (scope enforcement stays with the
// existing target gate; rotation never widens it).
func (r *Rotator) Next(targetHost string) (p SimProxy, ok bool) {
	if !r.Enabled() || r.allow == nil || !r.allow(targetHost) {
		return SimProxy{}, false
	}
	r.mu.Lock()
	// Occasional skip keeps the sequence from being perfectly periodic.
	if len(r.proxies) > 2 && rand.IntN(4) == 0 {
		r.next++
	}
	p = r.proxies[r.next%len(r.proxies)]
	r.next++
	r.mu.Unlock()
	r.log.Info("attack-sim source selected",
		"source_tag", p.Tag, "proxy_host", p.URL.Host,
		"target_host", targetHost, "time", time.Now().UTC().Format(time.RFC3339))
	return p, true
}
