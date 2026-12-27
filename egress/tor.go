package egress

// Tor as a zero-cost simulation source pool.
//
// A local Tor client exposes SOCKS5 on 127.0.0.1:9050; asking its control
// port (127.0.0.1:9051) for a NEWNYM signal rotates to a fresh circuit and
// exit address. That gives authorized simulation many source IPs for free,
// with no external API or key. Caveat, documented for the operator:
// Cloudflare challenges or blocks most Tor exit nodes, so Tor sources mostly
// measure "does the edge recognize Tor" — clean-IP sources (operator-owned
// free-tier VMs, see docs/free-proxy-pool.md) measure rate-limit/bot rules
// against ordinary addresses. Scope gating is unchanged: Tor is just another
// SimProxy source behind the same allow-list gate and audit log.

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// TorProxy returns the standard local Tor SOCKS5 endpoint as a SimProxy.
func TorProxy(tag string) SimProxy {
	if tag == "" {
		tag = "tor"
	}
	u, _ := url.Parse("socks5://127.0.0.1:9050")
	return SimProxy{URL: u, Tag: tag}
}

// RotateTorCircuit sends NEWNYM to the Tor control port. password may be
// empty when cookie/no auth is configured locally; the control port must
// stay bound to loopback.
func RotateTorCircuit(controlAddr, password string) error {
	if controlAddr == "" {
		controlAddr = "127.0.0.1:9051"
	}
	conn, err := net.DialTimeout("tcp", controlAddr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("tor control %s: %w", controlAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	auth := "AUTHENTICATE"
	if password != "" {
		auth += " " + strconvQuote(password)
	}
	if _, err := fmt.Fprintln(conn, auth); err != nil {
		return err
	}
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250") {
		return fmt.Errorf("tor control auth failed: %s %v", strings.TrimSpace(line), err)
	}
	if _, err := fmt.Fprintln(conn, "SIGNAL NEWNYM"); err != nil {
		return err
	}
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250") {
		return fmt.Errorf("tor NEWNYM failed: %s %v", strings.TrimSpace(line), err)
	}
	_, _ = fmt.Fprintln(conn, "QUIT")
	return nil
}

func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
