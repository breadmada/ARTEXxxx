package egress

// Optional FireProx-style provider: AWS API Gateway source rotation.
//
// DISABLED BY DEFAULT and fully optional — Tor, free-VM 3proxy, and the
// generic proxy list work without it, and nothing here is required.
// Adam will set up the AWS account later; until then this is a graceful
// no-op with a clear log line.
//
// Design: no AWS SDK dependency and no credentials in code. The operator
// creates the API Gateway (see docs/fireprox-optional.md) and supplies its
// base URL via FIREPROX_GATEWAY_URL. Requests to an allow-listed target are
// rewritten through the gateway, so the target sees AWS egress addresses.
// Scope gating is identical to every other source: the Rotator's allow-list
// callback decides, and rotation never widens scope.

import (
	"log/slog"
	"net/url"
	"os"
	"strings"
)

// FireProxConfig is read from the environment only.
type FireProxConfig struct {
	Enabled    bool
	GatewayURL string // e.g. https://abc123.execute-api.us-east-1.amazonaws.com/fireprox
	Region     string // informational, for the audit log
}

// FireProxFromEnv reads FIREPROX_ENABLED (default false),
// FIREPROX_GATEWAY_URL, and FIREPROX_REGION. AWS credentials, if the
// operator later automates gateway management, come from the standard
// AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY environment variables and are
// never read, stored, or logged by this package.
func FireProxFromEnv(log *slog.Logger) FireProxConfig {
	if log == nil {
		log = slog.Default()
	}
	cfg := FireProxConfig{
		Enabled:    truthy(os.Getenv("FIREPROX_ENABLED")),
		GatewayURL: strings.TrimRight(os.Getenv("FIREPROX_GATEWAY_URL"), "/"),
		Region:     os.Getenv("FIREPROX_REGION"),
	}
	if !cfg.Enabled {
		log.Info("fireprox provider disabled (FIREPROX_ENABLED unset/false); using Tor/free-VM/proxy-list sources only")
	} else if cfg.GatewayURL == "" {
		log.Warn("fireprox enabled but FIREPROX_GATEWAY_URL empty; provider inactive until the AWS gateway is set up")
		cfg.Enabled = false
	}
	return cfg
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// Rewrite routes a target URL through the gateway:
// {gateway}/{target-host}{target-path}. Returns the original URL unchanged
// when the provider is disabled or the target is not allow-listed.
func (c FireProxConfig) Rewrite(target *url.URL, allow AllowFunc) *url.URL {
	if !c.Enabled || target == nil || allow == nil || !allow(target.Hostname()) {
		return target
	}
	gw, err := url.Parse(c.GatewayURL)
	if err != nil {
		return target
	}
	out := *gw
	out.Path = strings.TrimRight(gw.Path, "/") + "/" + target.Host + target.Path
	out.RawQuery = target.RawQuery
	return &out
}
