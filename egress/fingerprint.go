package egress

// Attacker-realistic browser fingerprints for authorized simulation.
//
// A defense measured only against an obvious scanner User-Agent is measured
// against the easiest case. These profiles make simulation traffic look like
// ordinary browsers — current UA strings, matching Accept / Accept-Language /
// Sec-CH-UA headers — so WAF and bot rules are tested against what real
// attack traffic looks like. Session hygiene: one fingerprint per simulated
// session, held stable for that session, never mixed mid-session.

import (
	"math/rand/v2"
	"net/http"
)

// Fingerprint is one coherent browser identity.
type Fingerprint struct {
	Name            string
	UserAgent       string
	Accept          string
	AcceptLanguage  string
	SecCHUA         string // empty for non-Chromium browsers
	SecCHUAMobile   string
	SecCHUAPlatform string
}

var fingerprints = []Fingerprint{
	{
		Name:           "chrome-win",
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		SecCHUA:        `"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"`,
		SecCHUAMobile:  "?0", SecCHUAPlatform: `"Windows"`,
	},
	{
		Name:           "safari-ios",
		UserAgent:      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
	},
	{
		Name:           "firefox-win",
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.5",
	},
	{
		Name:           "chrome-android",
		UserAgent:      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.6778.200 Mobile Safari/537.36",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		SecCHUA:        `"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"`,
		SecCHUAMobile:  "?1", SecCHUAPlatform: `"Android"`,
	},
}

// RandomFingerprint picks one profile for a new simulated session.
func RandomFingerprint() Fingerprint {
	return fingerprints[rand.IntN(len(fingerprints))]
}

// Apply sets the fingerprint headers on a request that does not already
// carry an explicit User-Agent.
func (f Fingerprint) Apply(h http.Header) {
	if h.Get("User-Agent") != "" {
		return
	}
	h.Set("User-Agent", f.UserAgent)
	if h.Get("Accept") == "" {
		h.Set("Accept", f.Accept)
	}
	if h.Get("Accept-Language") == "" {
		h.Set("Accept-Language", f.AcceptLanguage)
	}
	if f.SecCHUA != "" {
		h.Set("Sec-CH-UA", f.SecCHUA)
		h.Set("Sec-CH-UA-Mobile", f.SecCHUAMobile)
		h.Set("Sec-CH-UA-Platform", f.SecCHUAPlatform)
	}
}
