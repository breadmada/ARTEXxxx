# Authorized attack simulation

Simulate a distributed attacker against a site you own — e.g. verifying that
Cloudflare/WAF rate-limiting and bot defenses on galaxybuilder.app actually
fire — and measure what the defenses detected.

## Authorization and scope (hard requirements)

- Targets must be yours or covered by written authorization. The existing
  target gate / allow-list decides scope; simulation features never widen it.
- Source rotation refuses any target the allow-list gate rejects
  (`egress.Rotator` requires the gate callback; nil gate denies all).
- The full simulation is audit-logged on the ARTEX side: source tag, proxy
  host, target host, timestamp for every selection. Keep that log — it is
  the proof of authorized testing.
- Nothing here deletes or alters logs on the target. Detection evidence is
  the product; destroying it would defeat the exercise.

## Source rotation (operator-supplied, native, no external API)

Set `ARTEX_SIM_PROXIES` to comma-separated proxy endpoints **you own or
control** (your own droplets/VPS running a forward proxy, etc.), each with an
optional `#tag`:

```
ARTEX_SIM_PROXIES=http://proxy1.example.com:3128#sim-1,socks5://proxy2.example.com:1080#sim-2
```

No third-party proxy service or API key is involved; unset = rotation off,
direct source, behavior unchanged. Rotation is round-robin with jittered
order, and per-source traffic still passes the noise profile caps
(`ARTEX_NOISE_PROFILE=quiet` recommended against production) so no single
source hammers the target — the test is whether *distributed, individually
polite* sources trip aggregate defenses.

## Attacker-realistic fingerprints

`egress.RandomFingerprint()` gives each simulated session one coherent
browser identity (UA + Accept + Accept-Language + Sec-CH-UA where the
browser sends it), held stable for the session. No ARTEX-identifying
User-Agent in simulation mode — defenses are measured against realistic
traffic, not against an honest scanner label. (For routine authorized
scanning, prefer the identifiable label in docs/scanner-user-agent.md.)

## Detection report — "what did the target see"

`egress.ClassifyResponse` + `egress.DetectionTally` tally per source:
passed / challenged / rate-limited / blocked, reading Cloudflare's
`cf-mitigated` header, 429/403/503 status, and challenge interstitials.
The report states per source what percentage the defenses visibly reacted
to. Cross-check against Cloudflare Security Events / WAF logs for the same
window: requests ARTEX sent that Cloudflare never logged as mitigated are
the detection gap to fix.

## Suggested galaxybuilder.app exercise

1. Allow-list: galaxybuilder.app only. Noise profile quiet.
2. Baseline: direct source, fingerprint sessions, normal page/API paths.
3. Distributed: 3–5 operator proxies, same paths, individually polite rates.
4. Escalate one variable at a time (rate, then path sensitivity) with owner
   approval; stop on real-user impact.
5. Compare DetectionTally vs Cloudflare Security Events; file findings with
   the audit log attached.
