# Low-noise authorized testing profile

ARTEX already paces its own HTTP tools via `ARTEX_NOISE_PROFILE`
(`egress/pace.go`): `quiet` = 2 req/s/host, burst 4, 1 in flight;
`balanced` = 5 req/s, burst 10, 2 in flight; `aggressive` = 20 req/s.
Profiles add jitter, 429/503 backoff, and GET de-duplication.
**Bash-launched tools (nmap, nuclei, sqlmap, ffuf, hydra) are not throttled
by the profile** — that gap is closed by the `low-noise-scan` skill
(`skills/low-noise-scan/SKILL.md`), which pins per-tool rate caps, polite
timing, safe template tags, and approval gates for destructive checks.

## Recommended defaults

| Environment | Noise profile | Tool caps | Destructive checks |
|---|---|---|---|
| Production | `quiet` | skill defaults | approval only |
| Staging | `balanced` | 2–5x skill caps | approval only |
| Lab/own VM | `aggressive` or off | tool defaults | allowed in scope |

## Audit and trace (our side)

Every action stays attributable: task/intent records, captured traffic bound
to findings, and the scanner User-Agent opt-in (`docs/scanner-user-agent.md`)
so the target owner can correlate WAF/origin logs with the engagement.
Export findings as JSON + Markdown per engagement; retain session recordings
per your retention policy and delete on schedule — retention is a control,
not an afterthought. Nothing in this profile hides activity from the target
owner or removes logs anywhere.

## Hardening notes for ARTEX itself

Verified in the 2026-12-27 scan: localhost binding by default, setup token,
login rate limiting with trusted-proxy handling, secrets encrypted at rest,
SSRF-hardened LLM endpoint checks, executor privilege drop. Keep it that
way: never publish :8787/:8788, reach the UI via SSH tunnel or an
authenticated reverse proxy, dedicated budget-capped LLM key, real
`POSTGRES_PASSWORD`, build from source.
