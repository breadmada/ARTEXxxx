# Authorized test profile — galaxybuilder.app

Owner-authorized production testing profile. Scope is deliberately narrow.

## Scope allow-list

- In scope: `https://galaxybuilder.app`, `https://www.galaxybuilder.app`
  (redirect check only).
- Out of scope: origin IP direct access (unless a specific origin-bypass
  verification is separately approved and logged), subdomains not listed,
  third-party services (OpenAI, Stripe, Resend, DigitalOcean, Cloudflare
  infrastructure itself), any other customer/tenant.
- No testing with real children's accounts or data. Use the adult test
  account only. No credential brute force against production auth.

## Settings

- `ARTEX_NOISE_PROFILE=quiet`; `low-noise-scan` skill tool caps.
- Scanner User-Agent via `task_user_agents` with a shared reference, so
  Cloudflare/origin logs can be correlated with the engagement.
- Nuclei safe tags only (`-etags dos,fuzz,bruteforce,intrusive`).
- Approval-gated: sqlmap, auth tests, upload tests, anything state-changing.

## Cloudflare-aware notes

galaxybuilder.app sits behind Cloudflare (proxied DNS, Full (Strict) TLS).
Testing the hostname measures edge + origin as an attacker sees it — correct
default. Expect Cloudflare to challenge or rate-limit scanner patterns;
treat a block as a finding and slow down, never evade. Header/TLS findings
may be edge-configured; note the layer in the report. Origin-bypass checks
(direct IP) only with explicit owner approval recorded in the audit log,
since the origin firewall is intended to accept Cloudflare ranges only.

## Cadence

- Weekly: passive + light active (headers/TLS/DNS, nuclei safe tags,
  JS dependency check) — under 30 minutes at quiet rates.
- Monthly: full low-noise profile incl. ffuf/dalfox targeted checks.
- After major deploys or DNS/firewall changes: re-run light active +
  origin-exposure verification.
- Export JSON + Markdown findings each run; diff against previous run.
