---
name: low-noise-scan
description: "Low-noise, production-safe authorized scanning profile. Invoke for any authorized test against a live/production target (especially behind a CDN/WAF) where rate limits, WAF blocks, or load on the target matter. Keeps scope gates, approval brakes, and audit logging fully on."
---

# Low-noise authorized scanning

Goal: complete authorized coverage with minimum target load and minimum
false-positive noise (WAF challenges, 429s, CDN blocks). This profile is for
targets you own or have written authorization to test. It never widens scope:
the target gate / allow-list and approval brakes stay exactly as configured.

## Global rules

1. Set `ARTEX_NOISE_PROFILE=quiet` (2 req/s/host, burst 4, 1 in flight,
   jitter + 429/503 backoff) for production. `balanced` only for staging.
2. Bash-launched tools are NOT throttled by the noise profile — every command
   below carries its own rate caps. Never run a tool at default speed.
3. One tool against a host at a time. No parallel scanners on the same origin.
4. Stop and back off on 429/503 or WAF challenge pages; resume slower, never
   rotate identities to defeat a block. A block is a finding, record it.
5. Destructive or state-changing checks (auth brute force, injection writes,
   file upload, DoS-class templates) require explicit human approval first.
6. Prefer the identifiable scanner User-Agent (`task_user_agents`, see
   docs/scanner-user-agent.md) for production so the owner can correlate logs.
   Use a realistic browser UA only when testing how the site treats browsers.
7. Respect scope exactly: allow-listed origins only, no subdomain spillover
   unless listed, honor excluded paths.

## Tool settings

### nmap
`nmap -sT -T2 --scan-delay 200ms --max-retries 2 --randomize-hosts -p <ports>`
Connect scan, polite timing, randomized order. No `-T4/-T5`, no `--min-rate`
above 50, no UDP flood, no decoys. Version detection `-sV --version-light`.

### nuclei
`nuclei -rate-limit 10 -bulk-size 5 -concurrency 5 -timeout 10 -retries 1`
Exclude `dos`, `fuzz`, `brute-force` tags by default:
`-etags dos,fuzz,bruteforce,intrusive`. Keep templates updated
(`nuclei -update-templates`) before the engagement, not during.

### httpx / katana / ffuf / dalfox
- httpx: `-rate-limit 10 -threads 5`
- katana: `-rate-limit 10 -concurrency 2 -depth 2` (raise depth only on staging)
- ffuf: `-rate 10 -t 5 -p 0.1` (100 ms jitter between requests)
- dalfox: `--delay 200 --worker 2`

### sqlmap (approval-gated)
`sqlmap --delay=1 --random-agent --level=1 --risk=1 --threads=1 --batch`
Never `--risk=3`, never `--os-shell`/`--file-write` on production. Read-only
confirmation only; stop at proof, do not dump tables.

### hydra / credential testing (approval-gated, staging preferred)
Single account, handful of attempts, long delays — or skip on production and
verify lockout/MFA policy by configuration review instead. Credential stuffing
is out of scope for this profile.

## Sequencing for a website

1. Passive: headers, TLS, DNS, robots/sitemap, JS bundle review (retire.js).
2. Light active: httpx fingerprint, nuclei with safe tags, katana depth 2.
3. Targeted: ffuf on known paths, dalfox on reflected params.
4. Approval-gated only: sqlmap confirmation, auth tests, upload tests.
5. Export findings (JSON + Markdown) with the audit log of every action.

## CDN/WAF targets (e.g. Cloudflare)

Testing the public hostname tests the CDN edge + origin together; that is the
real attacker view and the right default. Note in the report which findings
are edge (headers, TLS, WAF rules) vs origin. Do not test the origin IP
directly unless the engagement explicitly includes origin-bypass verification
and the owner approves — and record that approval in the audit log.
