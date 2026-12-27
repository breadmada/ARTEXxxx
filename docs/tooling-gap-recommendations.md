# Tooling gap recommendations (website testing)

Bundled today (Dockerfile, pinned): nmap, nuclei + templates, sqlmap, httpx,
subfinder, katana, ffuf, dalfox, bbot, hydra, hashcat, john, impacket,
retire.js. That covers recon, vuln templates, content discovery, XSS, SQLi.

High-value gaps, recommended as additions (documented, not forced into the
image until pinned + checksummed like the rest):

1. **testssl.sh** — deep TLS/cipher/protocol audit beyond nuclei ssl templates.
   Pin release + SHA-256; run at `--parallel` off / slow against production.
2. **OWASP ZAP baseline** — passive spider + header/alert report; good
   complement for the weekly light scan. Run as separate container against
   the hostname; do not enable active scan rules on production by default.
3. **gitleaks / trufflehog** — secret scanning for repos ARTEX is asked to
   audit (codeaudit skill); complements GitHub secret scanning.
4. **semgrep** — SAST for codeaudit engagements; rulesets pinned.
5. **trivy** — container/IaC/dependency scanning of ARTEX's own image and
   target images; pairs with existing govulncheck + Dependabot.

Process notes: update nuclei templates before each engagement
(`nuclei -update-templates`), record template version in the report;
re-pin tool versions quarterly; every new binary follows the Dockerfile
rule — version + SHA-256 asserted in the build.
