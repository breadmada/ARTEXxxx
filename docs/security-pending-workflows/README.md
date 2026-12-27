# Pending workflow changes (manual step required)

The Muse GitHub App installation does not have the `workflows` permission,
so it cannot create or modify files under `.github/workflows/` (GitHub
returns 403). The two workflow files in this folder are ready to install:

1. `bot.yml` — replaces `.github/workflows/bot.yml`. Restricts the LLM
   triage bot (issues/pull-requests write access) to OWNER / MEMBER /
   COLLABORATOR triggers only, closing the outside-visitor prompt-injection
   surface.
2. `codeql.yml` — new `.github/workflows/codeql.yml`. CodeQL static
   analysis for Go and JavaScript/TypeScript on push/PR to main + weekly.
   On a private repository this requires GitHub Advanced Security
   (Settings -> Advanced Security); without it the analyze step fails.

To install: move both files into `.github/workflows/` (overwriting bot.yml)
via the GitHub web UI or a local clone, then delete this folder. Or grant
the Muse GitHub App the workflows permission and re-run the fix.

Also manual, Settings -> Advanced Security:
- Enable Secret scanning
- Enable Push protection
- Enable Dependabot alerts + Dependabot security updates
  (the dependabot.yml version updates in this PR are separate)
