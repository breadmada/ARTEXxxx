---
name: attack-simulation
description: "Authorized attack simulation against the operator's own site: operator-supplied source rotation, realistic browser fingerprints, detection measurement. Invoke only for targets on the allow-list with owner authorization recorded. Scope gates, approval brakes, and audit logging stay on."
---

# Attack simulation (authorized targets only)

Read docs/attack-simulation.md first. Non-negotiables:

1. Allow-listed targets only; rotation never widens scope. If a target is
   not on the gate, stop — do not work around it.
2. Sources are operator-supplied proxies (`ARTEX_SIM_PROXIES`) only. Never
   use third-party/public proxy lists or anyone else's infrastructure.
3. `ARTEX_NOISE_PROFILE=quiet` against production; per-source polite rates.
   The question is whether aggregate defenses detect distributed sources,
   not whether the site can be knocked over. No DoS-class volume.
4. One stable browser fingerprint per session (`egress.RandomFingerprint`).
5. Record every verdict in the detection tally; finish with the
   "what did the target see" report and compare with WAF/CDN logs.
6. Never delete or alter target-side logs, never evade a block by rotating
   faster — a block is a successful detection; record it and slow down.
7. Destructive/state-changing actions still need explicit human approval.
