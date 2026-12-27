# FireProx (AWS API Gateway) — optional provider, disabled by default

Everything in attack simulation works without this: Tor, free-VM 3proxy,
and the generic proxy list are the default free sources. FireProx adds AWS
API Gateway egress rotation later, when the AWS account exists. Note AWS
API Gateway is pay-per-request (not free); that is why it is optional and
off by default.

## Enable later

1. Create the AWS account; create an IAM user scoped to API Gateway only.
2. Deploy a FireProx-style gateway (API Gateway HTTP proxy integration to
   the target origin, path `/{host}/{proxy+}`), in one region to start.
3. Set environment on the ARTEX host (never commit these):
   - `FIREPROX_ENABLED=true`
   - `FIREPROX_GATEWAY_URL=https://<id>.execute-api.<region>.amazonaws.com/fireprox`
   - `FIREPROX_REGION=<region>`
   - AWS credentials, only if automating gateway management, via standard
     `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` env vars.
4. Restart ARTEX. With `FIREPROX_ENABLED` unset/false, or the gateway URL
   empty, the provider logs that it is inactive and simulation proceeds on
   the free sources — no error, no behavior change.

## Guardrails (same as every source)

- Allow-list gate applies: `FireProxConfig.Rewrite` refuses targets the
  scope gate rejects and returns the URL unchanged.
- Audit log records source tag/region/target/timestamp per use.
- Noise-profile per-source caps still apply; AWS egress does not license
  volume. Authorized targets only.
