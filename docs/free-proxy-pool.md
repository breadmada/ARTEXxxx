# Free source-IP pool for attack simulation (no paid services)

Three zero-cost source options, all feeding `ARTEX_SIM_PROXIES`. Scope
allow-list gating and audit logging apply identically to every source.

## A. Tor (instant, caveated)

Install Tor on the ARTEX host; SOCKS5 listens on 127.0.0.1:9050, control on
127.0.0.1:9051 (keep both loopback-only). `egress.TorProxy()` +
`egress.RotateTorCircuit()` rotate exit addresses via NEWNYM — wait ~10 s
between rotations (Tor rate-limits NEWNYM) and verify the exit changed
before counting it as a new source.

Caveat: Cloudflare challenges/blocks most Tor exits. Tor sources answer
"does the edge recognize Tor?" — useful, but they do not measure how
rate-limit/bot rules treat ordinary clean IPs. Use option B for that.

## B. Operator-owned free-tier VMs (clean IPs) — recommended

Oracle Cloud Always Free (and similar free tiers) gives small VMs with
public IPs at no cost. Run 3proxy on each as an authenticated forward proxy
only ARTEX can use:

```bash
# On the free VM (Ubuntu/Debian):
sudo apt-get update && sudo apt-get install -y 3proxy
sudo tee /etc/3proxy/3proxy.cfg >/dev/null <<'CFG'
daemon
auth strong
users artex:CL:CHANGE_ME_LONG_RANDOM
allow artex
proxy -p3128 -a
socks -p1080
CFG
sudo systemctl enable --now 3proxy || sudo 3proxy /etc/3proxy/3proxy.cfg
```

Lock it down: cloud firewall/security list allows 3128/1080 **only** from
the ARTEX host's IP; strong unique password per VM; never run an open proxy
(abuse + liability). Then:

```
ARTEX_SIM_PROXIES=http://artex:PASSWORD@VM1_IP:3128#free-1,http://artex:PASSWORD@VM2_IP:3128#free-2
```

3–5 free VMs is enough to test distributed-source detection. WireGuard to
each VM with source NAT is an equivalent alternative if preferred.

## C. Generic proxy list

Any HTTP/SOCKS5 endpoints you own/control, comma-separated in
`ARTEX_SIM_PROXIES` with optional `#tag` labels (see
docs/attack-simulation.md). No public/free proxy lists — other people's
infrastructure, unreliable, and often malicious.

## Not used, by design

No paid proxy services, no AWS/FireProx-style API-gateway rotation, no
external API keys. Everything above is native code + operator-owned hosts.
