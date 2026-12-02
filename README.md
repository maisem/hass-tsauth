# hass-tsauth

**Log into Home Assistant with Tailscale. No OIDC server needed.**

Audited on **HA 2026.9.3, 2026.10.1, 2026.10.2 and 2026.11.1**. Other versions use
the same runtime safety checks, not a calendar block. Requires [HACS](https://www.hacs.xyz/docs/use/), and
[Tailscale Serve](https://tailscale.com/kb/1312/serve) proxying your HTTPS tailnet
address to HA. Keep your existing HA password login enabled.

## 1. Install

1. **HACS → ⋮ → Custom repositories**.
2. Add `https://github.com/maisem/hass-tsauth`, category **Integration**.
3. Download **Tailscale Login**. Configure below before restarting.

## 2. Configure

Find your exact **Tailscale login name** in the Tailscale admin console
(often your email, not your display name or numeric user ID).
Find your **HA user ID** under **Developer Tools → States → person.… → user_id**.
If missing, link that person to your existing account under **Settings → People**.

Add to `/config/configuration.yaml`, replacing the examples:

```yaml
tsidp:
  auth_mode: headers
  base_url: https://YOUR-HA.example.ts.net
  trusted_proxies:
    - "127.0.0.1"
  users:
    "YOUR_EXACT_TAILSCALE_LOGIN": "YOUR_32_CHARACTER_HA_USER_ID"
```

**Trust only Serve's actual TCP source IP.** `127.0.0.1` applies when Serve
connects to `http://127.0.0.1:8123` in HA's host/network namespace. Container
setups may differ; verify the address. No subnets or wildcards. This is separate
from HA's `http.trusted_proxies` setting. Do not put another proxy that forwards
untrusted identity headers behind the same trusted IP.

## 3. Restart and sign in

Restart **Home Assistant**. Open your HA HTTPS address from a **personal,
untagged** Tailscale-connected phone/computer. Your existing **HA MFA still applies**.
The HA frontend and official iOS/Android apps are supported.

## Optional: a second address behind your own reverse proxy

**Skip this unless** you also open HA on a second HTTPS address (say
`https://home.example.com`) through a reverse proxy on another tailnet machine.
It is **off by default**. Without it, that address only offers the password page.

Do these in order:

- [ ] **1. Proxy looks up who is connecting.** It asks its own Tailscale
      (`tailscale whois`, LocalAPI or `tsnet`) about the TCP peer.
- [ ] **2. Proxy deletes** any `Tailscale-User-Login` and `Tsidp-Forwarder-Secret`
      header the client sent. Every request, before anything else.
- [ ] **3. Proxy sets** `Tailscale-User-Login` to the login it looked up.
      Tagged device or no answer: set nothing.
- [ ] **4. Make a secret:** `openssl rand -hex 32`. Proxy sends it to HA as
      `Tsidp-Forwarder-Secret` on every request. Keep it out of git.
- [ ] **5. Proxy reaches HA over Tailscale**, so HA sees the proxy's own tailnet
      IP as the TCP source. Do not use a shared or NATed LAN address.
- [ ] **6. Put the secret in** `/config/secrets.yaml`:
      `tsidp_forwarder_secret: PASTE_IT_HERE`
- [ ] **7. Add to the `tsidp:` block**, then restart HA:

```yaml
  forwarders:
    - address: "PROXY_TAILNET_IP"          # exact IP, as HA sees it
      base_url: https://home.example.com   # the second address
      secret: !secret tsidp_forwarder_secret
```

- [ ] **8. Check.** Personal device on the second address: signed in. Tagged
      device: password page. `curl -H 'Tailscale-User-Login: you@example.com'`
      straight at HA: password page.

Both the IP **and** the secret must match, or the login header is ignored.
`base_url`, `trusted_proxies` and your first address keep working unchanged.
Up to 4 forwarders; each needs its own IP and address. Whoever controls the
proxy or reads the secret can sign in as any mapped user: treat both like a password.

## Troubleshooting

- **Password page?** Tagged devices have no personal identity. Check your exact
  login mapping, Serve URL and proxy source IP. Missing/unmapped headers use passwords.
- **Need password login?** Append `&tsidp_local=1` to `/auth/authorize?...`.
- **Updates:** Update in HACS, then restart. New HA versions warn, but do not
  disable login just because the version changed. A changed native security
  contract disables only SSO; the integration stays loaded and creates a
  persistent **Settings → System → Repairs** error. Use your password and MFA
  until a compatible release is installed.
- **Remove:** Delete the `tsidp:` block, restart, then optionally remove in HACS.

<details>
<summary>Upgrading from 0.1.x / legacy OIDC</summary>

For Serve, remove `issuer`, `client_id`, and `client_secret`; use the config above.
Replace each old OIDC subject key (`userid:…`) with the exact Tailscale login;
keep the same HA user ID. Existing credentials and refresh sessions are retained.
Legacy OIDC still works with its old config (or explicit `auth_mode: oidc`),
without `trusted_proxies`. Header mode does not contact the old IdP.

</details>

<details>
<summary>Security and manual installation</summary>

Serve strips incoming identity headers. Only an explicitly trusted transport peer
can supply `Tailscale-User-Login`; forwarded IPs and direct LAN claims are ignored.
Other software on that trusted host is inside the trust boundary. Restrict backend
exposure where practical. Mappings are exact; no email inference or user creation.
Native HA owns MFA, PKCE and tokens; arbitrary third-party clients get no silent SSO.

Without HACS, download `tsidp-VERSION.zip` from GitHub Releases (not `tsidp.zip`),
copy `custom_components/tsidp` into `/config/custom_components/`, configure and restart.

</details>

See [compatibility audit and local tests](docs/compatibility.md) for the safety
policy, upstream comparisons and reproducible test commands.

MIT licensed.
