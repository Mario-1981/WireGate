# WireGate

> **100% Open-Source, Self-Hosted WireGuard VPN Control Plane** — Web UI, WireGuard runtime, user self-service, OIDC Single Sign-On, IPv6 ULA & NAT66 subnet delegation, and console YAML recovery in a single Docker container. Zero cloud services. Zero telemetry.

[![Self-Hosted](https://img.shields.io/badge/Self--Hosted-100%25%20Open%20Source-10b981?style=flat-square)](#what-wiregate-does)
[![Docker](https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-2496ed?style=flat-square)](#quick-start-with-docker)
[![WireGuard](https://img.shields.io/badge/WireGuard-IPv4%20%2B%20IPv6%20NAT66-88171a?style=flat-square)](#ipv6-ula-subnets-6456--nat66)
[![Auth](https://img.shields.io/badge/Auth-Local%20%2B%20OIDC%20SSO-0f172a?style=flat-square)](#authentication-local--openid-connect)
[![Languages](https://img.shields.io/badge/Languages-EN%20%7C%20DE%20%2B%20Custom%20JSON-6366f1?style=flat-square)](#languages--custom-json-translations)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](./LICENSE)

---

## What WireGate Does

WireGate replaces manual `wg0.conf` editing with a clean web dashboard that both **administrators** and **end users** can use:

```text
┌──────────────────────────────┐        ┌───────────────────────────────────────────┐
│   Admins & Team Members      │        │        WireGate All-in-One Container      │
│  Browser (HTTPS / :3000)     │───────▶│  • React Web UI (EN/DE + Custom JSON)     │
│                              │        │  • Local Auth (scrypt) + OIDC SSO (PKCE)  │
│  • Scan QR code or download  │        │  • RBAC (Admin / User quotas)             │
│    client .conf files        │        │  • Bidirectional data/wiregate.yaml       │
└──────────────────────────────┘        └─────────────────────┬─────────────────────┘
                                                              │ live wg syncconf
┌──────────────────────────────┐        ┌─────────────────────▼─────────────────────┐
│   VPN Devices & Routers      │        │     WireGuard Interface (wg0 :51820/udp)  │
│  Laptops, Phones, Site LANs  │═══════▶│  • IPv4 Tunnel: 10.8.0.0/24 (NAT44)       │
│                              │  UDP   │  • IPv6 ULA:    fd00:8::/64 (NAT66)       │
│  • Optional /64–/56 routed   │        │  • Delegated:   fd00:8:1::/48 (/64 → /56) │
│    IPv6 subnets per peer     │        └───────────────────────────────────────────┘
└──────────────────────────────┘
```

### At a Glance

| Area | What You Get |
| :--- | :--- |
| **Client Self-Service** | Users log in and create, toggle, rotate keys, download `.conf` files, or scan **QR codes** up to their personal connection quota (default: **4 devices**). |
| **Admin Control & RBAC** | Admins manage all peers, user accounts, connection limits, global WireGuard server settings, live `wg0.conf` export, and an immutable **Audit Log**. |
| **Dual-Stack IPv6 & NAT66** | Every peer gets an IPv4 + IPv6 ULA (`fd...`) address automatically. Admins can delegate whole **`/64` to `/56` IPv6 subnets** to routers/clients with auto-generated `iptables`/`ip6tables` NAT44 & NAT66 hooks. |
| **Local Auth + Self-Hosted OIDC** | Local accounts (`crypto.scrypt`) and standard **OpenID Connect** (PKCE `S256` + JWKS verification) for **Keycloak, Authentik, Authelia, Zitadel, Pocket ID**, or Dex. Either method can be toggled independently. |
| **First-Run Setup Wizard** | No hardcoded default credentials. On first launch, a guided setup wizard creates your admin account and basic WireGuard endpoint. |
| **Console YAML & Recovery** | Settings sync bidirectionally with `data/wiregate.yaml`. Locked out? Flip one recovery flag in the YAML file via SSH to reopen setup or reset admin access. |
| **Multi-Language (JSON)** | Automatic browser language detection (**English** & **German** built-in) plus manual switching in Settings. Add any language by dropping in a single `<lang>.json` file. |

---

## Quick Start with Docker

> **Requirements:** Linux host with Docker (`docker compose`), WireGuard kernel support (included in Linux 5.6+), and ports **`3000/tcp`** (Web UI) + **`51820/udp`** (WireGuard VPN) open.

### Option 1: Run the Prebuilt Image (No Local Build)

The included GitHub Actions workflow builds multi-arch images (`linux/amd64` and `linux/arm64`) to GitHub Container Registry (GHCR).

1. Edit `docker-compose.ghcr.yml` and replace `ghcr.io/dein-github-user/dein-repo:latest` with your repository image.
2. Pull and start:

```bash
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d
```

### Option 2: Build & Run Directly via Docker Compose

```bash
git clone <YOUR-REPO-URL>
cd <REPO-DIR>
docker compose up -d --build
```

### Verify & Complete First-Run Setup

```bash
# Check container logs & active WireGuard interface
docker compose logs -f wiregate
docker exec -it wiregate wg show
```

1. Open **`http://<YOUR-SERVER-IP>:3000`** in your browser *(in production, place behind a TLS reverse proxy such as Caddy, Nginx, or Traefik)*.
2. The **Setup Wizard** appears automatically — choose your **admin username**, **password**, and public **WireGuard endpoint** (e.g., `vpn.example.com`).
3. Click **Complete Setup & Sign In**. You are logged straight into the dashboard and ready to create your first VPN peer.

### Persistent Volumes

| Host Path | Container Path | Purpose |
| :--- | :--- | :--- |
| `./data` | `/app/data` | Database (`wiregate.json`), YAML config (`wiregate.yaml`), and optional custom `locales/*.json` |
| `./wireguard` | `/etc/wireguard` | Live rendered WireGuard server config (`wg0.conf`, permissions `0600`) |
| `/lib/modules` | `/lib/modules:ro` | Host kernel modules (read-only) |

---

## Build & Run From Source (Without Docker)

> **Requirements:** Node.js **22+** and `npm`.

### 1. Clone & Install Dependencies

```bash
git clone <YOUR-REPO-URL>
cd <REPO-DIR>
npm install
cp .env.example .env
```

### 2. Development Mode (Hot Frontend + Local API)

```bash
npm run dev
```

Open **`http://localhost:3000`**. By default in local development, `WG_RUNTIME_ENABLED` is `false`, so you can safely test the full UI, auth, IP pools, QR generation, and YAML sync without touching your host network interfaces.

### 3. Production Build & Start

```bash
npm run lint     # TypeScript type-check (tsc --noEmit)
npm run build    # Builds React frontend (dist/) + Express server bundle (dist/server.js)
npm start        # Starts production server on port 3000
```

> **Note:** To manage a real Linux `wg0` interface when running directly on bare metal, install `wireguard-tools` and `iptables`, set `WG_RUNTIME_ENABLED=true` in `.env`, and run with `NET_ADMIN` privileges.

---

## Key Configuration Guides

### IPv6 ULA, Subnets (`/64`–`/56`) & NAT66

WireGate configures a dual-stack VPN using Unique Local Addresses (`fd...`) out of the box:

- **Tunnel Prefix:** `fd00:8::/64` (server uses `fd00:8::1/64`, peers receive sequential addresses automatically).
- **Delegation Pool:** `fd00:8:1::/48` — admins can allocate routed **`/64` up to `/56`** subnets to individual peers (e.g., a branch router or home lab) without overlaps.
- **Automatic NAT44 & NAT66:** Enabling NAT66 automatically generates `PostUp` / `PostDown` rules using `iptables` and `ip6tables` masquerading over your configured WAN interface (e.g., `eth0`).

### Authentication: Local & OpenID Connect

Configure authentication under **Settings & Audit** (admin only):

- **Local Accounts:** Enabled by default. Supports optional self-registration and configurable minimum password length.
- **OpenID Connect (OIDC):** Compatible with **Keycloak, Authentik, Authelia, Zitadel, Pocket ID**, and any standard OIDC provider.
  - Uses Authorization Code Flow with **PKCE (`S256`)**, CSRF `state`, and server-side **JWKS signature verification**.
  - Set your provider's Redirect / Callback URI to:
    ```text
    https://<your-domain>/auth/oidc/callback
    ```
  - Supports email domain allowlists (`ssoAllowedDomains`), auto-provisioning, and pre-authorized user invites with custom roles/quotas.

### Languages & Custom JSON Translations

WireGate automatically matches your browser's preferred language (**English** and **German** included) and lets you switch manually at any time in the sidebar, login/setup screens, or **Settings & Audit → Language & Locale Files (JSON)**.

To add a new language, create a single JSON file with a `_meta` header (you can download `en.json` or `de.json` directly from Settings as a template):

```json
{
  "_meta": {
    "code": "fr",
    "name": "French",
    "nativeName": "Français",
    "dateLocale": "fr-FR"
  },
  "app": {
    "name": "WireGate"
  }
}
```

- **At runtime (Docker, no rebuild required):** Place the file in `./data/locales/<lang>.json` (inside Docker: `/app/data/locales/<lang>.json`) and click **Reload Language Files** in Settings.
- **In source code (at build time):** Place the file in `src/locales/<lang>.json` — Vite discovers it automatically.

### Console YAML Config & Emergency Recovery

All server and auth settings live in `./data/wiregate.yaml` and sync automatically in both directions.

**Locked out of the web UI?** Edit `./data/wiregate.yaml` on your server:

```yaml
recovery:
  resetToSetup: true          # Reopens the First-Run Setup Wizard (keeps existing clients)
  # resetAdminToDefault: true # Alternative: restores emergency admin credentials
```

Save the file and reload the browser. WireGate applies the recovery action automatically and resets the flag back to `false`.

---

## Environment Variables

| Variable | Default (Docker / Local) | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP port for Web UI and REST API |
| `NODE_ENV` | `production` (Docker) | `production` serves built `dist/`; `development` mounts Vite middleware |
| `SESSION_SECRET` | auto-generated | HMAC-SHA256 secret used to sign session cookies (`wg_session`) |
| `WIREGATE_DATA_DIR` | `/app/data` / `./data` | Directory for `wiregate.json`, `wiregate.yaml`, and custom `locales/` |
| `WIREGATE_CONFIG_YAML` | `<DATA_DIR>/wiregate.yaml` | Custom path to the YAML configuration file |
| `WG_RUNTIME_ENABLED` | `true` (Docker) / `false` (Local) | Writes `<iface>.conf` and syncs WireGuard via `wg-quick` / `wg syncconf` |
| `WG_CONFIG_DIR` | `/etc/wireguard` | Target directory for rendered WireGuard configs |

---

## Project Structure

```text
├── .github/workflows/
│   └── docker-publish.yml     # Multi-arch (amd64/arm64) GHCR build pipeline
├── LICENSE                    # MIT License
├── Dockerfile                 # Multi-stage build (Node 22 + wireguard-tools + iptables)
├── docker-compose.yml         # Local-build dual-stack Compose setup
├── docker-compose.ghcr.yml    # Zero-build Compose setup using GHCR image
├── docker-entrypoint.sh       # Container bootstrap (IP forwarding & /dev/net/tun)
├── server.ts                  # Express API, auth, RBAC, OIDC, & /api/locales loader
├── server/
│   ├── store.ts               # JSON persistence, YAML sync, IPv4/IPv6 pool & NAT66
│   └── wgRuntime.ts           # Live WireGuard runtime (wg-quick, wg syncconf, wg show)
├── src/
│   ├── App.tsx                # Main application shell & navigation
│   ├── lib/i18n.tsx           # Auto language detection & JSON locale loader
│   ├── locales/               # Built-in JSON language packs (en.json, de.json)
│   └── components/            # Setup wizard, Login, Clients, Users, Server, Settings & Audit
├── data/                      # Persistent runtime data, wiregate.yaml & custom locales/
└── wireguard/                 # Mounted /etc/wireguard directory for Docker
```

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](./LICENSE) file for full details.

