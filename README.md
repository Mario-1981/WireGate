# WireGate

**WireGate** ist ein modernes, selbst gehostetes WireGuard-Webinterface (ähnlich *wg-easy*) mit integrierter **Benutzer- und Gruppenverwaltung (RBAC)**, **konfigurierbarem SSO & lokalem Login**, **Dual-Stack IPv6 ULA (`fd...`) + NAT66**, **bidirektionaler YAML-Konfiguration inklusive Notfall-Recovery** sowie einem **All-in-One-Docker-Container**.

---

## Inhaltsverzeichnis

1. [Funktionen im Überblick](#funktionen-im-%C3%BCberblick)
2. [Schnellstart mit Docker (Empfohlen)](#schnellstart-mit-docker-empfohlen)
3. [Erste Anmeldung & Sicherheitshinweis](#erste-anmeldung--sicherheitshinweis)
4. [Lokale Entwicklung (ohne Docker)](#lokale-entwicklung-ohne-docker)
5. [Benutzerverwaltung, Gruppen & Verbindungslimits](#benutzerverwaltung-gruppen--verbindungslimits)
6. [Authentifizierung: Lokal & SSO (Google / OIDC)](#authentifizierung-lokal--sso-google--oidc)
7. [IPv6 ULA (`fd...`), Subnetze & NAT66](#ipv6-ula-fd-subnetze--nat66)
8. [YAML-Konfiguration & Notfall-Recovery über Linux-Konsole](#yaml-konfiguration--notfall-recovery-%C3%BCber-linux-konsole)
9. [Umgebungsvariablen](#umgebungsvariablen)
10. [Wichtige API-Endpunkte](#wichtige-api-endpunkte)
11. [Projektstruktur](#projektstruktur)

---

## Funktionen im Überblick

- **WireGuard-Client-Verwaltung**: Erstellung, Aktivierung/Deaktivierung, Schlüsselrotation, Pre-Shared Keys (PSK), `.conf`-Download und QR-Code-Anzeige für mobile Endgeräte.
- **Rollenbasierte Zugriffskontrolle (RBAC)**:
  - **`admin`-Gruppe**: Vollzugriff auf Server-Einstellungen (`wg0.conf`), alle Clients, Benutzerverwaltung, Quotas, IPv6-Subnetz-Delegation, Auth/SSO-Konfiguration, YAML-Reload und Audit-Logs.
  - **`user`-Gruppe**: Self-Service für eigene WireGuard-Verbindungen bis zum vom Admin definierten Limit (Standard: **4 Verbindungen**).
- **Hybride Authentifizierung**:
  - **Lokale Benutzerverwaltung** (standardmäßig aktiviert, Passwörter mit `scrypt` + zufälligem Salt gehasht).
  - **SSO-Unterstützung** (Google Workspace / Firebase ID-Token-Prüfung sowie generischer OIDC-Flow) – beide Login-Methoden lassen sich unabhängig konfigurieren und einzeln abschalten (Schutz vor gleichzeitiger Deaktivierung beider Methoden).
- **Voller IPv6-Support (`fd...` ULA) & NAT66**:
  - Jeder Client erhält standardmäßig automatisch eine IPv4- (`10.8.0.x`) und eine IPv6-ULA-Adresse (`fd00:8::x`).
  - Administratoren können einzelnen Clients ganze geroutete IPv6-Subnetze von **`/64` bis `/56`** (z. B. aus `fd00:8:1::/48`) überschneidungsfrei automatisch oder manuell zuweisen.
  - Automatische `PostUp`/`PostDown`-Regeln für NAT44 (`iptables`) und NAT66 (`ip6tables`) über das konfigurierte WAN-Interface.
- **Bidirektionale YAML-Konfiguration (`wiregate.yaml`)**:
  - Änderungen über die Weboberfläche werden sofort in `wiregate.yaml` geschrieben; manuelle Änderungen per Konsole (`nano`/`vim`) werden automatisch erkannt und übernommen.
  - Eingebaute Notfall-Option (`recovery.resetAdminToDefault: true`), falls Admin-Passwort oder SSO-Konfiguration ausgesperrt wurden.
- **All-in-One Docker-Container**: Enthält Web-UI, Express-Backend, `wireguard-tools` (`wg`, `wg-quick`), `iptables`/`ip6tables` und unterbrechungsfreien Peer-Sync (`wg syncconf`).

---

## Schnellstart mit Docker (Empfohlen)

### Voraussetzungen auf dem Linux-Host
- Docker & Docker Compose (`docker compose`)
- Kernel-Unterstützung für WireGuard (ab Linux-Kernel 5.6 standardmäßig enthalten)
- Offene Ports auf der Firewall/Router:
  - **`3000/tcp`** – Webinterface & API (in Produktion idealerweise hinter einem HTTPS-Reverse-Proxy wie Caddy/Nginx/Traefik betreiben)
  - **`51820/udp`** – WireGuard VPN-Tunnel

### Option A: Fertiges Image von GitHub (GHCR, **ohne lokalen Build**)

Sobald dieses Repository nach GitHub gepusht wird, baut die enthaltene GitHub Action (`.github/workflows/docker-publish.yml`) automatisch Multi-Arch-Images (`linux/amd64` und `linux/arm64`) und veröffentlicht sie unter `ghcr.io/<dein-github-user>/<dein-repo>:latest`.

1. In `docker-compose.ghcr.yml` den Platzhalter `ghcr.io/dein-github-user/dein-repo:latest` durch dein Repository ersetzen.
2. Falls das GitHub-Package privat ist, unter GitHub → **Packages** auf *Public* stellen (oder einmalig per `docker login ghcr.io` anmelden).
3. Auf dem Server direkt starten (ohne Build):

```bash
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d
```

### Option B: Lokal aus dem Quellcode bauen (`docker-compose.yml`)

```bash
git clone <DEIN-REPO-URL>
cd <REPO-ORDNER>

docker compose up -d --build
```

Prüfen, ob Container und WireGuard-Interface laufen:

```bash
docker compose logs -f wiregate
docker exec -it wiregate wg show
```

### Persistente Pfade (`docker-compose.yml`)

| Host-Pfad | Container-Pfad | Beschreibung |
| :--- | :--- | :--- |
| `./data` | `/app/data` | Datenbank (`wiregate.json`) und Konsolen-YAML (`wiregate.yaml`) |
| `./wireguard` | `/etc/wireguard` | Gerenderte Live-Serverkonfiguration (z. B. `/etc/wireguard/wg0.conf`, Dateirechte `0600`) |
| `/lib/modules` | `/lib/modules:ro` | Kernel-Module (falls WireGuard nachgeladen werden muss) |

### Docker-Systemvoraussetzungen in `docker-compose.yml`
Für WireGuard und IPv6/NAT66 benötigt der Container folgende bereits vorkonfigurierte Rechte:
- `cap_add`: `NET_ADMIN`, `SYS_MODULE`
- `sysctls`:
  - `net.ipv4.ip_forward=1`
  - `net.ipv4.conf.all.src_valid_mark=1`
  - `net.ipv6.conf.all.disable_ipv6=0`
  - `net.ipv6.conf.all.forwarding=1`
  - `net.ipv6.conf.default.forwarding=1`
- Dual-Stack-Docker-Netzwerk (`enable_ipv6: true`, IPv4 + IPv6 ULA-Subnetz `fd00:28::/64`).

---

## Ersteinrichtung (Einrichtungsassistent beim ersten Start)

Beim allerersten Start existiert **kein festes Standardpasswort**. Stattdessen öffnet sich unter `http://<SERVER-IP>:3000` automatisch der **Einrichtungsassistent**:

1. **Admin-Benutzername** (z. B. `admin` oder individueller Name) und **Admin-Passwort** festlegen.
2. Optional **Anzeigename**, **E-Mail-Adresse** sowie den öffentlichen **WireGuard-Endpoint** (z. B. `vpn.deine-domain.de`) und UDP-Port prüfen/anpassen.
3. Nach dem Speichern wird das Administrator-Konto angelegt (`POST /api/auth/setup`) und du bist direkt im Dashboard angemeldet. Der Assistent wird danach automatisch deaktiviert.

---

## Lokale Entwicklung (ohne Docker)

Voraussetzung: Node.js 22+ (`npm`).

```bash
npm install
cp .env.example .env
npm run dev
```

Im Entwicklungsmodus läuft der Server standardmäßig ohne Kernel-Eingriff (`WG_RUNTIME_ENABLED` ist nicht auf `true`), verwaltet aber vollständig UI, Auth, IP-Pool, YAML-Sync und Config-Generierung unter `http://localhost:3000`.

### Build & Typprüfung

```bash
npm run lint     # TypeScript-Prüfung (tsc --noEmit)
npm run build    # Frontend-Build (Vite) + Backend-Bundle (dist/server.js)
npm start        # Produktivstart (NODE_ENV=production node dist/server.js)
```

---

## Benutzerverwaltung, Gruppen & Verbindungslimits

Unter **Benutzer & Limits** (nur für Administratoren sichtbar) verwaltet der Admin alle Konten:

- **Gruppe `admin`**:
  - Verwaltet WireGuard-Serverparameter (Port, Interface, Endpoint, MTU, DNS, WAN-Interface, IPv4/IPv6-CIDRs, `PostUp`/`PostDown`).
  - Sieht und bearbeitet Clients **aller** Benutzer.
  - Legt lokale Benutzer an, lädt SSO-Benutzer per E-Mail vorab ein, sperrt/entsperrt Konten oder setzt Passwörter zurück.
- **Gruppe `user`**:
  - Kann eigene WireGuard-Verbindungen erstellen, pausieren, löschen und herunterladen.
  - Sieht ausschließlich eigene Verbindungen.
- **Verbindungslimits**:
  - Standardlimit für neue Benutzer: **4 Verbindungen** (`defaultConnectionLimit: 4`).
  - Limits können pro Benutzer individuell angepasst oder über **„Auf alle User anwenden“** global neu ausgerollt werden.

---

## Authentifizierung: Lokal & SSO (Google / OIDC)

Unter **Auth & Audit** lassen sich Anmeldemethoden flexibel konfigurieren:

- **Lokale Benutzerverwaltung**:
  - Ein-/ausschaltbar (`localAuthEnabled`).
  - Optionale Selbstregistrierung (`localSelfRegisterEnabled`, standardmäßig aus).
  - Konfigurierbare Mindestpasswortlänge (`localMinPasswordLength`, Standard `8`).
- **SSO (Single Sign-On)**:
  - Ein-/ausschaltbar (`ssoEnabled`, standardmäßig aus – wird durch den Admin eingerichtet).
  - **Google SSO**: Verifiziert Firebase-ID-Tokens serverseitig gegen offizielle Google-X.509-Zertifikate.
  - **OIDC (z. B. Keycloak, Authentik, Azure AD/Entra ID)**: Konfigurierbar mit Issuer-URL, Client-ID, Client-Secret und `/auth/oidc/callback`.
  - **Domain-Filter & Auto-Provisioning**: Beschränkung auf erlaubte E-Mail-Domains (`ssoAllowedDomains`) sowie optionale automatische Benutzeranlage (`ssoAutoProvision`) oder Vorab-Einladungen mit fester Rolle/Limit.

---

## IPv6 ULA (`fd...`), Subnetze & NAT66

WireGate konfiguriert standardmäßig ein Dual-Stack-VPN auf Basis von **Unique Local Addresses (ULA)**:

- **Tunnel-Subnetz**: `fd00:8::/64` (Server erhält `fd00:8::1/64`, Clients erhalten `fd00:8::<offset>`).
- **Delegations-Pool für ganze Subnetze**: `fd00:8:1::/48`.
- **Client-Subnetz-Delegation (`/56` bis `/64`)**:
  - Administratoren können einem Client beim Erstellen oder Bearbeiten ganze geroutete IPv6-ULA-Subnetze von **`/64` bis hin zu `/56`** (z. B. `fd00:8:1:1::/64`, `fd00:8:1:10::/60` oder `fd00:8:1:100::/56`) automatisch überschneidungsfrei oder manuell zuweisen.
  - Diese Subnetze werden automatisch in `[Peer] AllowedIPs` der Server-Config (`wg0.conf`) eingetragen.
- **NAT66 auf IPv6-Internetadressen**:
  - Ist `ipv6Nat66Enabled: true`, erzeugt WireGate in `PostUp` / `PostDown` automatisch `ip6tables`-Regeln, um sowohl das Tunnel-Subnetz (`fd00:8::/64`) als auch den Delegations-Pool (`fd00:8:1::/48`) per `MASQUERADE` auf das WAN-Interface (`wanInterface`, z. B. `eth0`) ins IPv6-Internet zu routen:
    ```bash
    ip6tables -A FORWARD -i %i -j ACCEPT; ip6tables -A FORWARD -o %i -j ACCEPT
    ip6tables -t nat -A POSTROUTING -s fd00:8::/64 -o eth0 -j MASQUERADE
    ip6tables -t nat -A POSTROUTING -s fd00:8:1::/48 -o eth0 -j MASQUERADE
    ```

---

## YAML-Konfiguration & Notfall-Recovery über Linux-Konsole

Die komplette Auth- und Server-Konfiguration liegt unter `./data/wiregate.yaml` (im Container `/app/data/wiregate.yaml`) und wird bei jeder Änderung in beiden Richtungen synchronisiert.

### Beispiel (`data/wiregate.yaml`)

```yaml
recovery:
  resetToSetup: false
  resetAdminToDefault: false
auth:
  localAuthEnabled: true
  localSelfRegisterEnabled: false
  localMinPasswordLength: 8
  ssoEnabled: false
  googleSsoEnabled: true
  oidcEnabled: false
  ssoProviderName: Google Workspace / OIDC
  ssoIssuerUrl: ""
  ssoClientId: ""
  ssoClientSecret: ""
  ssoAllowedDomains: ""
  ssoAutoProvision: true
server:
  interfaceName: wg0
  endpoint: vpn.example.com
  listenPort: 51820
  ipv4Cidr: 10.8.0.0/24
  ipv6Enabled: true
  ipv6Cidr: fd00:8::/64
  ipv6DelegationPrefix: fd00:8:1::/48
  ipv6Nat66Enabled: true
  wanInterface: eth0
  dns: 1.1.1.1, 2606:4700:4700::1111
  mtu: 1420
  persistentKeepalive: 25
  defaultAllowedIPs: 0.0.0.0/0, ::/0
  defaultConnectionLimit: 4
```

### Ausgesperrt? Admin & lokalen Login per Konsole zurücksetzen

Wenn du dich durch eine fehlerhafte SSO-Einstellung ausgesperrt oder das Admin-Passwort vergessen hast:

1. Datei auf dem Host (oder im Container) öffnen:
   ```bash
   nano ./data/wiregate.yaml
   ```
2. Im Abschnitt `recovery:` entweder `resetToSetup: true` setzen (öffnet den Einrichtungsassistenten erneut, bestehende Clients bleiben erhalten) oder `resetAdminToDefault: true` (Notfall-Admin `admin` / `Admin!2026`):
   ```yaml
   recovery:
     resetToSetup: true
   ```
3. Datei speichern und das Webinterface im Browser aufrufen/neu laden.

**Was passiert automatisch?**
- Bei `resetToSetup: true` werden Admin-Rollen zurückgesetzt, `auth.localAuthEnabled` aktiviert und der Einrichtungsassistent erscheint wieder im Browser, sodass du einen neuen Admin-Benutzernamen samt Passwort vergeben kannst.
- Das Flag wird anschließend automatisch wieder auf `false` zurückgesetzt und ein Audit-Log-Eintrag erstellt.

---

## Umgebungsvariablen

| Variable | Standardwert (Docker / Lokal) | Beschreibung |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP-Port für Web-UI und REST-API |
| `NODE_ENV` | `production` (Docker) | `production` liefert `dist/` aus; `development` nutzt Vite-Middleware |
| `SESSION_SECRET` | automatisch generiert | HMAC-SHA256-Secret für Session-Tokens (`wg_session`) |
| `WIREGATE_DATA_DIR` | `/app/data` (Docker) / `./data` | Verzeichnis für `wiregate.json` und `wiregate.yaml` |
| `WIREGATE_CONFIG_YAML` | `/app/data/wiregate.yaml` | Direkter Pfad zur YAML-Konfigurationsdatei |
| `WG_RUNTIME_ENABLED` | `true` (Docker) / `false` (Lokal) | Aktiviert das Schreiben von `<interface>.conf` sowie `wg-quick` / `wg syncconf` |
| `WG_CONFIG_DIR` | `/etc/wireguard` | Zielverzeichnis für WireGuard-Serverkonfigurationen |

---

## Wichtige API-Endpunkte

| Methode & Pfad | Zugriff | Funktion |
| :--- | :--- | :--- |
| `GET /api/health` | Öffentlich | Healthcheck (`{ status: "ok", service: "wiregate-control-plane" }`) |
| `GET /api/auth/config` | Öffentlich | Aktive Login-Optionen (`localAuthEnabled`, `ssoEnabled`, etc.) |
| `POST /api/auth/local/login` | Öffentlich | Lokale Anmeldung mit Benutzername oder E-Mail |
| `POST /api/auth/sso/google` | Öffentlich | Google-SSO-Anmeldung per Firebase ID-Token |
| `GET /api/clients` | Authentifiziert | Eigene Clients (oder `?scope=all` für Admins) |
| `POST /api/clients` | Authentifiziert | Neuen Client erstellen (inkl. IPv6 ULA & optional `/56`–`/64`-Subnetz) |
| `PATCH /api/clients/:id` | Eigentümer / Admin | Client umschalten, Keys rotieren, Subnetze/DNS/AllowedIPs ändern |
| `GET /api/admin/users` | Admin | Benutzerliste & offene SSO-Einladungen |
| `GET / PUT /api/admin/server` | Admin | WireGuard-Servereinstellungen, IPv6/NAT66 & Secrets |
| `PUT /api/admin/auth-config` | Admin | Lokale Auth- & SSO-Konfiguration speichern |
| `GET /api/admin/config-yaml` | Admin | Aktuelle `wiregate.yaml` abrufen |
| `POST /api/admin/config-yaml/reload` | Admin | `wiregate.yaml` sofort neu einlesen und WireGuard synchronisieren |
| `GET /api/admin/wireguard-status` | Admin | Live-Status von `wg show <iface> dump` (Handshakes & Traffic) |
| `GET /api/admin/audit-logs` | Admin | Sicherheits- und Änderungsprotokoll |

---

## Projektstruktur

```text
├── .github/workflows/
│   └── docker-publish.yml     # Automatischer Multi-Arch Build & Push nach ghcr.io
├── Dockerfile                 # Multi-Stage Docker-Build (Node 22 + wireguard-tools + iptables)
├── docker-compose.yml         # Dual-Stack-Setup inkl. lokalem Build
├── docker-compose.ghcr.yml    # Dual-Stack-Setup ohne Build (fertiges GHCR-Image)
├── docker-entrypoint.sh       # Container-Startskript (Forwarding & /dev/net/tun)
├── server.ts                  # Express-API, Auth, RBAC, OIDC & Vite/Static-Server
├── server/
│   ├── store.ts               # Persistenz (wiregate.json), YAML-Sync, IPv4/IPv6-Pool & NAT66
│   └── wgRuntime.ts           # WireGuard-Runtime (wg0.conf, wg-quick, wg syncconf, wg show)
├── src/
│   ├── App.tsx                # Hauptanwendung & Navigation
│   └── components/            # Login, Clients, Benutzer, Server-Einstellungen, Auth & Audit
├── data/                      # Persistente Daten & wiregate.yaml (zur Laufzeit erstellt)
└── wireguard/                 # Gemountetes /etc/wireguard für Docker
```
