import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  ALL_PERMISSIONS,
  DEFAULT_ADMIN_GROUP_ID,
  DEFAULT_USER_GROUP_ID,
  GATEWAY_DIRECT_OVERRIDE,
  allocateInternetGatewaySlot,
  allocateNextIpv4Subnet,
  allocateNextIpv6Subnet,
  appendAuditLog,
  buildNatHooks,
  canUserUseApi,
  clearGatewayReferences,
  closeDatabaseConnections,
  computeClientIpv4,
  computeClientIpv6,
  findIpv4SubnetOverlap,
  findIpv6SubnetOverlap,
  flushDatabaseWrites,
  generateApiToken,
  generateKeypair,
  generatePresharedKey,
  generateSafeId,
  getConfigYamlState,
  getCurrentTermsVersion,
  getDatabaseStatus,
  getDatabaseSummaryForStatus,
  getUserPermissions,
  hashPassword,
  hasConfiguredTerms,
  initDatabaseStore,
  isAdminUser,
  isInitialSetupRequired,
  isTermsAcceptanceRequired,
  isValidIpv6UlaCidr,
  loadDb,
  migrateDatabaseBackend,
  parseIpv4CidrRange,
  parseIpv4SubnetList,
  parseIpv6SubnetList,
  renderClientWireGuardConfig,
  resolveEffectiveInternetGateway,
  resolveUserGroup,
  sanitizeAllowedGatewayIds,
  sanitizeImprintUrl,
  sanitizePermissions,
  sanitizeWanInterfaceName,
  saveDb,
  saveMariaDbSettings,
  signSessionToken,
  syncFromYamlIfChanged,
  testMariaDbSettings,
  toPublicApiToken,
  toPublicGroup,
  toPublicInternetGateway,
  toPublicInternetGatewaySummary,
  toPublicUser,
  userHasPermission,
  validateGatewayAssignment,
  validateIpv4ClientSubnetCidr,
  validateIpv4DelegationPoolCidr,
  validateIpv6ClientSubnetCidr,
  verifyApiTokenHash,
  verifyPassword,
  verifySessionToken,
  YAML_FILE,
  type DatabaseEngine,
  type PermissionKey,
  type StoredApiToken,
  type StoredClient,
  type StoredFirewallRule,
  type StoredInternetGateway,
  type StoredUser,
  type StoredUserGroup,
  type UserRole,
  type UserStatus,
  type WireGateDatabase,
} from './server/store.ts';
import {
  applyFirewallRuntime,
  compileFirewallPlan,
  compileGatewayRoutingScript,
  isFirewallRuntimeAvailable,
  isValidIpCidr,
  validatePortsSpec,
} from './server/firewall.ts';
import {
  bootAndWatchWireGuardService,
  getGatewayRuntimeStatuses,
  getWireGuardRuntimeStatus,
  restartWireGuardService,
  startWireGuardService,
  stopWireGuardService,
  stopWireGuardWatchdog,
  syncWireGuardRuntime,
  teardownGatewayInterface,
  type WireGuardControlAction,
} from './server/wgRuntime.ts';
import { applyParsedWgConfToDb, parseWgServerConf } from './server/wgImport.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.basename(__dirname) === 'dist' ? path.resolve(__dirname, '..') : __dirname;
const PORT = Number(process.env.PORT) || 3000;

// ============================================================================
// Standard OpenID Connect (OIDC) Discovery, PKCE & JWKS Verification (Zero Cloud Dependencies)
// ============================================================================
interface OidcDiscoveryDoc {
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  userinfo_endpoint?: string;
  jwks_uri?: string;
}

interface PendingOidcAuth {
  state: string;
  codeVerifier: string;
  redirectUri: string;
  issuerUrl: string;
  clientId: string;
  expiresAt: number;
}

const pendingOidcStates = new Map<string, PendingOidcAuth>();
const discoveryCache = new Map<string, { doc: OidcDiscoveryDoc; expiresAt: number }>();
const jwksCache = new Map<string, { keys: crypto.JsonWebKey[]; expiresAt: number }>();

function cleanupExpiredOidcStates(): void {
  const now = Date.now();
  for (const [key, entry] of pendingOidcStates.entries()) {
    if (entry.expiresAt <= now) {
      pendingOidcStates.delete(key);
    }
  }
}

async function fetchOidcDiscovery(issuerUrl: string): Promise<OidcDiscoveryDoc> {
  const normalized = issuerUrl.replace(/\/+$/, '');
  const cached = discoveryCache.get(normalized);
  if (cached && Date.now() < cached.expiresAt) {
    return cached.doc;
  }
  const res = await fetch(`${normalized}/.well-known/openid-configuration`);
  if (!res.ok) {
    throw new Error(`OIDC Discovery fehlgeschlagen (${res.status}) für ${normalized}.`);
  }
  const doc = (await res.json()) as OidcDiscoveryDoc;
  discoveryCache.set(normalized, { doc, expiresAt: Date.now() + 10 * 60 * 1000 });
  return doc;
}

async function fetchJwksKeys(jwksUri: string): Promise<crypto.JsonWebKey[]> {
  const cached = jwksCache.get(jwksUri);
  if (cached && Date.now() < cached.expiresAt) {
    return cached.keys;
  }
  const res = await fetch(jwksUri);
  if (!res.ok) {
    throw new Error(`JWKS-Schlüssel konnten nicht abgerufen werden (${res.status}).`);
  }
  const body = (await res.json()) as { keys?: crypto.JsonWebKey[] };
  const keys = Array.isArray(body.keys) ? body.keys : [];
  jwksCache.set(jwksUri, { keys, expiresAt: Date.now() + 15 * 60 * 1000 });
  return keys;
}

function getNodeVerifyAlg(jwtAlg: string): { alg: string | null; dsaEncoding?: 'ieee-p1363' } | null {
  switch (jwtAlg) {
    case 'RS256':
      return { alg: 'RSA-SHA256' };
    case 'RS384':
      return { alg: 'RSA-SHA384' };
    case 'RS512':
      return { alg: 'RSA-SHA512' };
    case 'ES256':
      return { alg: 'SHA256', dsaEncoding: 'ieee-p1363' };
    case 'ES384':
      return { alg: 'SHA384', dsaEncoding: 'ieee-p1363' };
    case 'ES512':
      return { alg: 'SHA512', dsaEncoding: 'ieee-p1363' };
    case 'EdDSA':
      return { alg: null };
    default:
      return null;
  }
}

interface VerifiedOidcClaims {
  sub: string;
  email: string;
  name?: string;
  picture?: string;
}

async function verifyOidcIdToken(
  idToken: string,
  expectedClientId: string,
  discovery: OidcDiscoveryDoc
): Promise<Partial<VerifiedOidcClaims>> {
  const segments = idToken.split('.');
  if (segments.length !== 3) {
    throw new Error('Ungültiges OIDC ID-Token Format.');
  }
  const [headerB64, payloadB64, sigB64] = segments;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8')) as {
    alg?: string;
    kid?: string;
  };
  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8')) as {
    aud?: string | string[];
    iss?: string;
    sub?: string;
    exp?: number;
    email?: string;
    name?: string;
    preferred_username?: string;
    picture?: string;
  };

  if (!header.alg) {
    throw new Error('JWT-Header enthält keinen Algorithmus.');
  }
  const algSpec = getNodeVerifyAlg(header.alg);
  if (!algSpec) {
    throw new Error(`Nicht unterstützter OIDC Signatur-Algorithmus: ${header.alg}`);
  }

  if (discovery.jwks_uri) {
    const keys = await fetchJwksKeys(discovery.jwks_uri);
    const matchingKey = header.kid
      ? keys.find((k) => (k as { kid?: string }).kid === header.kid)
      : keys.find((k) => !(k as { use?: string }).use || (k as { use?: string }).use === 'sig');
    if (!matchingKey) {
      throw new Error('Passender öffentlicher JWKS-Schlüssel für ID-Token nicht gefunden.');
    }
    const pubKey = crypto.createPublicKey({ key: matchingKey, format: 'jwk' });
    const data = Buffer.from(`${headerB64}.${payloadB64}`);
    const sig = Buffer.from(sigB64, 'base64url');
    const valid = algSpec.dsaEncoding
      ? crypto.verify(algSpec.alg, data, { key: pubKey, dsaEncoding: algSpec.dsaEncoding }, sig)
      : crypto.verify(algSpec.alg, data, pubKey, sig);
    if (!valid) {
      throw new Error('Ungültige OIDC ID-Token Signatur.');
    }
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp <= nowSec - 60) {
    throw new Error('OIDC ID-Token ist abgelaufen.');
  }
  if (discovery.issuer && payload.iss) {
    const normExp = discovery.issuer.replace(/\/+$/, '');
    const normGot = payload.iss.replace(/\/+$/, '');
    if (normExp !== normGot) {
      throw new Error('OIDC Issuer stimmt nicht überein.');
    }
  }
  if (payload.aud) {
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(expectedClientId)) {
      throw new Error('OIDC Token Audience (aud) stimmt nicht mit der Client-ID überein.');
    }
  }

  return {
    sub: payload.sub,
    email: payload.email?.trim().toLowerCase(),
    name: payload.name || payload.preferred_username,
    picture: payload.picture,
  };
}

function getAuthTokenFromRequest(req: express.Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookieHeader = req.headers.cookie;
  if (cookieHeader) {
    for (const part of cookieHeader.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      if (k === 'wg_session') {
        return decodeURIComponent(rest.join('='));
      }
    }
  }
  return null;
}

function getApiKeyFromRequest(req: express.Request): string | null {
  const xApiKey = req.headers['x-api-key'];
  if (typeof xApiKey === 'string' && xApiKey.trim()) {
    return xApiKey.trim();
  }
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer.startsWith('wgk_')) {
      return bearer;
    }
  }
  return null;
}

function setSessionCookie(res: express.Response, token: string): void {
  res.cookie('wg_session', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  });
}

async function startServer() {
  const app = express();
  const httpServer = http.createServer(app);
  app.use(express.json({ limit: '1mb' }));

  // Ensure DB (SQLite default or configured MariaDB) is initialized on startup, auto-start WireGuard, and activate keep-alive watchdog
  await initDatabaseStore();
  bootAndWatchWireGuardService(
    () => loadDb(),
    (iface) => {
      try {
        const db = loadDb();
        appendAuditLog(
          db,
          'system',
          'watchdog@wiregate.local',
          'WG_AUTO_RECOVERED',
          `server/${iface}`,
          `WireGuard-Watchdog hat das inaktive Interface ${iface} automatisch neu gestartet`
        );
        saveDb(db);
      } catch (err) {
        console.warn('Watchdog-Audit-Eintrag konnte nicht gespeichert werden:', err);
      }
    }
  );

  // Auth middleware
  const requireAuth: express.RequestHandler = (req, res, next) => {
    const db = loadDb();
    const token = getAuthTokenFromRequest(req);
    if (!token) {
      res.status(401).json({ error: 'Nicht angemeldet.' });
      return;
    }
    const uid = verifySessionToken(token, db.sessionSecret);
    if (!uid) {
      res.status(401).json({ error: 'Sitzung ungültig oder abgelaufen.' });
      return;
    }
    const user = db.users.find((u) => u.uid === uid);
    if (!user) {
      res.status(401).json({ error: 'Benutzerkonto nicht gefunden.' });
      return;
    }
    const termsBypassPaths = new Set([
      '/api/auth/me',
      '/api/auth/logout',
      '/api/auth/accept-terms',
    ]);
    if (!termsBypassPaths.has(req.path) && isTermsAcceptanceRequired(db, user)) {
      res.status(403).json({
        error: 'Bitte stimme zuerst den AGB zu, um WireGate zu nutzen.',
        code: 'TERMS_REQUIRED',
      });
      return;
    }
    (req as express.Request & { currentUser: StoredUser }).currentUser = user;
    next();
  };

  const requirePermission = (...requiredPermissions: PermissionKey[]): express.RequestHandler => {
    return (req, res, next) => {
      const user = (req as express.Request & { currentUser?: StoredUser }).currentUser;
      if (!user) {
        res.status(401).json({ error: 'Nicht angemeldet.' });
        return;
      }
      if (user.status !== 'active') {
        res.status(403).json({ error: 'Dieses Benutzerkonto ist gesperrt.' });
        return;
      }
      const db = loadDb();
      const allowed = requiredPermissions.some((perm) => userHasPermission(db, user, perm));
      if (!allowed) {
        res.status(403).json({ error: 'Fehlende Berechtigung für diese Aktion.' });
        return;
      }
      next();
    };
  };

  // Programmatic REST API key middleware (/api/v1/*)
  const requireApiKey: express.RequestHandler = (req, res, next) => {
    const rawKey = getApiKeyFromRequest(req);
    if (!rawKey || !rawKey.startsWith('wgk_')) {
      res.status(401).json({
        error:
          'Gültiger API-Schlüssel erforderlich (Header: "Authorization: Bearer wgk_..." oder "X-API-Key: wgk_...").',
      });
      return;
    }

    const db = loadDb();
    let matched: StoredApiToken | null = null;
    for (const candidate of db.apiTokens) {
      if (verifyApiTokenHash(rawKey, candidate.tokenHash)) {
        matched = candidate;
      }
    }

    if (!matched) {
      res.status(401).json({ error: 'Ungültiger API-Schlüssel.' });
      return;
    }

    if (matched.expiresAt && new Date(matched.expiresAt).getTime() <= Date.now()) {
      res.status(401).json({ error: 'Dieser API-Schlüssel ist abgelaufen.' });
      return;
    }

    const user = db.users.find((u) => u.uid === matched.userId);
    if (!user) {
      res.status(401).json({ error: 'Zugehöriges Benutzerkonto nicht gefunden.' });
      return;
    }

    if (user.status !== 'active') {
      res.status(403).json({ error: 'Dieses Benutzerkonto ist gesperrt.' });
      return;
    }

    if (isTermsAcceptanceRequired(db, user)) {
      res.status(403).json({
        error: 'Bitte stimme zuerst den AGB in der Web-Oberfläche zu.',
        code: 'TERMS_REQUIRED',
      });
      return;
    }

    if (!canUserUseApi(db, user)) {
      res.status(403).json({
        error:
          'Deine Benutzergruppe hat keine Berechtigung für den REST-API-Zugriff (api.use). Ein Administrator kann dies in der Gruppenverwaltung aktivieren.',
      });
      return;
    }

    const nowMs = Date.now();
    const lastUsedMs = matched.lastUsedAt ? new Date(matched.lastUsedAt).getTime() : 0;
    if (!lastUsedMs || nowMs - lastUsedMs >= 60_000) {
      matched.lastUsedAt = new Date(nowMs).toISOString();
      saveDb(db);
    }

    (req as express.Request & { currentUser: StoredUser; apiToken?: StoredApiToken }).currentUser =
      user;
    (req as express.Request & { currentUser: StoredUser; apiToken?: StoredApiToken }).apiToken =
      matched;
    next();
  };

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'wiregate-control-plane' });
  });

  // Public Custom Locale Loader: loads drop-in JSON language packs from <WIREGATE_DATA_DIR>/locales/*.json
  app.get('/api/locales', (_req, res) => {
    const dataDir = process.env.WIREGATE_DATA_DIR
      ? path.resolve(process.env.WIREGATE_DATA_DIR)
      : path.resolve(APP_ROOT, 'data');
    const localesDir = path.join(dataDir, 'locales');
    const locales: Array<{ code: string; content: Record<string, unknown> }> = [];

    try {
      if (fs.existsSync(localesDir) && fs.statSync(localesDir).isDirectory()) {
        const entries = fs.readdirSync(localesDir);
        for (const filename of entries) {
          if (!filename.toLowerCase().endsWith('.json')) continue;
          const code = filename.slice(0, -5).trim().toLowerCase();
          if (!/^[a-z]{2,8}(-[a-z0-9]{2,8})?$/.test(code)) continue;
          const fullPath = path.join(localesDir, filename);
          const stat = fs.statSync(fullPath);
          if (!stat.isFile() || stat.size > 262144) continue;
          try {
            const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf-8')) as unknown;
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              locales.push({ code, content: parsed as Record<string, unknown> });
            }
          } catch {
            // Skip malformed JSON locale files without breaking the app
          }
        }
      }
    } catch {
      // Ignore filesystem errors if locales directory does not exist yet
    }

    res.json({ localesDir, locales });
  });

  // Public Auth Configuration for Login Screen & First-Run Setup Wizard
  app.get('/api/auth/config', (_req, res) => {
    const db = loadDb();
    const adminUser = db.users.find((u) => u.uid === 'usr_default_admin');
    const showDefaultHint = Boolean(adminUser?.mustChangePassword);

    const imprintMode = db.authConfig.imprintMode || 'none';
    const safeImprintUrl =
      imprintMode === 'url' ? sanitizeImprintUrl(db.authConfig.imprintUrl) || '' : '';
    const safeImprintText =
      imprintMode === 'text' ? (db.authConfig.imprintText || '').trim() : '';
    const effectiveImprintMode =
      imprintMode === 'url' && safeImprintUrl
        ? 'url'
        : imprintMode === 'text' && safeImprintText
          ? 'text'
          : 'none';

    const privacyMode = db.authConfig.privacyMode || 'none';
    const safePrivacyUrl =
      privacyMode === 'url' ? sanitizeImprintUrl(db.authConfig.privacyUrl) || '' : '';
    const safePrivacyText =
      privacyMode === 'text' ? (db.authConfig.privacyText || '').trim() : '';
    const effectivePrivacyMode =
      privacyMode === 'url' && safePrivacyUrl
        ? 'url'
        : privacyMode === 'text' && safePrivacyText
          ? 'text'
          : 'none';

    const termsMode = db.authConfig.termsMode || 'none';
    const safeTermsUrl =
      termsMode === 'url' ? sanitizeImprintUrl(db.authConfig.termsUrl) || '' : '';
    const safeTermsText =
      termsMode === 'text' ? (db.authConfig.termsText || '').trim() : '';
    const effectiveTermsMode =
      termsMode === 'url' && safeTermsUrl
        ? 'url'
        : termsMode === 'text' && safeTermsText
          ? 'text'
          : 'none';

    res.json({
      ...db.authConfig,
      imprintMode: effectiveImprintMode,
      imprintUrl: effectiveImprintMode === 'url' ? safeImprintUrl : '',
      imprintText: effectiveImprintMode === 'text' ? safeImprintText : '',
      privacyMode: effectivePrivacyMode,
      privacyUrl: effectivePrivacyMode === 'url' ? safePrivacyUrl : '',
      privacyText: effectivePrivacyMode === 'text' ? safePrivacyText : '',
      termsMode: effectiveTermsMode,
      termsUrl: effectiveTermsMode === 'url' ? safeTermsUrl : '',
      termsText: effectiveTermsMode === 'text' ? safeTermsText : '',
      termsVersion: getCurrentTermsVersion(db.authConfig),
      termsUpdatedAt: db.authConfig.termsUpdatedAt || null,
      needsSetup: isInitialSetupRequired(db),
      showDefaultHint,
    });
  });

  // First-Run Setup Wizard: Preview & Validate an Existing wg.conf before completing setup
  app.post('/api/auth/setup/parse-wg-conf', (req, res) => {
    const db = loadDb();
    if (!isInitialSetupRequired(db)) {
      res.status(409).json({
        error: 'Die Ersteinrichtung wurde bereits abgeschlossen. Import über den Setup-Assistenten ist gesperrt.',
      });
      return;
    }

    const { wgConf, filename, wanInterface, interfaceName } = req.body as {
      wgConf?: string;
      filename?: string;
      wanInterface?: string;
      interfaceName?: string;
    };

    const parsed = parseWgServerConf(wgConf || '', {
      filename,
      wanInterfaceOverride: wanInterface,
      interfaceNameOverride: interfaceName,
      ipv4DelegationPrefix: db.serverSettings.ipv4DelegationPrefix,
      ipv6DelegationPrefix: db.serverSettings.ipv6DelegationPrefix,
      defaultDns: db.serverSettings.dns,
    });

    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }

    res.json({ preview: parsed.data.preview });
  });

  // First-Run Setup Wizard: Creates Initial Administrator Account (only allowed when no admin exists)
  app.post('/api/auth/setup', (req, res) => {
    const db = loadDb();
    if (!isInitialSetupRequired(db)) {
      res.status(409).json({
        error: 'Die Ersteinrichtung wurde bereits abgeschlossen. Bitte melde dich regulär an.',
      });
      return;
    }

    const {
      username,
      displayName,
      email,
      password,
      endpoint,
      listenPort,
      wgConf,
      wgFilename,
      wanInterface,
      interfaceName,
    } = req.body as {
      username?: string;
      displayName?: string;
      email?: string;
      password?: string;
      endpoint?: string;
      listenPort?: number;
      wgConf?: string;
      wgFilename?: string;
      wanInterface?: string;
      interfaceName?: string;
    };

    const cleanUsername = (username || '').trim();
    const cleanDisplayName = (displayName || '').trim().slice(0, 100) || cleanUsername;
    const rawEmail = (email || '').trim().toLowerCase();

    if (cleanUsername.length < 3 || cleanUsername.length > 48 || !/^[a-zA-Z0-9._@-]+$/.test(cleanUsername)) {
      res.status(400).json({
        error:
          'Bitte einen gültigen Admin-Benutzernamen angeben (3–48 Zeichen, nur Buchstaben, Ziffern sowie . _ @ -).',
      });
      return;
    }

    if (rawEmail && !rawEmail.includes('@')) {
      res.status(400).json({ error: 'Bitte eine gültige E-Mail-Adresse eingeben oder das Feld leer lassen.' });
      return;
    }

    const minPwLen = db.authConfig.localMinPasswordLength || 8;
    if (!password || password.length < minPwLen) {
      res.status(400).json({
        error: `Das Admin-Passwort muss mindestens ${minPwLen} Zeichen lang sein.`,
      });
      return;
    }

    const cleanEmail =
      rawEmail ||
      (cleanUsername.includes('@')
        ? cleanUsername.toLowerCase()
        : `${cleanUsername.toLowerCase()}@wiregate.local`);

    if (
      db.users.some(
        (u) =>
          u.username.toLowerCase() === cleanUsername.toLowerCase() ||
          u.email.toLowerCase() === cleanEmail
      )
    ) {
      res.status(409).json({ error: 'Dieser Benutzername oder diese E-Mail existiert bereits.' });
      return;
    }

    // Validate optional wg.conf import BEFORE creating admin or mutating DB
    let parsedImport: ReturnType<typeof parseWgServerConf> | null = null;
    if (typeof wgConf === 'string' && wgConf.trim()) {
      parsedImport = parseWgServerConf(wgConf, {
        filename: wgFilename,
        wanInterfaceOverride: wanInterface,
        interfaceNameOverride: interfaceName,
        ipv4DelegationPrefix: db.serverSettings.ipv4DelegationPrefix,
        ipv6DelegationPrefix: db.serverSettings.ipv6DelegationPrefix,
        defaultDns: db.serverSettings.dns,
      });
      if (!parsedImport.ok) {
        res.status(400).json({ error: parsedImport.error });
        return;
      }
    }

    const now = new Date().toISOString();
    const uid = generateSafeId('usr_admin');
    const { salt, hash } = hashPassword(password);

    const adminUser: StoredUser = {
      uid,
      username: cleanUsername,
      email: cleanEmail,
      displayName: cleanDisplayName,
      role: 'admin',
      groupId: DEFAULT_ADMIN_GROUP_ID,
      status: 'active',
      maxConnections: db.serverSettings.defaultConnectionLimit || 4,
      ssoProvider: 'local',
      passwordHash: hash,
      passwordSalt: salt,
      mustChangePassword: false,
      lastLoginAt: now,
      createdAt: now,
      updatedAt: now,
    };

    db.users.unshift(adminUser);
    db.authConfig.localAuthEnabled = true;
    db.authConfig.updatedBy = uid;
    db.authConfig.updatedAt = now;

    let serverChanged = false;
    let importedPeersCount = 0;

    if (parsedImport && parsedImport.ok) {
      const importedClients = applyParsedWgConfToDb(db, parsedImport.data, adminUser, now);
      importedPeersCount = importedClients.length;
      serverChanged = true;
    }

    if (typeof endpoint === 'string' && endpoint.trim()) {
      db.serverSettings.endpoint = endpoint.trim().slice(0, 253);
      serverChanged = true;
    }
    if (typeof listenPort === 'number' && Number.isFinite(listenPort) && listenPort >= 1 && listenPort <= 65535) {
      db.serverSettings.listenPort = Math.round(listenPort);
      serverChanged = true;
    }
    if (serverChanged) {
      db.serverSettings.updatedBy = uid;
      db.serverSettings.updatedAt = now;
    }

    const importSummary =
      parsedImport && parsedImport.ok
        ? ` | wg.conf importiert (${parsedImport.data.interfaceName}, ${importedPeersCount} Peers, NAT-Regeln für WAN ${parsedImport.data.wanInterface} neu generiert)`
        : '';

    appendAuditLog(
      db,
      uid,
      cleanEmail,
      'INITIAL_SETUP_COMPLETED',
      uid,
      `Ersteinrichtung abgeschlossen: Administrator "${cleanUsername}" angelegt${
        serverChanged ? ` (Endpunkt: ${db.serverSettings.endpoint}:${db.serverSettings.listenPort})` : ''
      }${importSummary}`
    );
    saveDb(db);
    if (serverChanged) {
      void syncWireGuardRuntime(db, { fullRestart: true });
    }

    const token = signSessionToken(uid, db.sessionSecret);
    setSessionCookie(res, token);
    res.status(201).json({
      token,
      user: toPublicUser(db, adminUser),
      serverSettings: db.serverSettings,
      importedPeersCount,
    });
  });

  // Current Authenticated Session
  app.get('/api/auth/me', requireAuth, (req, res) => {
    const db = loadDb();
    const user = (req as express.Request & { currentUser: StoredUser }).currentUser;
    res.json({
      user: toPublicUser(db, user),
      serverSettings: db.serverSettings,
    });
  });

  // Local Login (accepts username or email)
  app.post('/api/auth/local/login', (req, res) => {
    const db = loadDb();
    if (isInitialSetupRequired(db)) {
      res.status(403).json({
        error: 'Bitte lege zuerst über den Einrichtungsassistenten ein Administrator-Konto an.',
      });
      return;
    }
    if (!db.authConfig.localAuthEnabled) {
      res.status(403).json({ error: 'Die lokale Anmeldung ist deaktiviert.' });
      return;
    }

    const { identifier, password } = req.body as {
      identifier?: string;
      password?: string;
    };
    const cleanId = (identifier || '').trim().toLowerCase();
    if (!cleanId || !password) {
      res.status(400).json({ error: 'Bitte Benutzername/E-Mail und Passwort eingeben.' });
      return;
    }

    const user = db.users.find(
      (u) => u.ssoProvider === 'local' && (u.username.toLowerCase() === cleanId || u.email.toLowerCase() === cleanId)
    );
    if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
      res.status(401).json({ error: 'Benutzername/E-Mail oder Passwort ist ungültig.' });
      return;
    }

    if (user.status === 'suspended') {
      res.status(403).json({ error: 'Dieses Benutzerkonto ist gesperrt.' });
      return;
    }

    const now = new Date().toISOString();
    user.lastLoginAt = now;
    user.updatedAt = now;
    appendAuditLog(db, user.uid, user.email, 'LOCAL_LOGIN', user.uid, `Lokale Anmeldung (${user.username})`);
    saveDb(db);

    const token = signSessionToken(user.uid, db.sessionSecret);
    setSessionCookie(res, token);
    res.json({
      token,
      user: toPublicUser(db, user),
      serverSettings: db.serverSettings,
    });
  });

  // Local Self-Registration (only when enabled by Admin)
  app.post('/api/auth/local/register', (req, res) => {
    const db = loadDb();
    if (isInitialSetupRequired(db)) {
      res.status(403).json({ error: 'Bitte schließe zuerst die Ersteinrichtung ab.' });
      return;
    }
    if (!db.authConfig.localAuthEnabled || !db.authConfig.localSelfRegisterEnabled) {
      res.status(403).json({ error: 'Selbstregistrierung ist nicht aktiviert.' });
      return;
    }

    const { displayName, email, password, acceptedTerms } = req.body as {
      displayName?: string;
      email?: string;
      password?: string;
      acceptedTerms?: unknown;
    };
    const cleanEmail = (email || '').trim().toLowerCase();
    const cleanName = (displayName || '').trim().slice(0, 100);

    if (!cleanName || !cleanEmail.includes('@') || !password) {
      res.status(400).json({ error: 'Bitte gültigen Namen, E-Mail und Passwort eingeben.' });
      return;
    }
    if (password.length < db.authConfig.localMinPasswordLength) {
      res.status(400).json({
        error: `Das Passwort muss mindestens ${db.authConfig.localMinPasswordLength} Zeichen lang sein.`,
      });
      return;
    }

    const termsRequired = hasConfiguredTerms(db.authConfig);
    if (termsRequired && acceptedTerms !== true) {
      res.status(400).json({
        error: 'Bitte stimme den AGB zu, um dich zu registrieren.',
      });
      return;
    }

    const exists = db.users.some(
      (u) => u.email.toLowerCase() === cleanEmail || u.username.toLowerCase() === cleanEmail.split('@')[0]
    );
    if (exists) {
      res.status(409).json({ error: 'Für diese E-Mail-Adresse existiert bereits ein Konto.' });
      return;
    }

    const now = new Date().toISOString();
    const uid = generateSafeId('usr');
    const { salt, hash } = hashPassword(password);
    const currentTermsVersion = getCurrentTermsVersion(db.authConfig);
    const newUser: StoredUser = {
      uid,
      username: cleanEmail,
      email: cleanEmail,
      displayName: cleanName,
      role: 'user',
      groupId: DEFAULT_USER_GROUP_ID,
      status: 'active',
      maxConnections: db.serverSettings.defaultConnectionLimit,
      ssoProvider: 'local',
      passwordHash: hash,
      passwordSalt: salt,
      mustChangePassword: false,
      termsAcceptedAt: termsRequired ? now : null,
      termsAcceptedVersion: termsRequired ? currentTermsVersion : null,
      lastLoginAt: now,
      createdAt: now,
      updatedAt: now,
    };

    db.users.unshift(newUser);
    appendAuditLog(
      db,
      uid,
      cleanEmail,
      'LOCAL_REGISTER',
      uid,
      `Lokale Selbstregistrierung (Limit: ${newUser.maxConnections}${
        termsRequired ? `, AGB v${currentTermsVersion} akzeptiert` : ''
      })`
    );
    saveDb(db);

    const token = signSessionToken(uid, db.sessionSecret);
    setSessionCookie(res, token);
    res.json({
      token,
      user: toPublicUser(db, newUser),
      serverSettings: db.serverSettings,
    });
  });

  // Accept Terms of Service (AGB) on first login or after admin requests re-acceptance
  app.post('/api/auth/accept-terms', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dieses Benutzerkonto ist gesperrt.' });
      return;
    }
    const { accepted } = req.body as { accepted?: unknown };
    if (accepted !== true) {
      res.status(400).json({ error: 'Bitte bestätige deine Zustimmung zu den AGB.' });
      return;
    }

    const stored = db.users.find((u) => u.uid === actor.uid);
    if (!stored) {
      res.status(404).json({ error: 'Benutzerkonto nicht gefunden.' });
      return;
    }

    const now = new Date().toISOString();
    const currentTermsVersion = getCurrentTermsVersion(db.authConfig);
    if (isTermsAcceptanceRequired(db, stored)) {
      const hadPreviousConsent = Boolean(stored.termsAcceptedAt);
      stored.termsAcceptedAt = now;
      stored.termsAcceptedVersion = currentTermsVersion;
      stored.updatedAt = now;
      appendAuditLog(
        db,
        stored.uid,
        stored.email,
        'TERMS_ACCEPTED',
        stored.uid,
        hadPreviousConsent
          ? `Aktualisierte AGB (Version ${currentTermsVersion}) erneut akzeptiert`
          : `AGB (Version ${currentTermsVersion}) beim Erstlogin akzeptiert`
      );
      saveDb(db);
    }

    res.json({
      user: toPublicUser(db, stored),
    });
  });

  // Change Own Local Password
  app.post('/api/auth/local/change-password', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { currentPassword, newPassword } = req.body as {
      currentPassword?: string;
      newPassword?: string;
    };

    if (actor.ssoProvider !== 'local') {
      res.status(400).json({ error: 'Nur lokale Konten besitzen ein lokales Passwort.' });
      return;
    }
    if (!currentPassword || !newPassword) {
      res.status(400).json({ error: 'Bitte aktuelles und neues Passwort eingeben.' });
      return;
    }
    if (!verifyPassword(currentPassword, actor.passwordSalt, actor.passwordHash)) {
      res.status(401).json({ error: 'Das aktuelle Passwort ist nicht korrekt.' });
      return;
    }
    if (newPassword.length < db.authConfig.localMinPasswordLength) {
      res.status(400).json({
        error: `Das neue Passwort muss mindestens ${db.authConfig.localMinPasswordLength} Zeichen lang sein.`,
      });
      return;
    }

    const { salt, hash } = hashPassword(newPassword);
    actor.passwordSalt = salt;
    actor.passwordHash = hash;
    actor.mustChangePassword = false;
    actor.updatedAt = new Date().toISOString();
    appendAuditLog(db, actor.uid, actor.email, 'PASSWORD_CHANGED', actor.uid, `Passwort geändert`);
    saveDb(db);

    res.json({ ok: true, user: toPublicUser(db, actor) });
  });

  // OpenID Connect (OIDC) Authorization Code Exchange (Self-Hosted / Open Source)
  app.post('/api/auth/sso/oidc/exchange', async (req, res) => {
    try {
      const db = loadDb();
      if (isInitialSetupRequired(db)) {
        res.status(403).json({
          error: 'Bitte schließe zuerst die Ersteinrichtung über den Einrichtungsassistenten ab.',
        });
        return;
      }
      if (!db.authConfig.ssoEnabled || !db.authConfig.oidcEnabled) {
        res.status(403).json({
          error: 'OIDC SSO ist deaktiviert. Ein Administrator muss SSO zunächst unter „Auth & Audit“ aktivieren.',
        });
        return;
      }

      const { code, state } = req.body as { code?: string; state?: string };
      if (!code || !state) {
        res.status(400).json({ error: 'OIDC Autorisierungscode oder State fehlt.' });
        return;
      }

      cleanupExpiredOidcStates();
      const pending = pendingOidcStates.get(state);
      if (!pending || pending.expiresAt <= Date.now()) {
        res.status(400).json({ error: 'OIDC-Anmeldesitzung ist ungültig oder abgelaufen. Bitte erneut anmelden.' });
        return;
      }
      pendingOidcStates.delete(state);

      const issuerUrl = db.authConfig.ssoIssuerUrl.trim();
      const clientId = db.authConfig.ssoClientId.trim();
      const clientSecret = db.serverSecrets.ssoClientSecret.trim();
      if (!issuerUrl || !clientId) {
        res.status(400).json({ error: 'OIDC Issuer-URL und Client-ID sind nicht konfiguriert.' });
        return;
      }

      const discovery = await fetchOidcDiscovery(issuerUrl);
      const tokenEndpoint =
        discovery.token_endpoint || `${issuerUrl.replace(/\/+$/, '')}/protocol/openid-connect/token`;

      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: pending.redirectUri,
        client_id: clientId,
        code_verifier: pending.codeVerifier,
      });
      if (clientSecret) {
        form.set('client_secret', clientSecret);
      }

      const tokenRes = await fetch(tokenEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: form.toString(),
      });

      const tokenJson = (await tokenRes.json().catch(() => ({}))) as {
        id_token?: string;
        access_token?: string;
        error?: string;
        error_description?: string;
      };
      if (!tokenRes.ok) {
        throw new Error(
          tokenJson.error_description || tokenJson.error || `OIDC Token-Austausch fehlgeschlagen (${tokenRes.status}).`
        );
      }

      let sub = '';
      let email = '';
      let displayName = '';
      let picture: string | undefined;

      if (tokenJson.id_token) {
        const verified = await verifyOidcIdToken(tokenJson.id_token, clientId, discovery);
        sub = verified.sub || '';
        email = verified.email || '';
        displayName = verified.name || '';
        picture = verified.picture;
      }

      if ((!email || !sub) && tokenJson.access_token && discovery.userinfo_endpoint) {
        const uiRes = await fetch(discovery.userinfo_endpoint, {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (uiRes.ok) {
          const ui = (await uiRes.json()) as {
            sub?: string;
            email?: string;
            name?: string;
            preferred_username?: string;
            picture?: string;
          };
          sub = sub || ui.sub || '';
          email = email || (ui.email || '').trim().toLowerCase();
          displayName = displayName || ui.name || ui.preferred_username || '';
          picture = picture || ui.picture;
        }
      }

      if (!sub || !email) {
        throw new Error('OIDC-Provider hat kein gültiges Subjekt (sub) oder keine E-Mail-Adresse geliefert.');
      }

      const providerLabel = db.authConfig.ssoProviderName || 'OIDC';
      const oidcUid = `oidc_${crypto.createHash('sha256').update(`${issuerUrl}|${sub}`).digest('hex').slice(0, 24)}`;
      const now = new Date().toISOString();

      let user = db.users.find(
        (u) => u.uid === oidcUid || u.email.toLowerCase() === email
      );

      if (user) {
        if (user.status === 'suspended') {
          res.status(403).json({ error: 'Dieses Benutzerkonto ist gesperrt.' });
          return;
        }
        user.displayName = (displayName || user.displayName).slice(0, 100);
        if (picture) user.photoURL = picture;
        user.lastLoginAt = now;
        user.updatedAt = now;
        appendAuditLog(db, user.uid, user.email, 'SSO_LOGIN', user.uid, `Anmeldung über ${providerLabel}`);
        saveDb(db);
      } else {
        const invite = db.invites.find(
          (i) => i.email.toLowerCase() === email && !i.claimed
        );

        if (!invite && !db.serverSettings.ssoAutoProvision) {
          res.status(403).json({
            error: 'Automatische SSO-Registrierung ist deaktiviert. Bitte wende dich an einen Administrator.',
          });
          return;
        }

        const allowedDomains = db.serverSettings.ssoAllowedDomains
          .split(',')
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean);
        const domain = email.split('@')[1] || '';
        if (!invite && allowedDomains.length > 0 && !allowedDomains.includes(domain)) {
          res.status(403).json({
            error: `Die Domain "@${domain}" ist für SSO nicht freigegeben.`,
          });
          return;
        }

        const requestedGroupId =
          invite?.groupId && db.groups.some((g) => g.id === invite.groupId)
            ? invite.groupId
            : invite?.role === 'admin'
              ? DEFAULT_ADMIN_GROUP_ID
              : DEFAULT_USER_GROUP_ID;
        const resolvedGroup = db.groups.find((g) => g.id === requestedGroupId);
        const role: UserRole =
          requestedGroupId === DEFAULT_ADMIN_GROUP_ID ? 'admin' : 'user';
        const groupLimitLabel =
          !resolvedGroup || resolvedGroup.maxConnections === null
            ? 'unbegrenzt'
            : String(resolvedGroup.maxConnections);

        user = {
          uid: oidcUid,
          username: email,
          email,
          displayName: (displayName || email.split('@')[0]).slice(0, 100),
          photoURL: picture,
          role,
          groupId: requestedGroupId,
          status: 'active',
          maxConnections: resolvedGroup?.maxConnections ?? db.serverSettings.defaultConnectionLimit,
          ssoProvider: 'oidc',
          lastLoginAt: now,
          createdAt: now,
          updatedAt: now,
        };
        db.users.unshift(user);
        if (invite) {
          invite.claimed = true;
          invite.updatedAt = now;
        }
        appendAuditLog(
          db,
          user.uid,
          user.email,
          'SSO_FIRST_LOGIN',
          user.uid,
          `Erstanmeldung über ${providerLabel} (Gruppe: ${resolvedGroup?.name || role}, Gruppen-Limit: ${groupLimitLabel})`
        );
        saveDb(db);
      }

      const token = signSessionToken(user.uid, db.sessionSecret);
      setSessionCookie(res, token);
      res.json({
        token,
        user: toPublicUser(db, user),
        serverSettings: db.serverSettings,
      });
    } catch (err) {
      res.status(401).json({
        error: err instanceof Error ? err.message : 'OIDC SSO Anmeldung fehlgeschlagen.',
      });
    }
  });

  app.post('/api/auth/logout', (_req, res) => {
    res.clearCookie('wg_session', { path: '/', sameSite: 'none', secure: true });
    res.json({ ok: true });
  });

  const enrichClientWithGateway = (db: WireGateDatabase, client: StoredClient) => {
    const effective = resolveEffectiveInternetGateway(db, client);
    return {
      ...client,
      internetGatewayId: client.internetGatewayId || null,
      effectiveInternetGatewayId: effective.gatewayId,
      effectiveInternetGatewayName: effective.gatewayName,
      effectiveInternetGatewaySource: effective.source,
    };
  };

  const canManageGateways = (db: WireGateDatabase, actor: StoredUser): boolean =>
    userHasPermission(db, actor, 'server.manage') ||
    userHasPermission(db, actor, 'firewall.manage');

  const canAssignClientGateway = (db: WireGateDatabase, actor: StoredUser): boolean =>
    userHasPermission(db, actor, 'clients.manage_all') ||
    userHasPermission(db, actor, 'firewall.manage') ||
    userHasPermission(db, actor, 'server.manage');

  // WireGuard Clients API
  app.get('/api/clients', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const canViewAllClients =
      userHasPermission(db, actor, 'clients.manage_all') ||
      userHasPermission(db, actor, 'status.view') ||
      userHasPermission(db, actor, 'firewall.manage') ||
      userHasPermission(db, actor, 'server.manage');
    const scope = req.query.scope === 'all' && canViewAllClients ? 'all' : 'mine';
    const rawClients =
      scope === 'all'
        ? db.clients
        : db.clients.filter((c) => c.ownerId === actor.uid);
    const clients = rawClients.map((c) => enrichClientWithGateway(db, c));
    res.json({ clients });
  });

  const handleCreateClient = (source: 'ui' | 'api'): express.RequestHandler => (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }

    const canManageAll = userHasPermission(db, actor, 'clients.manage_all');
    const canManageOwn = canManageAll || userHasPermission(db, actor, 'clients.manage_own');
    const canRequestSubnets =
      canManageAll || userHasPermission(db, actor, 'subnets.request_own');

    if (!canManageOwn) {
      res.status(403).json({
        error: 'Deine Benutzergruppe hat keine Berechtigung, VPN-Verbindungen anzulegen.',
      });
      return;
    }

    const {
      name,
      targetUid,
      allowedIPs,
      dns,
      persistentKeepalive,
      usePresharedKey,
      notes,
      internetGatewayId,
      ipv4RoutedSubnets,
      assignIpv4Subnet,
      ipv4SubnetPrefixLength,
      ipv6RoutedSubnets,
      assignIpv6Subnet,
      ipv6SubnetPrefixLength,
    } = req.body as {
      name?: string;
      targetUid?: string;
      allowedIPs?: string;
      dns?: string;
      persistentKeepalive?: number;
      usePresharedKey?: boolean;
      notes?: string;
      internetGatewayId?: string | null;
      ipv4RoutedSubnets?: string;
      assignIpv4Subnet?: boolean;
      ipv4SubnetPrefixLength?: number;
      ipv6RoutedSubnets?: string;
      assignIpv6Subnet?: boolean;
      ipv6SubnetPrefixLength?: number;
    };

    const cleanName = (name || '').trim().slice(0, 64);
    if (!cleanName) {
      res.status(400).json({ error: 'Bitte gib einen Verbindungsnamen an.' });
      return;
    }

    const owner =
      canManageAll && targetUid
        ? db.users.find((u) => u.uid === targetUid)
        : actor;

    if (!owner) {
      res.status(404).json({ error: 'Zielbenutzer nicht gefunden.' });
      return;
    }

    const ownerGroup = resolveUserGroup(db, owner);
    const actorGroup = resolveUserGroup(db, actor);

    let resolvedGatewayId: string | null = null;
    if (internetGatewayId !== undefined && internetGatewayId !== null && internetGatewayId !== '') {
      if (canAssignClientGateway(db, actor)) {
        const gwCheck = validateGatewayAssignment(db, internetGatewayId, {
          allowDirectOverride: true,
        });
        if (!gwCheck.valid) {
          res.status(400).json({ error: gwCheck.error });
          return;
        }
        resolvedGatewayId = gwCheck.value;
      } else if (
        owner.uid === actor.uid &&
        userHasPermission(db, actor, 'gateways.select_own')
      ) {
        const trimmedGwId = typeof internetGatewayId === 'string' ? internetGatewayId.trim() : '';
        if (!trimmedGwId || trimmedGwId === GATEWAY_DIRECT_OVERRIDE) {
          res.status(403).json({
            error: 'Du kannst nur ein für deine Gruppe freigegebenes Internet-Gateway auswählen.',
          });
          return;
        }
        const allowedIds = sanitizeAllowedGatewayIds(db, actorGroup.allowedInternetGatewayIds);
        if (!allowedIds.includes(trimmedGwId)) {
          res.status(403).json({
            error: 'Dieses Internet-Gateway ist für deine Benutzergruppe nicht zur Selbstauswahl freigegeben.',
          });
          return;
        }
        const targetGw = (db.internetGateways || []).find((g) => g.id === trimmedGwId);
        if (!targetGw || !targetGw.enabled) {
          res.status(400).json({
            error: 'Das ausgewählte Internet-Gateway ist derzeit deaktiviert oder nicht verfügbar.',
          });
          return;
        }
        resolvedGatewayId = targetGw.id;
      } else {
        res.status(403).json({
          error: 'Du hast keine Berechtigung, ein Internet-Gateway für diesen VPN-Client auszuwählen.',
        });
        return;
      }
    }

    const currentOwnerCount = db.clients.filter((c) => c.ownerId === owner.uid).length;
    if (
      !canManageAll &&
      ownerGroup.maxConnections !== null &&
      currentOwnerCount >= ownerGroup.maxConnections
    ) {
      res.status(403).json({
        error: `Verbindungslimit der Benutzergruppe "${ownerGroup.name}" erreicht (${currentOwnerCount}/${ownerGroup.maxConnections}).`,
      });
      return;
    }

    // --- IPv4 Routed Subnets (Central Delegation Pool or Admin Manual CIDR) ---
    let resolvedIpv4Subnets = '';
    const poolRange = parseIpv4CidrRange(db.serverSettings.ipv4DelegationPrefix || '10.100.0.0/16');
    const poolMinPrefix = Math.max(16, poolRange?.prefix ?? 16);
    const globalMaxIpv4Prefix = db.serverSettings.ipv4DelegationMaxSizePrefix || 24;
    const maxUserPrefix = Math.max(
      poolMinPrefix,
      Math.min(30, actorGroup.maxIpv4SubnetPrefix ?? globalMaxIpv4Prefix)
    );
    const globalMaxIpv6Prefix = db.serverSettings.ipv6DelegationMaxSizePrefix || 64;
    const maxUserIpv6Prefix = Math.max(
      56,
      Math.min(64, actorGroup.maxIpv6SubnetPrefix ?? globalMaxIpv6Prefix)
    );

    if (canManageAll) {
      const parsedIpv4 = parseIpv4SubnetList(ipv4RoutedSubnets || '');
      if (parsedIpv4.length > 0) {
        const canonicalized: string[] = [];
        for (const cidr of parsedIpv4) {
          const check = validateIpv4ClientSubnetCidr(cidr, 8, 32);
          if (!check.valid || !check.canonical) {
            res.status(400).json({ error: check.error || `Ungültiges IPv4-Subnetz "${cidr}".` });
            return;
          }
          canonicalized.push(check.canonical);
        }
        const overlapErr = findIpv4SubnetOverlap(
          canonicalized,
          db.clients,
          db.serverSettings.ipv4Cidr
        );
        if (overlapErr) {
          res.status(409).json({ error: overlapErr });
          return;
        }
        resolvedIpv4Subnets = canonicalized.join(', ');
      } else if (assignIpv4Subnet) {
        const reqPrefix =
          ipv4SubnetPrefixLength !== undefined ? Number(ipv4SubnetPrefixLength) : maxUserPrefix;
        if (!Number.isInteger(reqPrefix) || reqPrefix < poolMinPrefix || reqPrefix > 30) {
          res.status(400).json({
            error: `IPv4-Subnetzgröße muss zwischen /${poolMinPrefix} und /30 liegen.`,
          });
          return;
        }
        const allocated = allocateNextIpv4Subnet(
          db.serverSettings.ipv4DelegationPrefix,
          db.clients,
          reqPrefix,
          [db.serverSettings.ipv4Cidr]
        );
        if (!allocated) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv4-Pool ${db.serverSettings.ipv4DelegationPrefix} verfügbar.`,
          });
          return;
        }
        resolvedIpv4Subnets = allocated;
      }
    } else {
      if (Boolean(ipv4RoutedSubnets?.trim())) {
        res.status(403).json({
          error:
            'Manuelle IPv4-Subnetze können nur von Administratoren eingegeben werden. Nutze die automatische Subnetz-Zuteilung.',
        });
        return;
      }
      if (assignIpv4Subnet) {
        if (!canRequestSubnets) {
          res.status(403).json({
            error:
              'Dein Benutzerkonto hat keine Berechtigung, IPv4-Subnetze anzufordern. Ein Administrator kann dies unter „Benutzer & Gruppen“ freischalten.',
          });
          return;
        }
        const reqPrefix =
          ipv4SubnetPrefixLength !== undefined ? Number(ipv4SubnetPrefixLength) : maxUserPrefix;
        if (!Number.isInteger(reqPrefix) || reqPrefix < maxUserPrefix || reqPrefix > 30) {
          res.status(400).json({
            error: `Erlaubte IPv4-Subnetzgröße liegt zwischen /${maxUserPrefix} und /30.`,
          });
          return;
        }
        const allocated = allocateNextIpv4Subnet(
          db.serverSettings.ipv4DelegationPrefix,
          db.clients,
          reqPrefix,
          [db.serverSettings.ipv4Cidr]
        );
        if (!allocated) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv4-Pool ${db.serverSettings.ipv4DelegationPrefix} verfügbar.`,
          });
          return;
        }
        resolvedIpv4Subnets = allocated;
      }
    }

    // --- IPv6 Routed Subnets (Admin manual/auto or Permitted User auto-allocation) ---
    let resolvedSubnets = '';
    if (canManageAll) {
      const parsed = parseIpv6SubnetList(ipv6RoutedSubnets || '');
      if (parsed.length > 0) {
        const canonicalized: string[] = [];
        for (const cidr of parsed) {
          const check = validateIpv6ClientSubnetCidr(cidr);
          if (!check.valid || !check.canonical) {
            res.status(400).json({
              error:
                check.error ||
                `Ungültiges IPv6 ULA-Subnetz "${cidr}". Erlaubt sind /56 bis /64 mit fd...-Präfix.`,
            });
            return;
          }
          canonicalized.push(check.canonical);
        }
        const overlapV6Err = findIpv6SubnetOverlap(
          canonicalized,
          db.clients,
          db.serverSettings.ipv6Cidr
        );
        if (overlapV6Err) {
          res.status(409).json({ error: overlapV6Err });
          return;
        }
        resolvedSubnets = canonicalized.join(', ');
      } else if (assignIpv6Subnet) {
        if (!db.serverSettings.ipv6Enabled) {
          res.status(400).json({ error: 'IPv6 Dual-Stack ist auf dem Server deaktiviert.' });
          return;
        }
        const reqPrefix =
          ipv6SubnetPrefixLength !== undefined ? Number(ipv6SubnetPrefixLength) : 64;
        if (!Number.isInteger(reqPrefix) || reqPrefix < 56 || reqPrefix > 64) {
          res.status(400).json({
            error: 'Subnetz-Präfixlänge muss zwischen /56 und /64 liegen.',
          });
          return;
        }
        const allocatedV6 = allocateNextIpv6Subnet(
          db.serverSettings.ipv6DelegationPrefix,
          db.clients,
          reqPrefix,
          [db.serverSettings.ipv6Cidr]
        );
        if (!allocatedV6) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv6-Pool ${db.serverSettings.ipv6DelegationPrefix} verfügbar.`,
          });
          return;
        }
        resolvedSubnets = allocatedV6;
      }
    } else {
      if (Boolean(ipv6RoutedSubnets?.trim())) {
        res.status(403).json({
          error:
            'Manuelle IPv6-Subnetze können nur von Administratoren eingegeben werden. Nutze die automatische Subnetz-Zuteilung.',
        });
        return;
      }
      if (assignIpv6Subnet) {
        if (!canRequestSubnets) {
          res.status(403).json({
            error:
              'Dein Benutzerkonto hat keine Berechtigung, Subnetze anzufordern. Ein Administrator kann dies unter „Benutzer & Gruppen“ freischalten.',
          });
          return;
        }
        if (!db.serverSettings.ipv6Enabled) {
          res.status(400).json({ error: 'IPv6 Dual-Stack ist auf dem Server deaktiviert.' });
          return;
        }
        const reqPrefix =
          ipv6SubnetPrefixLength !== undefined
            ? Number(ipv6SubnetPrefixLength)
            : Math.max(maxUserIpv6Prefix, 64);
        if (!Number.isInteger(reqPrefix) || reqPrefix < maxUserIpv6Prefix || reqPrefix > 64) {
          res.status(400).json({
            error: `Erlaubte IPv6-Subnetzgröße liegt zwischen /${maxUserIpv6Prefix} und /64.`,
          });
          return;
        }
        const allocatedV6 = allocateNextIpv6Subnet(
          db.serverSettings.ipv6DelegationPrefix,
          db.clients,
          reqPrefix,
          [db.serverSettings.ipv6Cidr]
        );
        if (!allocatedV6) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv6-Pool ${db.serverSettings.ipv6DelegationPrefix} verfügbar.`,
          });
          return;
        }
        resolvedSubnets = allocatedV6;
      }
    }

    let hostOffset: number;
    if (db.ipPool.releasedOffsets.length > 0) {
      db.ipPool.releasedOffsets.sort((a, b) => a - b);
      hostOffset = db.ipPool.releasedOffsets.shift()!;
    } else {
      if (db.ipPool.nextHostOffset >= 254) {
        res.status(409).json({ error: 'Keine freien IPv4-Adressen im Subnetz verfügbar.' });
        return;
      }
      hostOffset = db.ipPool.nextHostOffset;
      db.ipPool.nextHostOffset += 1;
    }

    const now = new Date().toISOString();
    db.ipPool.updatedAt = now;

    const keypair = generateKeypair();
    const psk = usePresharedKey ? generatePresharedKey() : '';
    const ipv4Address = computeClientIpv4(db.serverSettings.ipv4Cidr, hostOffset);
    const ipv6Address = db.serverSettings.ipv6Enabled
      ? computeClientIpv6(db.serverSettings.ipv6Cidr, hostOffset)
      : '';

    const client = {
      id: generateSafeId('wg'),
      ownerId: owner.uid,
      ownerEmail: owner.email,
      ownerName: owner.displayName,
      name: cleanName,
      enabled: true,
      hostOffset,
      ipv4Address,
      ipv4RoutedSubnets: resolvedIpv4Subnets,
      ipv6Address,
      ipv6RoutedSubnets: resolvedSubnets,
      publicKey: keypair.publicKey,
      privateKey: keypair.privateKey,
      presharedKey: psk,
      allowedIPs:
        (typeof allowedIPs === 'string' ? allowedIPs : '').trim().slice(0, 200) ||
        db.serverSettings.defaultAllowedIPs,
      dns: (typeof dns === 'string' ? dns : db.serverSettings.dns).trim().slice(0, 120),
      persistentKeepalive: Math.max(
        0,
        Math.min(
          300,
          Math.round(
            Number.isFinite(Number(persistentKeepalive))
              ? Number(persistentKeepalive)
              : db.serverSettings.persistentKeepalive
          )
        )
      ),
      notes: (typeof notes === 'string' ? notes : '').trim().slice(0, 240),
      internetGatewayId: resolvedGatewayId,
      transferRx: 0,
      transferTx: 0,
      createdAt: now,
      updatedAt: now,
    };

    const subnetAuditParts: string[] = [];
    if (resolvedIpv4Subnets) subnetAuditParts.push(`IPv4: ${resolvedIpv4Subnets}`);
    if (resolvedSubnets) subnetAuditParts.push(`IPv6: ${resolvedSubnets}`);

    db.clients.unshift(client);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'CLIENT_CREATED',
      client.id,
      `${source === 'api' ? '[API] ' : ''}Client "${client.name}" (${ipv4Address}${
        ipv6Address ? `, ${ipv6Address}` : ''
      }${
        subnetAuditParts.length > 0 ? `, Subnetz: ${subnetAuditParts.join(' ; ')}` : ''
      }) für ${owner.email} erstellt`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);

    const enrichedClient = enrichClientWithGateway(db, client);
    if (source === 'api') {
      res.status(201).json({
        client: enrichedClient,
        config: renderClientWireGuardConfig(client, db.serverSettings),
      });
      return;
    }
    res.status(201).json({ client: enrichedClient });
  };

  app.post('/api/clients', requireAuth, handleCreateClient('ui'));

  const handleUpdateClient = (source: 'ui' | 'api'): express.RequestHandler => (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }
    const client = db.clients.find((c) => c.id === req.params.id);
    if (!client) {
      res.status(404).json({ error: 'Client nicht gefunden.' });
      return;
    }
    const canManageAll = userHasPermission(db, actor, 'clients.manage_all');
    const canManageOwn = canManageAll || userHasPermission(db, actor, 'clients.manage_own');
    const canSelectOwnGateway = userHasPermission(db, actor, 'gateways.select_own');
    const canRequestSubnets =
      canManageAll || userHasPermission(db, actor, 'subnets.request_own');

    const gatewayOnlyMode = client.ownerId === actor.uid && !canManageOwn && canSelectOwnGateway;
    if (client.ownerId === actor.uid) {
      if (!canManageOwn && !canSelectOwnGateway) {
        res.status(403).json({ error: 'Keine Berechtigung zum Bearbeiten eigener Clients.' });
        return;
      }
    } else if (!canManageAll) {
      res.status(403).json({ error: 'Keine Berechtigung für diesen Client.' });
      return;
    }

    const {
      name,
      enabled,
      ownerId,
      targetUid,
      allowedIPs,
      dns,
      persistentKeepalive,
      notes,
      internetGatewayId,
      regenerateKeys,
      ipv4RoutedSubnets,
      assignIpv4Subnet,
      ipv4SubnetPrefixLength,
      clearIpv4Subnets,
      ipv6RoutedSubnets,
      assignIpv6Subnet,
      ipv6SubnetPrefixLength,
      clearIpv6Subnets,
    } = req.body as {
      name?: string;
      enabled?: boolean;
      ownerId?: string;
      targetUid?: string;
      allowedIPs?: string;
      dns?: string;
      persistentKeepalive?: number;
      notes?: string;
      internetGatewayId?: string | null;
      regenerateKeys?: boolean;
      ipv4RoutedSubnets?: string;
      assignIpv4Subnet?: boolean;
      ipv4SubnetPrefixLength?: number;
      clearIpv4Subnets?: boolean;
      ipv6RoutedSubnets?: string;
      assignIpv6Subnet?: boolean;
      ipv6SubnetPrefixLength?: number;
      clearIpv6Subnets?: boolean;
    };

    if (gatewayOnlyMode) {
      const hasOtherFields =
        name !== undefined ||
        enabled !== undefined ||
        ownerId !== undefined ||
        targetUid !== undefined ||
        allowedIPs !== undefined ||
        dns !== undefined ||
        persistentKeepalive !== undefined ||
        notes !== undefined ||
        regenerateKeys !== undefined ||
        ipv4RoutedSubnets !== undefined ||
        assignIpv4Subnet !== undefined ||
        ipv4SubnetPrefixLength !== undefined ||
        clearIpv4Subnets !== undefined ||
        ipv6RoutedSubnets !== undefined ||
        assignIpv6Subnet !== undefined ||
        ipv6SubnetPrefixLength !== undefined ||
        clearIpv6Subnets !== undefined;
      if (hasOtherFields || internetGatewayId === undefined) {
        res.status(403).json({
          error: 'Du darfst für diesen Client ausschließlich das Internet-Gateway auswählen.',
        });
        return;
      }
    }

    let nextClientGatewayId: string | null | undefined = undefined;
    if (internetGatewayId !== undefined) {
      const normalizedIncoming =
        internetGatewayId === null || internetGatewayId === '' ? null : String(internetGatewayId).trim();
      const currentVal = client.internetGatewayId || null;
      if (normalizedIncoming !== currentVal) {
        if (canAssignClientGateway(db, actor)) {
          const gwCheck = validateGatewayAssignment(db, normalizedIncoming, {
            allowDirectOverride: true,
          });
          if (!gwCheck.valid) {
            res.status(400).json({ error: gwCheck.error });
            return;
          }
          nextClientGatewayId = gwCheck.value;
        } else if (
          client.ownerId === actor.uid &&
          userHasPermission(db, actor, 'gateways.select_own')
        ) {
          if (normalizedIncoming === null) {
            nextClientGatewayId = null;
          } else if (normalizedIncoming === GATEWAY_DIRECT_OVERRIDE) {
            res.status(403).json({
              error: 'Direkt-Überschreibung ist nur Administratoren vorbehalten.',
            });
            return;
          } else {
            const actorSelfGroup = resolveUserGroup(db, actor);
            const allowedIds = sanitizeAllowedGatewayIds(db, actorSelfGroup.allowedInternetGatewayIds);
            if (!allowedIds.includes(normalizedIncoming)) {
              res.status(403).json({
                error:
                  'Dieses Internet-Gateway ist für deine Benutzergruppe nicht zur Selbstauswahl freigegeben.',
              });
              return;
            }
            const targetGw = (db.internetGateways || []).find((g) => g.id === normalizedIncoming);
            if (!targetGw || !targetGw.enabled) {
              res.status(400).json({
                error: 'Das ausgewählte Internet-Gateway ist derzeit deaktiviert oder nicht verfügbar.',
              });
              return;
            }
            nextClientGatewayId = targetGw.id;
          }
        } else {
          res.status(403).json({
            error: 'Du hast keine Berechtigung, das Internet-Gateway dieses Clients zu ändern.',
          });
          return;
        }
      }
    }

    const requestedOwnerId =
      typeof ownerId === 'string' && ownerId.trim()
        ? ownerId.trim()
        : typeof targetUid === 'string' && targetUid.trim()
          ? targetUid.trim()
          : undefined;

    let ownerTransfer: { fromEmail: string; toEmail: string; targetOwner: StoredUser } | null =
      null;
    if (requestedOwnerId !== undefined && requestedOwnerId !== client.ownerId) {
      if (!canManageAll) {
        res.status(403).json({
          error: 'Nur Administratoren dürfen VPN-Verbindungen einem anderen Benutzer zuweisen.',
        });
        return;
      }
      const targetOwner = db.users.find((u) => u.uid === requestedOwnerId);
      if (!targetOwner) {
        res.status(404).json({ error: 'Zielbenutzer nicht gefunden.' });
        return;
      }
      if (targetOwner.status !== 'active') {
        res.status(400).json({
          error: 'Eine VPN-Verbindung kann keinem gesperrten Benutzer zugeteilt werden.',
        });
        return;
      }
      ownerTransfer = {
        fromEmail: client.ownerEmail,
        toEmail: targetOwner.email,
        targetOwner,
      };
    }

    const actorGroup = resolveUserGroup(db, actor);
    const otherClients = db.clients.filter((c) => c.id !== client.id);
    const poolRange = parseIpv4CidrRange(db.serverSettings.ipv4DelegationPrefix || '10.100.0.0/16');
    const poolMinPrefix = Math.max(16, poolRange?.prefix ?? 16);
    const globalMaxIpv4Prefix = db.serverSettings.ipv4DelegationMaxSizePrefix || 24;
    const maxUserPrefix = Math.max(
      poolMinPrefix,
      Math.min(30, actorGroup.maxIpv4SubnetPrefix ?? globalMaxIpv4Prefix)
    );
    const globalMaxIpv6Prefix = db.serverSettings.ipv6DelegationMaxSizePrefix || 64;
    const maxUserIpv6Prefix = Math.max(
      56,
      Math.min(64, actorGroup.maxIpv6SubnetPrefix ?? globalMaxIpv6Prefix)
    );

    // Handle IPv4 routed subnets update
    if (clearIpv4Subnets) {
      client.ipv4RoutedSubnets = '';
    } else if (canManageAll) {
      if (typeof ipv4RoutedSubnets === 'string') {
        const parsedIpv4 = parseIpv4SubnetList(ipv4RoutedSubnets);
        const canonicalized: string[] = [];
        for (const cidr of parsedIpv4) {
          const check = validateIpv4ClientSubnetCidr(cidr, 8, 32);
          if (!check.valid || !check.canonical) {
            res.status(400).json({ error: check.error || `Ungültiges IPv4-Subnetz "${cidr}".` });
            return;
          }
          canonicalized.push(check.canonical);
        }
        const overlapErr = findIpv4SubnetOverlap(
          canonicalized,
          otherClients,
          db.serverSettings.ipv4Cidr
        );
        if (overlapErr) {
          res.status(409).json({ error: overlapErr });
          return;
        }
        client.ipv4RoutedSubnets = canonicalized.join(', ');
      } else if (assignIpv4Subnet) {
        const reqPrefix =
          ipv4SubnetPrefixLength !== undefined ? Number(ipv4SubnetPrefixLength) : maxUserPrefix;
        if (!Number.isInteger(reqPrefix) || reqPrefix < poolMinPrefix || reqPrefix > 30) {
          res.status(400).json({
            error: `IPv4-Subnetzgröße muss zwischen /${poolMinPrefix} und /30 liegen.`,
          });
          return;
        }
        const allocated = allocateNextIpv4Subnet(
          db.serverSettings.ipv4DelegationPrefix,
          otherClients,
          reqPrefix,
          [db.serverSettings.ipv4Cidr]
        );
        if (!allocated) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv4-Pool ${db.serverSettings.ipv4DelegationPrefix} verfügbar.`,
          });
          return;
        }
        client.ipv4RoutedSubnets = allocated;
      }
    } else {
      if (typeof ipv4RoutedSubnets === 'string') {
        const normalized = parseIpv4SubnetList(ipv4RoutedSubnets).join(', ');
        if (normalized !== (client.ipv4RoutedSubnets || '')) {
          res.status(403).json({
            error: 'Manuelle IPv4-Subnetze dürfen nur von Administratoren bearbeitet werden.',
          });
          return;
        }
      }
      if (assignIpv4Subnet) {
        if (!canRequestSubnets) {
          res.status(403).json({
            error:
              'Dein Benutzerkonto hat keine Berechtigung, IPv4-Subnetze anzufordern.',
          });
          return;
        }
        const reqPrefix =
          ipv4SubnetPrefixLength !== undefined ? Number(ipv4SubnetPrefixLength) : maxUserPrefix;
        if (!Number.isInteger(reqPrefix) || reqPrefix < maxUserPrefix || reqPrefix > 30) {
          res.status(400).json({
            error: `Erlaubte IPv4-Subnetzgröße liegt zwischen /${maxUserPrefix} und /30.`,
          });
          return;
        }
        const allocated = allocateNextIpv4Subnet(
          db.serverSettings.ipv4DelegationPrefix,
          otherClients,
          reqPrefix,
          [db.serverSettings.ipv4Cidr]
        );
        if (!allocated) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv4-Pool ${db.serverSettings.ipv4DelegationPrefix} verfügbar.`,
          });
          return;
        }
        client.ipv4RoutedSubnets = allocated;
      }
    }

    // Handle IPv6 routed subnets update
    if (clearIpv6Subnets) {
      client.ipv6RoutedSubnets = '';
    } else if (canManageAll) {
      if (typeof ipv6RoutedSubnets === 'string') {
        const normalized = parseIpv6SubnetList(ipv6RoutedSubnets);
        const canonicalized: string[] = [];
        for (const cidr of normalized) {
          const check = validateIpv6ClientSubnetCidr(cidr);
          if (!check.valid || !check.canonical) {
            res.status(400).json({
              error:
                check.error ||
                `Ungültiges IPv6 ULA-Subnetz "${cidr}". Erlaubt sind /56 bis /64 mit fd...-Präfix.`,
            });
            return;
          }
          canonicalized.push(check.canonical);
        }
        const overlapV6Err = findIpv6SubnetOverlap(
          canonicalized,
          otherClients,
          db.serverSettings.ipv6Cidr
        );
        if (overlapV6Err) {
          res.status(409).json({ error: overlapV6Err });
          return;
        }
        client.ipv6RoutedSubnets = canonicalized.join(', ');
      } else if (assignIpv6Subnet) {
        if (!db.serverSettings.ipv6Enabled) {
          res.status(400).json({ error: 'IPv6 Dual-Stack ist auf dem Server deaktiviert.' });
          return;
        }
        const reqPrefix =
          ipv6SubnetPrefixLength !== undefined ? Number(ipv6SubnetPrefixLength) : 64;
        if (!Number.isInteger(reqPrefix) || reqPrefix < 56 || reqPrefix > 64) {
          res.status(400).json({
            error: 'IPv6-Subnetz-Präfixlänge muss zwischen /56 und /64 liegen.',
          });
          return;
        }
        const allocatedV6 = allocateNextIpv6Subnet(
          db.serverSettings.ipv6DelegationPrefix,
          otherClients,
          reqPrefix,
          [db.serverSettings.ipv6Cidr]
        );
        if (!allocatedV6) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv6-Pool ${db.serverSettings.ipv6DelegationPrefix} verfügbar.`,
          });
          return;
        }
        client.ipv6RoutedSubnets = allocatedV6;
      }
    } else {
      if (typeof ipv6RoutedSubnets === 'string') {
        const normalized = parseIpv6SubnetList(ipv6RoutedSubnets);
        const nextSubnets = normalized.join(', ');
        if (nextSubnets !== (client.ipv6RoutedSubnets || '')) {
          res.status(403).json({
            error: 'Manuelle IPv6-Subnetze dürfen nur von Administratoren bearbeitet werden.',
          });
          return;
        }
      }
      if (assignIpv6Subnet) {
        if (!canRequestSubnets) {
          res.status(403).json({
            error: 'Dein Benutzerkonto hat keine Berechtigung, IPv6-Subnetze anzufordern.',
          });
          return;
        }
        if (!db.serverSettings.ipv6Enabled) {
          res.status(400).json({ error: 'IPv6 Dual-Stack ist auf dem Server deaktiviert.' });
          return;
        }
        const reqPrefix =
          ipv6SubnetPrefixLength !== undefined
            ? Number(ipv6SubnetPrefixLength)
            : Math.max(maxUserIpv6Prefix, 64);
        if (!Number.isInteger(reqPrefix) || reqPrefix < maxUserIpv6Prefix || reqPrefix > 64) {
          res.status(400).json({
            error: `Erlaubte IPv6-Subnetzgröße liegt zwischen /${maxUserIpv6Prefix} und /64.`,
          });
          return;
        }
        const allocatedV6 = allocateNextIpv6Subnet(
          db.serverSettings.ipv6DelegationPrefix,
          otherClients,
          reqPrefix,
          [db.serverSettings.ipv6Cidr]
        );
        if (!allocatedV6) {
          res.status(409).json({
            error: `Kein freies /${reqPrefix}-Subnetz im IPv6-Pool ${db.serverSettings.ipv6DelegationPrefix} verfügbar.`,
          });
          return;
        }
        client.ipv6RoutedSubnets = allocatedV6;
      }
    }

    if (ownerTransfer) {
      client.ownerId = ownerTransfer.targetOwner.uid;
      client.ownerEmail = ownerTransfer.targetOwner.email;
      client.ownerName = ownerTransfer.targetOwner.displayName;
    }

    if (typeof enabled === 'boolean') client.enabled = enabled;
    if (typeof name === 'string' && name.trim()) client.name = name.trim().slice(0, 64);
    if (typeof allowedIPs === 'string' && allowedIPs.trim()) {
      client.allowedIPs = allowedIPs.trim().slice(0, 200);
    }
    if (typeof dns === 'string') client.dns = dns.trim().slice(0, 120);
    if (typeof persistentKeepalive === 'number') {
      client.persistentKeepalive = Math.max(0, Math.min(300, Math.round(persistentKeepalive)));
    }
    if (typeof notes === 'string') client.notes = notes.trim().slice(0, 240);
    if (nextClientGatewayId !== undefined) client.internetGatewayId = nextClientGatewayId;

    if (regenerateKeys) {
      const next = generateKeypair();
      client.publicKey = next.publicKey;
      client.privateKey = next.privateKey;
    }

    const subnetNotes: string[] = [];
    if (client.ipv4RoutedSubnets) subnetNotes.push(`IPv4: ${client.ipv4RoutedSubnets}`);
    if (client.ipv6RoutedSubnets) subnetNotes.push(`IPv6: ${client.ipv6RoutedSubnets}`);

    const auditAction = regenerateKeys
      ? 'CLIENT_KEYS_ROTATED'
      : ownerTransfer &&
          name === undefined &&
          enabled === undefined &&
          ipv4RoutedSubnets === undefined &&
          assignIpv4Subnet === undefined &&
          clearIpv4Subnets === undefined &&
          ipv6RoutedSubnets === undefined &&
          assignIpv6Subnet === undefined &&
          clearIpv6Subnets === undefined
        ? 'CLIENT_REASSIGNED'
        : typeof enabled === 'boolean' &&
            !ownerTransfer &&
            name === undefined &&
            ipv4RoutedSubnets === undefined &&
            assignIpv4Subnet === undefined &&
            clearIpv4Subnets === undefined &&
            ipv6RoutedSubnets === undefined &&
            assignIpv6Subnet === undefined &&
            clearIpv6Subnets === undefined
          ? enabled
            ? 'CLIENT_ENABLED'
            : 'CLIENT_DISABLED'
          : 'CLIENT_UPDATED';

    client.updatedAt = new Date().toISOString();
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      auditAction,
      client.id,
      `${source === 'api' ? '[API] ' : ''}Client "${client.name}" (${client.ipv4Address}${
        subnetNotes.length > 0 ? `, Subnetz: ${subnetNotes.join(' ; ')}` : ''
      }${
        ownerTransfer
          ? `, Besitzer: ${ownerTransfer.fromEmail} → ${ownerTransfer.toEmail}`
          : ''
      }) ${ownerTransfer && auditAction === 'CLIENT_REASSIGNED' ? 'neu zugewiesen' : 'aktualisiert'}`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);

    const enrichedClient = enrichClientWithGateway(db, client);
    if (source === 'api') {
      res.json({
        client: enrichedClient,
        config: renderClientWireGuardConfig(client, db.serverSettings),
      });
      return;
    }
    res.json({ client: enrichedClient });
  };

  app.patch('/api/clients/:id', requireAuth, handleUpdateClient('ui'));

  const handleDeleteClient = (source: 'ui' | 'api'): express.RequestHandler => (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }
    const idx = db.clients.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Client nicht gefunden.' });
      return;
    }
    const client = db.clients[idx];
    const canManageAll = userHasPermission(db, actor, 'clients.manage_all');
    const canManageOwn = canManageAll || userHasPermission(db, actor, 'clients.manage_own');
    if (client.ownerId === actor.uid) {
      if (!canManageOwn) {
        res.status(403).json({ error: 'Keine Berechtigung zum Löschen eigener Clients.' });
        return;
      }
    } else if (!canManageAll) {
      res.status(403).json({ error: 'Keine Berechtigung.' });
      return;
    }

    db.clients.splice(idx, 1);
    if (!db.ipPool.releasedOffsets.includes(client.hostOffset)) {
      db.ipPool.releasedOffsets.push(client.hostOffset);
      db.ipPool.updatedAt = new Date().toISOString();
    }
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'CLIENT_DELETED',
      client.id,
      `${source === 'api' ? '[API] ' : ''}Client "${client.name}" (${client.ipv4Address}) gelöscht`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);
    res.json(source === 'api' ? { ok: true, id: client.id } : { ok: true });
  };

  app.delete('/api/clients/:id', requireAuth, handleDeleteClient('ui'));

  // Admin: Custom User Groups & RBAC Permissions
  app.get(
    '/api/admin/groups',
    requireAuth,
    requirePermission('users.manage', 'groups.manage', 'firewall.manage'),
    (_req, res) => {
      const db = loadDb();
      res.json({
        groups: db.groups.map((g) => toPublicGroup(db, g)),
        availablePermissions: ALL_PERMISSIONS,
      });
    }
  );

  app.post('/api/admin/groups', requireAuth, requirePermission('groups.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const {
      name,
      description,
      permissions,
      maxConnections,
      maxIpv4SubnetPrefix,
      maxIpv6SubnetPrefix,
      internetGatewayId,
      allowedInternetGatewayIds,
    } = req.body as {
      name?: string;
      description?: string;
      permissions?: unknown;
      maxConnections?: number | null;
      maxIpv4SubnetPrefix?: number | null;
      maxIpv6SubnetPrefix?: number | null;
      internetGatewayId?: string | null;
      allowedInternetGatewayIds?: unknown;
    };

    const groupGwCheck = validateGatewayAssignment(db, internetGatewayId, {
      allowDirectOverride: false,
    });
    if (!groupGwCheck.valid) {
      res.status(400).json({ error: groupGwCheck.error });
      return;
    }
    if (
      allowedInternetGatewayIds !== undefined &&
      !Array.isArray(allowedInternetGatewayIds)
    ) {
      res.status(400).json({ error: 'Ungültige Liste freigegebener Internet-Gateways.' });
      return;
    }

    const cleanName = (name || '').trim().slice(0, 60);
    const cleanDesc = (description || '').trim().slice(0, 240);
    if (cleanName.length < 2) {
      res.status(400).json({
        error: 'Der Gruppenname muss mindestens 2 Zeichen lang sein.',
      });
      return;
    }
    if (db.groups.some((g) => g.name.toLowerCase() === cleanName.toLowerCase())) {
      res.status(409).json({
        error: `Eine Benutzergruppe mit dem Namen "${cleanName}" existiert bereits.`,
      });
      return;
    }

    const poolRange = parseIpv4CidrRange(db.serverSettings.ipv4DelegationPrefix || '10.100.0.0/16');
    const poolMinPrefix = Math.max(16, poolRange?.prefix ?? 16);
    const globalMaxIpv4Prefix = db.serverSettings.ipv4DelegationMaxSizePrefix || 24;
    const globalMaxIpv6Prefix = db.serverSettings.ipv6DelegationMaxSizePrefix || 64;

    let parsedMaxConnections: number | null = db.serverSettings.defaultConnectionLimit;
    if (maxConnections === null) {
      parsedMaxConnections = null;
    } else if (maxConnections !== undefined) {
      const n = Number(maxConnections);
      if (!Number.isInteger(n) || n < 0 || n > 100) {
        res.status(400).json({
          error: 'Das VPN-Client-Limit muss zwischen 0 und 100 liegen (oder unbegrenzt sein).',
        });
        return;
      }
      parsedMaxConnections = n;
    }

    let parsedMaxV4: number | null = null;
    if (maxIpv4SubnetPrefix !== undefined && maxIpv4SubnetPrefix !== null) {
      const n = Number(maxIpv4SubnetPrefix);
      if (!Number.isInteger(n) || n < poolMinPrefix || n > 30) {
        res.status(400).json({
          error: `Maximale IPv4-Subnetzgröße muss zwischen /${poolMinPrefix} und /30 liegen.`,
        });
        return;
      }
      parsedMaxV4 = n;
    }

    let parsedMaxV6: number | null = null;
    if (maxIpv6SubnetPrefix !== undefined && maxIpv6SubnetPrefix !== null) {
      const n = Number(maxIpv6SubnetPrefix);
      if (!Number.isInteger(n) || n < 56 || n > 64) {
        res.status(400).json({
          error: 'Maximale IPv6-Subnetzgröße muss zwischen /56 und /64 liegen.',
        });
        return;
      }
      parsedMaxV6 = n;
    }

    const sanitizedPerms = sanitizePermissions(permissions);
    const sanitizedAllowedGateways = sanitizedPerms.includes('gateways.select_own')
      ? sanitizeAllowedGatewayIds(db, allowedInternetGatewayIds)
      : [];

    if (!isAdminUser(actor)) {
      const actorPermSet = new Set(getUserPermissions(db, actor));
      const actorGroup = resolveUserGroup(db, actor);
      const disallowed = sanitizedPerms.filter((p) => !actorPermSet.has(p));
      if (disallowed.length > 0) {
        res.status(403).json({
          error:
            'Du kannst keine Berechtigungen vergeben, die deine eigene Gruppe nicht besitzt.',
        });
        return;
      }
      const actorCanAssignAllGateways =
        actorPermSet.has('clients.manage_all') ||
        actorPermSet.has('firewall.manage') ||
        actorPermSet.has('server.manage');
      if (!actorCanAssignAllGateways) {
        const actorAllowedSet = new Set(
          sanitizeAllowedGatewayIds(db, actorGroup.allowedInternetGatewayIds)
        );
        if (sanitizedAllowedGateways.some((gwId) => !actorAllowedSet.has(gwId))) {
          res.status(403).json({
            error:
              'Du kannst nur Internet-Gateways freigeben, die deiner eigenen Gruppe zugeteilt sind.',
          });
          return;
        }
        if (
          groupGwCheck.value &&
          groupGwCheck.value !== actorGroup.internetGatewayId &&
          !actorAllowedSet.has(groupGwCheck.value)
        ) {
          res.status(403).json({
            error:
              'Du kannst kein Standard-Internet-Gateway vergeben, das deiner eigenen Gruppe nicht zugeteilt ist.',
          });
          return;
        }
      }
      if (
        actorGroup.maxConnections !== null &&
        (parsedMaxConnections === null || parsedMaxConnections > actorGroup.maxConnections)
      ) {
        res.status(403).json({
          error:
            'Du kannst kein höheres VPN-Client-Limit vergeben als deine eigene Gruppe besitzt.',
        });
        return;
      }
      if (!actorPermSet.has('clients.manage_all')) {
        const actorEffV4 = Math.max(
          poolMinPrefix,
          Math.min(30, actorGroup.maxIpv4SubnetPrefix ?? globalMaxIpv4Prefix)
        );
        const targetEffV4 = Math.max(
          poolMinPrefix,
          Math.min(30, parsedMaxV4 ?? globalMaxIpv4Prefix)
        );
        if (targetEffV4 < actorEffV4) {
          res.status(403).json({
            error:
              'Du kannst keine größeren IPv4-Subnetze vergeben als deine eigene Gruppe erlaubt.',
          });
          return;
        }
        const actorEffV6 = Math.max(
          56,
          Math.min(64, actorGroup.maxIpv6SubnetPrefix ?? globalMaxIpv6Prefix)
        );
        const targetEffV6 = Math.max(
          56,
          Math.min(64, parsedMaxV6 ?? globalMaxIpv6Prefix)
        );
        if (targetEffV6 < actorEffV6) {
          res.status(403).json({
            error:
              'Du kannst keine größeren IPv6-Subnetze vergeben als deine eigene Gruppe erlaubt.',
          });
          return;
        }
      }
    }

    const now = new Date().toISOString();
    const newGroup: StoredUserGroup = {
      id: generateSafeId('grp'),
      name: cleanName,
      description: cleanDesc,
      isSystem: false,
      isReadOnly: false,
      permissions: sanitizedPerms,
      maxConnections: parsedMaxConnections,
      maxIpv4SubnetPrefix: parsedMaxV4,
      maxIpv6SubnetPrefix: parsedMaxV6,
      internetGatewayId: groupGwCheck.value,
      allowedInternetGatewayIds: sanitizedAllowedGateways,
      createdAt: now,
      updatedAt: now,
    };

    db.groups.push(newGroup);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GROUP_CREATED',
      newGroup.id,
      `Benutzergruppe "${newGroup.name}" angelegt (${newGroup.permissions.length} Rechte, Client-Limit: ${
        newGroup.maxConnections === null ? 'unbegrenzt' : newGroup.maxConnections
      }${newGroup.maxIpv4SubnetPrefix ? `, max v4=/${newGroup.maxIpv4SubnetPrefix}` : ''}${
        newGroup.maxIpv6SubnetPrefix ? `, max v6=/${newGroup.maxIpv6SubnetPrefix}` : ''
      }${
        newGroup.allowedInternetGatewayIds && newGroup.allowedInternetGatewayIds.length > 0
          ? `, Gateway-Selbstauswahl: ${newGroup.allowedInternetGatewayIds.length}`
          : ''
      })`
    );
    saveDb(db);
    res.status(201).json({ group: toPublicGroup(db, newGroup) });
  });

  app.patch('/api/admin/groups/:id', requireAuth, requirePermission('groups.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const group = db.groups.find((g) => g.id === req.params.id);
    if (!group) {
      res.status(404).json({ error: 'Benutzergruppe nicht gefunden.' });
      return;
    }
    if (group.id === DEFAULT_ADMIN_GROUP_ID || group.isReadOnly) {
      res.status(403).json({
        error:
          'Die Admin-Gruppe ist schreibgeschützt und besitzt immer alle Berechtigungen.',
      });
      return;
    }

    const {
      name,
      description,
      permissions,
      maxConnections,
      maxIpv4SubnetPrefix,
      maxIpv6SubnetPrefix,
      internetGatewayId,
      allowedInternetGatewayIds,
    } = req.body as {
      name?: string;
      description?: string;
      permissions?: unknown;
      maxConnections?: number | null;
      maxIpv4SubnetPrefix?: number | null;
      maxIpv6SubnetPrefix?: number | null;
      internetGatewayId?: string | null;
      allowedInternetGatewayIds?: unknown;
    };

    let nextGroupGatewayId: string | null | undefined = undefined;
    if (internetGatewayId !== undefined) {
      const gwCheck = validateGatewayAssignment(db, internetGatewayId, {
        allowDirectOverride: false,
      });
      if (!gwCheck.valid) {
        res.status(400).json({ error: gwCheck.error });
        return;
      }
      nextGroupGatewayId = gwCheck.value;
    }

    let nextAllowedGatewayIds: string[] | undefined = undefined;
    if (allowedInternetGatewayIds !== undefined) {
      if (!Array.isArray(allowedInternetGatewayIds)) {
        res.status(400).json({ error: 'Ungültige Liste freigegebener Internet-Gateways.' });
        return;
      }
      nextAllowedGatewayIds = sanitizeAllowedGatewayIds(db, allowedInternetGatewayIds);
    }

    const poolRange = parseIpv4CidrRange(db.serverSettings.ipv4DelegationPrefix || '10.100.0.0/16');
    const poolMinPrefix = Math.max(16, poolRange?.prefix ?? 16);
    const globalMaxIpv4Prefix = db.serverSettings.ipv4DelegationMaxSizePrefix || 24;
    const globalMaxIpv6Prefix = db.serverSettings.ipv6DelegationMaxSizePrefix || 64;

    let nextMaxConnections: number | null | undefined = undefined;
    if (maxConnections !== undefined) {
      if (maxConnections === null) {
        nextMaxConnections = null;
      } else {
        const n = Number(maxConnections);
        if (!Number.isInteger(n) || n < 0 || n > 100) {
          res.status(400).json({
            error: 'Das VPN-Client-Limit muss zwischen 0 und 100 liegen (oder unbegrenzt sein).',
          });
          return;
        }
        nextMaxConnections = n;
      }
    }

    let nextMaxV4: number | null | undefined = undefined;
    if (maxIpv4SubnetPrefix !== undefined) {
      if (maxIpv4SubnetPrefix === null) {
        nextMaxV4 = null;
      } else {
        const n = Number(maxIpv4SubnetPrefix);
        if (!Number.isInteger(n) || n < poolMinPrefix || n > 30) {
          res.status(400).json({
            error: `Maximale IPv4-Subnetzgröße muss zwischen /${poolMinPrefix} und /30 liegen.`,
          });
          return;
        }
        nextMaxV4 = n;
      }
    }

    let nextMaxV6: number | null | undefined = undefined;
    if (maxIpv6SubnetPrefix !== undefined) {
      if (maxIpv6SubnetPrefix === null) {
        nextMaxV6 = null;
      } else {
        const n = Number(maxIpv6SubnetPrefix);
        if (!Number.isInteger(n) || n < 56 || n > 64) {
          res.status(400).json({
            error: 'Maximale IPv6-Subnetzgröße muss zwischen /56 und /64 liegen.',
          });
          return;
        }
        nextMaxV6 = n;
      }
    }

    if (!isAdminUser(actor)) {
      const actorPermSet = new Set(getUserPermissions(db, actor));
      const actorGroup = resolveUserGroup(db, actor);
      if (group.permissions.some((p) => !actorPermSet.has(p))) {
        res.status(403).json({
          error:
            'Du kannst keine Benutzergruppe bearbeiten, die weitergehende Rechte besitzt als deine eigene Gruppe.',
        });
        return;
      }
      if (
        actorGroup.maxConnections !== null &&
        (group.maxConnections === null || group.maxConnections > actorGroup.maxConnections)
      ) {
        res.status(403).json({
          error:
            'Du kannst keine Benutzergruppe bearbeiten, die ein höheres VPN-Client-Limit besitzt als deine eigene Gruppe.',
        });
        return;
      }
      if (permissions !== undefined) {
        const requested = sanitizePermissions(permissions);
        if (requested.some((p) => !actorPermSet.has(p))) {
          res.status(403).json({
            error:
              'Du kannst keine Berechtigungen vergeben, die deine eigene Gruppe nicht besitzt.',
          });
          return;
        }
      }
      const actorCanAssignAllGateways =
        actorPermSet.has('clients.manage_all') ||
        actorPermSet.has('firewall.manage') ||
        actorPermSet.has('server.manage');
      if (!actorCanAssignAllGateways) {
        const actorAllowedSet = new Set(
          sanitizeAllowedGatewayIds(db, actorGroup.allowedInternetGatewayIds)
        );
        const existingAllowed = sanitizeAllowedGatewayIds(db, group.allowedInternetGatewayIds);
        if (existingAllowed.some((gwId) => !actorAllowedSet.has(gwId))) {
          res.status(403).json({
            error:
              'Du kannst keine Benutzergruppe bearbeiten, die weitergehende Internet-Gateways freigegeben hat als deine eigene Gruppe.',
          });
          return;
        }
        if (
          nextAllowedGatewayIds !== undefined &&
          nextAllowedGatewayIds.some((gwId) => !actorAllowedSet.has(gwId))
        ) {
          res.status(403).json({
            error:
              'Du kannst nur Internet-Gateways freigeben, die deiner eigenen Gruppe zugeteilt sind.',
          });
          return;
        }
        if (
          nextGroupGatewayId &&
          nextGroupGatewayId !== actorGroup.internetGatewayId &&
          !actorAllowedSet.has(nextGroupGatewayId)
        ) {
          res.status(403).json({
            error:
              'Du kannst kein Standard-Internet-Gateway vergeben, das deiner eigenen Gruppe nicht zugeteilt ist.',
          });
          return;
        }
      }
      if (nextMaxConnections !== undefined) {
        if (
          actorGroup.maxConnections !== null &&
          (nextMaxConnections === null || nextMaxConnections > actorGroup.maxConnections)
        ) {
          res.status(403).json({
            error:
              'Du kannst kein höheres VPN-Client-Limit vergeben als deine eigene Gruppe besitzt.',
          });
          return;
        }
      }
      if (!actorPermSet.has('clients.manage_all')) {
        const actorEffV4 = Math.max(
          poolMinPrefix,
          Math.min(30, actorGroup.maxIpv4SubnetPrefix ?? globalMaxIpv4Prefix)
        );
        const effV4 = Math.max(
          poolMinPrefix,
          Math.min(
            30,
            (nextMaxV4 !== undefined ? nextMaxV4 : group.maxIpv4SubnetPrefix) ?? globalMaxIpv4Prefix
          )
        );
        if (effV4 < actorEffV4) {
          res.status(403).json({
            error:
              'Du kannst keine größeren IPv4-Subnetze vergeben als deine eigene Gruppe erlaubt.',
          });
          return;
        }
        const actorEffV6 = Math.max(
          56,
          Math.min(64, actorGroup.maxIpv6SubnetPrefix ?? globalMaxIpv6Prefix)
        );
        const effV6 = Math.max(
          56,
          Math.min(
            64,
            (nextMaxV6 !== undefined ? nextMaxV6 : group.maxIpv6SubnetPrefix) ?? globalMaxIpv6Prefix
          )
        );
        if (effV6 < actorEffV6) {
          res.status(403).json({
            error:
              'Du kannst keine größeren IPv6-Subnetze vergeben als deine eigene Gruppe erlaubt.',
          });
          return;
        }
      }
    }

    if (typeof name === 'string') {
      const cleanName = name.trim().slice(0, 60);
      if (cleanName.length < 2) {
        res.status(400).json({
          error: 'Der Gruppenname muss mindestens 2 Zeichen lang sein.',
        });
        return;
      }
      if (
        db.groups.some(
          (g) => g.id !== group.id && g.name.toLowerCase() === cleanName.toLowerCase()
        )
      ) {
        res.status(409).json({
          error: `Eine Benutzergruppe mit dem Namen "${cleanName}" existiert bereits.`,
        });
        return;
      }
      group.name = cleanName;
    }

    if (typeof description === 'string') {
      group.description = description.trim().slice(0, 240);
    }
    if (permissions !== undefined) {
      group.permissions = sanitizePermissions(permissions);
    }
    if (nextMaxConnections !== undefined) {
      group.maxConnections = nextMaxConnections;
    }
    if (nextMaxV4 !== undefined) {
      group.maxIpv4SubnetPrefix = nextMaxV4;
    }
    if (nextMaxV6 !== undefined) {
      group.maxIpv6SubnetPrefix = nextMaxV6;
    }
    let gatewayChanged = false;
    if (nextGroupGatewayId !== undefined && nextGroupGatewayId !== (group.internetGatewayId || null)) {
      group.internetGatewayId = nextGroupGatewayId;
      gatewayChanged = true;
    }
    if (!group.permissions.includes('gateways.select_own')) {
      group.allowedInternetGatewayIds = [];
    } else if (nextAllowedGatewayIds !== undefined) {
      group.allowedInternetGatewayIds = nextAllowedGatewayIds;
    }

    group.updatedAt = new Date().toISOString();
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GROUP_UPDATED',
      group.id,
      `Benutzergruppe "${group.name}" aktualisiert (${group.permissions.length} Rechte, Client-Limit: ${
        group.maxConnections === null ? 'unbegrenzt' : group.maxConnections
      }${group.maxIpv4SubnetPrefix ? `, max v4=/${group.maxIpv4SubnetPrefix}` : ''}${
        group.maxIpv6SubnetPrefix ? `, max v6=/${group.maxIpv6SubnetPrefix}` : ''
      }${
        group.allowedInternetGatewayIds && group.allowedInternetGatewayIds.length > 0
          ? `, Gateway-Selbstauswahl: ${group.allowedInternetGatewayIds.length}`
          : ''
      })`
    );
    saveDb(db);
    if (gatewayChanged) {
      void applyFirewallRuntime(db);
    }
    res.json({ group: toPublicGroup(db, group) });
  });

  app.delete('/api/admin/groups/:id', requireAuth, requirePermission('groups.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const idx = db.groups.findIndex((g) => g.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Benutzergruppe nicht gefunden.' });
      return;
    }
    const group = db.groups[idx];
    if (
      group.isSystem ||
      group.isReadOnly ||
      group.id === DEFAULT_ADMIN_GROUP_ID ||
      group.id === DEFAULT_USER_GROUP_ID
    ) {
      res.status(403).json({
        error: 'Systemgruppen (Admin & User) können nicht gelöscht werden.',
      });
      return;
    }

    if (!isAdminUser(actor)) {
      const actorPermSet = new Set(getUserPermissions(db, actor));
      const actorGroup = resolveUserGroup(db, actor);
      if (
        group.permissions.some((p) => !actorPermSet.has(p)) ||
        (actorGroup.maxConnections !== null &&
          (group.maxConnections === null || group.maxConnections > actorGroup.maxConnections))
      ) {
        res.status(403).json({
          error:
            'Du kannst keine Benutzergruppe löschen, die weitergehende Rechte oder höhere Limits besitzt als deine eigene Gruppe.',
        });
        return;
      }
    }

    const now = new Date().toISOString();
    let reassignedUsers = 0;
    for (const u of db.users) {
      if (u.groupId === group.id) {
        u.groupId = DEFAULT_USER_GROUP_ID;
        u.role = 'user';
        u.updatedAt = now;
        reassignedUsers += 1;
      }
    }
    for (const inv of db.invites) {
      if (inv.groupId === group.id) {
        inv.groupId = DEFAULT_USER_GROUP_ID;
        inv.role = 'user';
        inv.updatedAt = now;
      }
    }

    db.groups.splice(idx, 1);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GROUP_DELETED',
      group.id,
      `Benutzergruppe "${group.name}" gelöscht (${reassignedUsers} Benutzer in Standard-Gruppe verschoben)`
    );
    saveDb(db);
    res.json({ ok: true, reassignedUsers });
  });

  // Admin: Users & Invites
  app.get(
    '/api/admin/users',
    requireAuth,
    requirePermission('users.manage', 'groups.manage', 'clients.manage_all', 'firewall.manage', 'server.manage'),
    (req, res) => {
      const db = loadDb();
      const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
      res.json({
        users: db.users.map((u) => toPublicUser(db, u)),
        invites: userHasPermission(db, actor, 'users.manage') ? db.invites : [],
      });
    }
  );

  app.post('/api/admin/users/local', requireAuth, requirePermission('users.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const {
      displayName,
      email,
      password,
      role,
      groupId,
      internetGatewayId,
    } = req.body as {
      displayName?: string;
      email?: string;
      password?: string;
      role?: UserRole;
      groupId?: string;
      internetGatewayId?: string | null;
    };

    const newUserGwCheck = validateGatewayAssignment(db, internetGatewayId, {
      allowDirectOverride: true,
    });
    if (!newUserGwCheck.valid) {
      res.status(400).json({ error: newUserGwCheck.error });
      return;
    }

    const cleanName = (displayName || '').trim().slice(0, 100);
    const cleanEmail = (email || '').trim().toLowerCase();
    if (!cleanName || !cleanEmail || !password) {
      res.status(400).json({ error: 'Name, E-Mail/Benutzername und Passwort sind erforderlich.' });
      return;
    }
    if (password.length < db.authConfig.localMinPasswordLength) {
      res.status(400).json({
        error: `Das Passwort muss mindestens ${db.authConfig.localMinPasswordLength} Zeichen lang sein.`,
      });
      return;
    }
    if (db.users.some((u) => u.email.toLowerCase() === cleanEmail || u.username.toLowerCase() === cleanEmail)) {
      res.status(409).json({ error: 'Ein Benutzer mit dieser E-Mail/Kennung existiert bereits.' });
      return;
    }

    const requestedGroupId =
      typeof groupId === 'string' && groupId.trim()
        ? groupId.trim()
        : role === 'admin'
          ? DEFAULT_ADMIN_GROUP_ID
          : DEFAULT_USER_GROUP_ID;
    const targetGroup = db.groups.find((g) => g.id === requestedGroupId);
    if (!targetGroup) {
      res.status(400).json({ error: 'Die ausgewählte Benutzergruppe existiert nicht.' });
      return;
    }

    if (!isAdminUser(actor)) {
      const actorPermSet = new Set(getUserPermissions(db, actor));
      if (
        targetGroup.id === DEFAULT_ADMIN_GROUP_ID ||
        targetGroup.permissions.some((p) => !actorPermSet.has(p))
      ) {
        res.status(403).json({
          error:
            'Du darfst keine Benutzer der Admin-Gruppe oder einer höher privilegierten Gruppe zuweisen.',
        });
        return;
      }
    }

    const now = new Date().toISOString();
    const uid = generateSafeId('usr');
    const { salt, hash } = hashPassword(password);
    const assignedRole: UserRole = targetGroup.id === DEFAULT_ADMIN_GROUP_ID ? 'admin' : 'user';

    const newUser: StoredUser = {
      uid,
      username: cleanEmail,
      email: cleanEmail,
      displayName: cleanName,
      role: assignedRole,
      groupId: targetGroup.id,
      status: 'active',
      maxConnections: targetGroup.maxConnections ?? db.serverSettings.defaultConnectionLimit,
      internetGatewayId: newUserGwCheck.value,
      ssoProvider: 'local',
      passwordHash: hash,
      passwordSalt: salt,
      mustChangePassword: false,
      lastLoginAt: now,
      createdAt: now,
      updatedAt: now,
    };

    db.users.unshift(newUser);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'LOCAL_USER_CREATED',
      uid,
      `Lokaler Benutzer "${cleanName}" (${cleanEmail}, Gruppe: ${targetGroup.name}) angelegt`
    );
    saveDb(db);

    res.status(201).json({ user: toPublicUser(db, newUser) });
  });

  app.patch('/api/admin/users/:uid', requireAuth, requirePermission('users.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const target = db.users.find((u) => u.uid === req.params.uid);
    if (!target) {
      res.status(404).json({ error: 'Benutzer nicht gefunden.' });
      return;
    }

    if (!isAdminUser(actor) && isAdminUser(target)) {
      res.status(403).json({
        error: 'Mitglieder der Admin-Gruppe können nur von Administratoren bearbeitet werden.',
      });
      return;
    }

    const {
      role,
      groupId,
      status,
      newPassword,
      internetGatewayId,
    } = req.body as {
      role?: UserRole;
      groupId?: string;
      status?: UserStatus;
      newPassword?: string;
      internetGatewayId?: string | null;
    };

    let nextUserGatewayId: string | null | undefined = undefined;
    if (internetGatewayId !== undefined) {
      const gwCheck = validateGatewayAssignment(db, internetGatewayId, {
        allowDirectOverride: true,
      });
      if (!gwCheck.valid) {
        res.status(400).json({ error: gwCheck.error });
        return;
      }
      nextUserGatewayId = gwCheck.value;
    }

    let nextGroup: StoredUserGroup | undefined;
    if (typeof groupId === 'string' && groupId.trim()) {
      nextGroup = db.groups.find((g) => g.id === groupId.trim());
      if (!nextGroup) {
        res.status(400).json({ error: 'Die ausgewählte Benutzergruppe existiert nicht.' });
        return;
      }
    } else if (role === 'admin' || role === 'user') {
      const mappedId = role === 'admin' ? DEFAULT_ADMIN_GROUP_ID : DEFAULT_USER_GROUP_ID;
      nextGroup = db.groups.find((g) => g.id === mappedId);
    }

    if (nextGroup) {
      if (!isAdminUser(actor)) {
        const actorPermSet = new Set(getUserPermissions(db, actor));
        if (
          nextGroup.id === DEFAULT_ADMIN_GROUP_ID ||
          nextGroup.permissions.some((p) => !actorPermSet.has(p))
        ) {
          res.status(403).json({
            error:
              'Du darfst Benutzer nicht der Admin-Gruppe oder einer höher privilegierten Gruppe zuweisen.',
          });
          return;
        }
      }
      if (target.uid === actor.uid && isAdminUser(actor) && nextGroup.id !== DEFAULT_ADMIN_GROUP_ID) {
        res.status(400).json({ error: 'Eigene Admin-Rechte können nicht entzogen werden.' });
        return;
      }
      if (
        target.uid === actor.uid &&
        nextGroup.id !== DEFAULT_ADMIN_GROUP_ID &&
        !nextGroup.permissions.includes('users.manage')
      ) {
        res.status(400).json({
          error: 'Du kannst dir nicht selbst die Benutzerverwaltungs-Berechtigung entziehen.',
        });
        return;
      }
      if (isAdminUser(target) && nextGroup.id !== DEFAULT_ADMIN_GROUP_ID) {
        const otherActiveAdmins = db.users.filter(
          (u) => u.uid !== target.uid && isAdminUser(u) && u.status === 'active'
        );
        if (otherActiveAdmins.length === 0) {
          res.status(400).json({
            error: 'Mindestens ein aktives Konto muss in der Admin-Gruppe verbleiben.',
          });
          return;
        }
      }
    }

    if (target.uid === actor.uid && status && status !== 'active') {
      res.status(400).json({ error: 'Das eigene Konto kann nicht gesperrt werden.' });
      return;
    }
    if (status && status !== 'active' && isAdminUser(target) && target.status === 'active') {
      const otherActiveAdmins = db.users.filter(
        (u) => u.uid !== target.uid && isAdminUser(u) && u.status === 'active'
      );
      if (otherActiveAdmins.length === 0) {
        res.status(400).json({
          error: 'Das letzte aktive Administrator-Konto kann nicht gesperrt werden.',
        });
        return;
      }
    }

    let routingChanged = false;
    if (nextGroup) {
      if (target.groupId !== nextGroup.id) {
        routingChanged = true;
      }
      target.groupId = nextGroup.id;
      target.role = nextGroup.id === DEFAULT_ADMIN_GROUP_ID ? 'admin' : 'user';
    }
    if (nextUserGatewayId !== undefined && nextUserGatewayId !== (target.internetGatewayId || null)) {
      target.internetGatewayId = nextUserGatewayId;
      routingChanged = true;
    }
    if (status === 'active' || status === 'suspended') target.status = status;
    if (typeof newPassword === 'string' && newPassword.length > 0) {
      if (target.ssoProvider !== 'local') {
        res.status(400).json({ error: 'Passwort kann nur für lokale Benutzer zurückgesetzt werden.' });
        return;
      }
      if (newPassword.length < db.authConfig.localMinPasswordLength) {
        res.status(400).json({
          error: `Passwort muss mindestens ${db.authConfig.localMinPasswordLength} Zeichen lang sein.`,
        });
        return;
      }
      const { salt, hash } = hashPassword(newPassword);
      target.passwordSalt = salt;
      target.passwordHash = hash;
      target.mustChangePassword = false;
    }

    const activeGroup = resolveUserGroup(db, target);
    target.updatedAt = new Date().toISOString();
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'USER_UPDATED',
      target.uid,
      `${target.email}: Gruppe=${activeGroup.name}, Status=${target.status}`
    );
    saveDb(db);
    if (routingChanged) {
      void applyFirewallRuntime(db);
    }
    res.json({ user: toPublicUser(db, target) });
  });

  app.delete('/api/admin/users/:uid', requireAuth, requirePermission('users.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (req.params.uid === actor.uid) {
      res.status(400).json({ error: 'Das eigene Konto kann nicht gelöscht werden.' });
      return;
    }
    const idx = db.users.findIndex((u) => u.uid === req.params.uid);
    if (idx === -1) {
      res.status(404).json({ error: 'Benutzer nicht gefunden.' });
      return;
    }
    const target = db.users[idx];
    if (!isAdminUser(actor) && isAdminUser(target)) {
      res.status(403).json({
        error: 'Mitglieder der Admin-Gruppe können nur von Administratoren gelöscht werden.',
      });
      return;
    }
    if (isAdminUser(target) && target.status === 'active') {
      const otherActiveAdmins = db.users.filter(
        (u) => u.uid !== target.uid && isAdminUser(u) && u.status === 'active'
      );
      if (otherActiveAdmins.length === 0) {
        res.status(400).json({
          error: 'Das letzte aktive Administrator-Konto kann nicht gelöscht werden.',
        });
        return;
      }
    }

    const [removed] = db.users.splice(idx, 1);

    // Release all client IPs owned by removed user
    const remainingClients = [];
    for (const c of db.clients) {
      if (c.ownerId === removed.uid) {
        if (!db.ipPool.releasedOffsets.includes(c.hostOffset)) {
          db.ipPool.releasedOffsets.push(c.hostOffset);
        }
      } else {
        remainingClients.push(c);
      }
    }
    db.clients = remainingClients;
    db.apiTokens = db.apiTokens.filter((t) => t.userId !== removed.uid);

    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'USER_DELETED',
      removed.uid,
      `Benutzer ${removed.email} inklusive zugehöriger Clients entfernt`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);
    res.json({ ok: true });
  });

  app.post('/api/admin/invites', requireAuth, requirePermission('users.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const {
      email,
      role,
      groupId,
    } = req.body as {
      email?: string;
      role?: UserRole;
      groupId?: string;
    };

    const cleanEmail = (email || '').trim().toLowerCase();
    if (!cleanEmail.includes('@')) {
      res.status(400).json({ error: 'Bitte eine gültige E-Mail-Adresse eingeben.' });
      return;
    }

    const requestedGroupId =
      typeof groupId === 'string' && groupId.trim()
        ? groupId.trim()
        : role === 'admin'
          ? DEFAULT_ADMIN_GROUP_ID
          : DEFAULT_USER_GROUP_ID;
    const targetGroup = db.groups.find((g) => g.id === requestedGroupId);
    if (!targetGroup) {
      res.status(400).json({ error: 'Die ausgewählte Benutzergruppe existiert nicht.' });
      return;
    }

    if (!isAdminUser(actor)) {
      const actorPermSet = new Set(getUserPermissions(db, actor));
      if (
        targetGroup.id === DEFAULT_ADMIN_GROUP_ID ||
        targetGroup.permissions.some((p) => !actorPermSet.has(p))
      ) {
        res.status(403).json({
          error:
            'Du darfst keine Einladungen für die Admin-Gruppe oder eine höher privilegierte Gruppe anlegen.',
        });
        return;
      }
    }

    const now = new Date().toISOString();
    const assignedRole = targetGroup.id === DEFAULT_ADMIN_GROUP_ID ? ('admin' as const) : ('user' as const);
    const invite = {
      id: generateSafeId('inv'),
      email: cleanEmail,
      role: assignedRole,
      groupId: targetGroup.id,
      maxConnections: targetGroup.maxConnections ?? db.serverSettings.defaultConnectionLimit,
      claimed: false,
      createdBy: actor.uid,
      createdAt: now,
      updatedAt: now,
    };

    db.invites.unshift(invite);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'INVITE_CREATED',
      invite.id,
      `SSO-Einladung für ${cleanEmail} (Gruppe: ${targetGroup.name})`
    );
    saveDb(db);
    res.status(201).json({ invite });
  });

  app.delete('/api/admin/invites/:id', requireAuth, requirePermission('users.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const idx = db.invites.findIndex((i) => i.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Einladung nicht gefunden.' });
      return;
    }
    const [removed] = db.invites.splice(idx, 1);
    appendAuditLog(db, actor.uid, actor.email, 'INVITE_DELETED', removed.id, `Einladung für ${removed.email} entfernt`);
    saveDb(db);
    res.json({ ok: true });
  });

  // Admin: Server Settings & Secrets
  app.get('/api/admin/server', requireAuth, requirePermission('server.manage'), (_req, res) => {
    const db = loadDb();
    res.json({
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
    });
  });

  app.put('/api/admin/server', requireAuth, requirePermission('server.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { settings, secrets, autoGenerateNatHooks } = req.body as {
      settings: Partial<typeof db.serverSettings>;
      secrets: Partial<typeof db.serverSecrets>;
      autoGenerateNatHooks?: boolean;
    };

    const nextIpv4DelegationRaw = (
      settings.ipv4DelegationPrefix ?? db.serverSettings.ipv4DelegationPrefix ?? '10.100.0.0/16'
    ).trim();
    const poolCheck = validateIpv4DelegationPoolCidr(nextIpv4DelegationRaw);
    if (!poolCheck.valid || !poolCheck.canonical || poolCheck.prefix === undefined) {
      res.status(400).json({
        error:
          poolCheck.error ||
          'Der zentrale IPv4-Delegations-Pool muss ein gültiges CIDR /16 oder größer sein (z. B. 10.100.0.0/16).',
      });
      return;
    }

    const minAllowedMaxPrefix = Math.max(16, poolCheck.prefix);
    const rawMaxPrefix = Number(
      settings.ipv4DelegationMaxSizePrefix ?? db.serverSettings.ipv4DelegationMaxSizePrefix ?? 24
    );
    if (!Number.isInteger(rawMaxPrefix) || rawMaxPrefix < minAllowedMaxPrefix || rawMaxPrefix > 30) {
      res.status(400).json({
        error: `Maximale IPv4-Subnetzgröße pro Client muss zwischen /${minAllowedMaxPrefix} und /30 liegen.`,
      });
      return;
    }

    const nextIpv6Enabled = settings.ipv6Enabled ?? db.serverSettings.ipv6Enabled;
    const nextIpv6Cidr = (settings.ipv6Cidr ?? db.serverSettings.ipv6Cidr).trim();
    const nextDelegationPrefix = (
      settings.ipv6DelegationPrefix ?? db.serverSettings.ipv6DelegationPrefix
    ).trim();
    const rawMaxIpv6Prefix = Number(
      settings.ipv6DelegationMaxSizePrefix ?? db.serverSettings.ipv6DelegationMaxSizePrefix ?? 64
    );
    if (!Number.isInteger(rawMaxIpv6Prefix) || rawMaxIpv6Prefix < 56 || rawMaxIpv6Prefix > 64) {
      res.status(400).json({
        error: 'Maximale IPv6-Subnetzgröße pro Client muss zwischen /56 und /64 liegen.',
      });
      return;
    }

    if (nextIpv6Enabled) {
      if (!isValidIpv6UlaCidr(nextIpv6Cidr)) {
        res.status(400).json({
          error: 'IPv6 Tunnel-Subnetz muss ein gültiges ULA-Präfix mit fd... sein (z. B. fd00:8::/64).',
        });
        return;
      }
      if (nextDelegationPrefix && !isValidIpv6UlaCidr(nextDelegationPrefix)) {
        res.status(400).json({
          error: 'IPv6 Delegations-Pool muss ein gültiges ULA-Präfix mit fd... sein (z. B. fd00:8:1::/48).',
        });
        return;
      }
    }

    const now = new Date().toISOString();
    db.serverSettings = {
      ...db.serverSettings,
      ...settings,
      ipv4DelegationPrefix: poolCheck.canonical,
      ipv4DelegationMaxSizePrefix: rawMaxPrefix,
      ipv6Enabled: nextIpv6Enabled,
      ipv6Cidr: nextIpv6Cidr,
      ipv6DelegationPrefix: nextDelegationPrefix || 'fd00:8:1::/48',
      ipv6DelegationMaxSizePrefix: rawMaxIpv6Prefix,
      ipv6Nat66Enabled: settings.ipv6Nat66Enabled ?? db.serverSettings.ipv6Nat66Enabled,
      wanInterface: (settings.wanInterface ?? db.serverSettings.wanInterface).trim() || 'eth0',
      listenPort: Math.max(1, Math.min(65535, Math.round(Number(settings.listenPort ?? db.serverSettings.listenPort)))),
      mtu: Math.max(1200, Math.min(9000, Math.round(Number(settings.mtu ?? db.serverSettings.mtu)))),
      persistentKeepalive: Math.max(0, Math.min(300, Math.round(Number(settings.persistentKeepalive ?? db.serverSettings.persistentKeepalive)))),
      defaultConnectionLimit: Math.max(0, Math.min(100, Math.round(Number(settings.defaultConnectionLimit ?? db.serverSettings.defaultConnectionLimit)))),
      updatedBy: actor.uid,
      updatedAt: now,
    };

    const generatedHooks = autoGenerateNatHooks
      ? buildNatHooks({
          ipv4Cidr: db.serverSettings.ipv4Cidr,
          ipv4DelegationPrefix: db.serverSettings.ipv4DelegationPrefix,
          ipv6Enabled: db.serverSettings.ipv6Enabled,
          ipv6Cidr: db.serverSettings.ipv6Cidr,
          ipv6DelegationPrefix: db.serverSettings.ipv6DelegationPrefix,
          ipv6Nat66Enabled: db.serverSettings.ipv6Nat66Enabled,
          wanInterface: db.serverSettings.wanInterface,
        })
      : null;

    db.serverSecrets = {
      ...db.serverSecrets,
      ...secrets,
      ...(generatedHooks ? generatedHooks : {}),
      updatedBy: actor.uid,
      updatedAt: now,
    };

    // Ensure all clients have an IPv6 address aligned with the active IPv6 ULA prefix
    if (db.serverSettings.ipv6Enabled) {
      for (const client of db.clients) {
        if (!client.ipv6Address || settings.ipv6Cidr) {
          client.ipv6Address = computeClientIpv6(db.serverSettings.ipv6Cidr, client.hostOffset);
        }
      }
    }

    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'SERVER_CONFIG_UPDATED',
      'server',
      `Server gespeichert (Endpunkt: ${db.serverSettings.endpoint}:${db.serverSettings.listenPort}, IPv4-Pool: ${db.serverSettings.ipv4DelegationPrefix} max /${db.serverSettings.ipv4DelegationMaxSizePrefix}, IPv6: ${
        db.serverSettings.ipv6Enabled ? `${db.serverSettings.ipv6Cidr} NAT66=${db.serverSettings.ipv6Nat66Enabled}` : 'aus'
      })`
    );
    saveDb(db);
    void syncWireGuardRuntime(db, { fullRestart: true });
    res.json({
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
    });
  });

  app.post('/api/admin/server/apply-limit', requireAuth, requirePermission('server.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { limit } = req.body as { limit?: number };
    const clamped = Math.max(0, Math.min(100, Math.round(Number(limit ?? db.serverSettings.defaultConnectionLimit))));
    const now = new Date().toISOString();
    let updatedGroups = 0;

    for (const g of db.groups) {
      if (g.id !== DEFAULT_ADMIN_GROUP_ID && !g.isReadOnly) {
        g.maxConnections = clamped;
        g.updatedAt = now;
        updatedGroups += 1;
      }
    }
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GLOBAL_LIMIT_APPLIED',
      'groups',
      `Standard-Verbindungslimit (${clamped}) auf ${updatedGroups} Benutzergruppe(n) außerhalb der Admin-Gruppe angewendet`
    );
    saveDb(db);
    res.json({ ok: true, updatedGroups });
  });

  // Admin: Auth Config (Local & SSO toggles)
  app.put('/api/admin/auth-config', requireAuth, requirePermission('settings.manage'), (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { authConfig, ssoAllowedDomains, ssoAutoProvision, ssoClientSecret } = req.body as {
      authConfig: Partial<typeof db.authConfig>;
      ssoAllowedDomains?: string;
      ssoAutoProvision?: boolean;
      ssoClientSecret?: string;
    };

    const nextSsoEnabled = authConfig.ssoEnabled ?? db.authConfig.ssoEnabled;
    const nextLocalEnabled = authConfig.localAuthEnabled ?? db.authConfig.localAuthEnabled;
    if (!nextSsoEnabled && !nextLocalEnabled) {
      res.status(400).json({ error: 'Mindestens eine Anmeldemethode (SSO oder Lokal) muss aktiviert bleiben.' });
      return;
    }

    const now = new Date().toISOString();
    db.authConfig = {
      ...db.authConfig,
      ssoEnabled: nextSsoEnabled,
      oidcEnabled: authConfig.oidcEnabled ?? db.authConfig.oidcEnabled,
      ssoProviderName:
        typeof authConfig.ssoProviderName === 'string'
          ? authConfig.ssoProviderName.trim().slice(0, 64)
          : db.authConfig.ssoProviderName,
      ssoIssuerUrl:
        typeof authConfig.ssoIssuerUrl === 'string'
          ? authConfig.ssoIssuerUrl.trim().slice(0, 300)
          : db.authConfig.ssoIssuerUrl,
      ssoClientId:
        typeof authConfig.ssoClientId === 'string'
          ? authConfig.ssoClientId.trim().slice(0, 200)
          : db.authConfig.ssoClientId,
      localAuthEnabled: nextLocalEnabled,
      localSelfRegisterEnabled:
        authConfig.localSelfRegisterEnabled ?? db.authConfig.localSelfRegisterEnabled,
      localMinPasswordLength: Math.max(
        6,
        Math.min(
          32,
          Math.round(Number(authConfig.localMinPasswordLength ?? db.authConfig.localMinPasswordLength))
        )
      ),
      updatedBy: actor.uid,
      updatedAt: now,
    };

    if (typeof ssoAllowedDomains === 'string') {
      db.serverSettings.ssoAllowedDomains = ssoAllowedDomains.trim();
      db.serverSettings.updatedAt = now;
    }
    if (typeof ssoAutoProvision === 'boolean') {
      db.serverSettings.ssoAutoProvision = ssoAutoProvision;
      db.serverSettings.updatedAt = now;
    }
    if (typeof ssoClientSecret === 'string') {
      db.serverSecrets.ssoClientSecret = ssoClientSecret.trim();
      db.serverSecrets.updatedAt = now;
    }

    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'AUTH_CONFIG_UPDATED',
      'auth_config',
      `Auth-Einstellungen gespeichert (Lokal=${nextLocalEnabled ? 'ein' : 'aus'}, SSO=${nextSsoEnabled ? 'ein' : 'aus'})`
    );
    saveDb(db);
    res.json({
      authConfig: db.authConfig,
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
    });
  });

  // Admin: Legal Notices (Imprint & Privacy Policy) — publicly visible in footer & login screen when configured
  const handleSaveLegalNotices: express.RequestHandler = (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const body = req.body as {
      imprintMode?: unknown;
      imprintUrl?: unknown;
      imprintText?: unknown;
      privacyMode?: unknown;
      privacyUrl?: unknown;
      privacyText?: unknown;
      termsMode?: unknown;
      termsUrl?: unknown;
      termsText?: unknown;
      requireTermsReacceptance?: unknown;
    };

    const details: string[] = [];

    const validateAndResolveNotice = (
      modeInput: unknown,
      urlInput: unknown,
      textInput: unknown,
      maxTextLen: number,
      label: string
    ): { ok: true; mode: 'none' | 'text' | 'url'; url: string; text: string } | { ok: false; error: string } => {
      if (modeInput !== 'none' && modeInput !== 'text' && modeInput !== 'url') {
        return { ok: false, error: `Ungültiger Modus für ${label} (erwartet: none, text oder url).` };
      }
      if (modeInput === 'url') {
        const rawUrl = typeof urlInput === 'string' ? urlInput.trim() : '';
        if (!rawUrl) {
          return { ok: true, mode: 'none', url: '', text: '' };
        }
        const validated = sanitizeImprintUrl(rawUrl);
        if (!validated) {
          return {
            ok: false,
            error: `Bitte gib eine gültige HTTP- oder HTTPS-URL für ${label} an.`,
          };
        }
        return { ok: true, mode: 'url', url: validated, text: '' };
      }
      if (modeInput === 'text') {
        const rawText = typeof textInput === 'string' ? textInput.trim().slice(0, maxTextLen) : '';
        if (!rawText) {
          return { ok: true, mode: 'none', url: '', text: '' };
        }
        return { ok: true, mode: 'text', url: '', text: rawText };
      }
      return { ok: true, mode: 'none', url: '', text: '' };
    };

    const now = new Date().toISOString();

    if (body.imprintMode !== undefined) {
      const resolved = validateAndResolveNotice(
        body.imprintMode,
        body.imprintUrl,
        body.imprintText,
        10000,
        'das Impressum'
      );
      if (!resolved.ok) {
        res.status(400).json({ error: resolved.error });
        return;
      }
      db.authConfig.imprintMode = resolved.mode;
      db.authConfig.imprintUrl = resolved.url;
      db.authConfig.imprintText = resolved.text;
      details.push(
        resolved.mode === 'url'
          ? `Impressum=Link(${resolved.url})`
          : resolved.mode === 'text'
            ? `Impressum=Text(${resolved.text.length} Zeichen)`
            : 'Impressum=aus'
      );
    }

    if (body.privacyMode !== undefined) {
      const resolved = validateAndResolveNotice(
        body.privacyMode,
        body.privacyUrl,
        body.privacyText,
        25000,
        'die Datenschutzrichtlinien'
      );
      if (!resolved.ok) {
        res.status(400).json({ error: resolved.error });
        return;
      }
      db.authConfig.privacyMode = resolved.mode;
      db.authConfig.privacyUrl = resolved.url;
      db.authConfig.privacyText = resolved.text;
      details.push(
        resolved.mode === 'url'
          ? `Datenschutz=Link(${resolved.url})`
          : resolved.mode === 'text'
            ? `Datenschutz=Text(${resolved.text.length} Zeichen)`
            : 'Datenschutz=aus'
      );
    }

    if (body.termsMode !== undefined) {
      const resolved = validateAndResolveNotice(
        body.termsMode,
        body.termsUrl,
        body.termsText,
        25000,
        'die AGB'
      );
      if (!resolved.ok) {
        res.status(400).json({ error: resolved.error });
        return;
      }
      db.authConfig.termsMode = resolved.mode;
      db.authConfig.termsUrl = resolved.url;
      db.authConfig.termsText = resolved.text;
      let reacceptanceTriggered = false;
      if (resolved.mode !== 'none') {
        if (body.requireTermsReacceptance === true) {
          const nextVersion = getCurrentTermsVersion(db.authConfig) + 1;
          db.authConfig.termsVersion = nextVersion;
          db.authConfig.termsUpdatedAt = now;
          reacceptanceTriggered = true;
        }
        const activeVersion = getCurrentTermsVersion(db.authConfig);
        const storedActor = db.users.find((u) => u.uid === actor.uid);
        if (storedActor && (reacceptanceTriggered || !storedActor.termsAcceptedAt)) {
          storedActor.termsAcceptedAt = now;
          storedActor.termsAcceptedVersion = activeVersion;
        }
      }
      details.push(
        resolved.mode === 'url'
          ? `AGB=Link(${resolved.url})${
              reacceptanceTriggered ? ` [Erneute Zustimmung v${db.authConfig.termsVersion}]` : ''
            }`
          : resolved.mode === 'text'
            ? `AGB=Text(${resolved.text.length} Zeichen)${
                reacceptanceTriggered ? ` [Erneute Zustimmung v${db.authConfig.termsVersion}]` : ''
              }`
            : 'AGB=aus'
      );
    }

    if (details.length === 0) {
      res.status(400).json({ error: 'Keine rechtlichen Angaben zum Speichern übermittelt.' });
      return;
    }

    db.authConfig.updatedBy = actor.uid;
    db.authConfig.updatedAt = now;

    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'LEGAL_CONFIG_UPDATED',
      'legal/notices',
      `Rechtliches aktualisiert: ${details.join(' · ')}`
    );
    saveDb(db);

    res.json({
      authConfig: db.authConfig,
      affectedUsersCount: hasConfiguredTerms(db.authConfig)
        ? db.users.filter((u) => isTermsAcceptanceRequired(db, u)).length
        : 0,
    });
  };

  app.put('/api/admin/legal', requireAuth, requirePermission('settings.manage'), handleSaveLegalNotices);
  app.put('/api/admin/imprint', requireAuth, requirePermission('settings.manage'), handleSaveLegalNotices);

  app.post(
    '/api/admin/legal/require-terms-reacceptance',
    requireAuth,
    requirePermission('settings.manage'),
    (req, res) => {
      const db = loadDb();
      const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
      if (!hasConfiguredTerms(db.authConfig)) {
        res.status(400).json({
          error: 'Es sind aktuell keine AGB hinterlegt. Bitte konfiguriere zuerst AGB.',
        });
        return;
      }

      const now = new Date().toISOString();
      const nextVersion = getCurrentTermsVersion(db.authConfig) + 1;
      db.authConfig.termsVersion = nextVersion;
      db.authConfig.termsUpdatedAt = now;
      db.authConfig.updatedBy = actor.uid;
      db.authConfig.updatedAt = now;

      const storedActor = db.users.find((u) => u.uid === actor.uid);
      if (storedActor) {
        storedActor.termsAcceptedAt = now;
        storedActor.termsAcceptedVersion = nextVersion;
      }

      const affectedUsersCount = db.users.filter((u) => isTermsAcceptanceRequired(db, u)).length;

      appendAuditLog(
        db,
        actor.uid,
        actor.email,
        'TERMS_REACCEPTANCE_REQUIRED',
        'legal/terms',
        `Erneute AGB-Zustimmung angefordert (Version ${nextVersion}, betrifft ${affectedUsersCount} Benutzer)`
      );
      saveDb(db);

      res.json({
        authConfig: db.authConfig,
        termsVersion: nextVersion,
        affectedUsersCount,
      });
    }
  );

  app.get('/api/admin/audit-logs', requireAuth, requirePermission('settings.manage'), (_req, res) => {
    const db = loadDb();
    res.json({ auditLogs: db.auditLogs.slice(0, 150) });
  });

  app.get('/api/admin/config-yaml', requireAuth, requirePermission('settings.manage'), (_req, res) => {
    const state = getConfigYamlState();
    res.json(state);
  });

  // Database Engine Management (SQLite default + optional MariaDB + bidirectional migration)
  app.get('/api/admin/database', requireAuth, requirePermission('settings.manage'), async (_req, res) => {
    try {
      const database = await getDatabaseStatus();
      res.json({ database });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Datenbankstatus konnte nicht geladen werden.',
      });
    }
  });

  app.post(
    '/api/admin/database/test-mariadb',
    requireAuth,
    requirePermission('settings.manage'),
    async (req, res) => {
      try {
        const body = (req.body || {}) as Record<string, unknown>;
        const result = await testMariaDbSettings({
          host: body.host,
          port: body.port,
          database: body.database,
          user: body.user,
          password: body.password,
          clearPassword: body.clearPassword,
          ssl: body.ssl,
        });
        res.json(result);
      } catch (err) {
        res.status(400).json({
          ok: false,
          serverVersion: null,
          latencyMs: 0,
          hasExistingData: false,
          existingCounts: null,
          error: err instanceof Error ? err.message : 'MariaDB-Verbindungstest fehlgeschlagen.',
        });
      }
    }
  );

  app.put(
    '/api/admin/database/mariadb-config',
    requireAuth,
    requirePermission('settings.manage'),
    async (req, res) => {
      try {
        const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
        const body = (req.body || {}) as Record<string, unknown>;
        const database = await saveMariaDbSettings(
          {
            host: body.host,
            port: body.port,
            database: body.database,
            user: body.user,
            password: body.password,
            clearPassword: body.clearPassword,
            ssl: body.ssl,
          },
          { uid: actor.uid, email: actor.email }
        );
        res.json({ database });
      } catch (err) {
        res.status(400).json({
          error:
            err instanceof Error
              ? err.message
              : 'MariaDB-Konfiguration konnte nicht gespeichert werden.',
        });
      }
    }
  );

  app.post(
    '/api/admin/database/migrate',
    requireAuth,
    requirePermission('settings.manage'),
    async (req, res) => {
      try {
        const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
        const body = (req.body || {}) as {
          targetEngine?: DatabaseEngine;
          mode?: 'copy' | 'use-existing';
          mariadb?: Record<string, unknown>;
        };
        if (body.targetEngine !== 'sqlite' && body.targetEngine !== 'mariadb') {
          res.status(400).json({ error: 'Ungültige Ziel-Datenbank (erwartet: sqlite oder mariadb).' });
          return;
        }
        const mode = body.mode === 'use-existing' ? 'use-existing' : 'copy';
        const result = await migrateDatabaseBackend({
          targetEngine: body.targetEngine,
          mode,
          mariadb: body.mariadb
            ? {
                host: body.mariadb.host,
                port: body.mariadb.port,
                database: body.mariadb.database,
                user: body.mariadb.user,
                password: body.mariadb.password,
                clearPassword: body.mariadb.clearPassword,
                ssl: body.mariadb.ssl,
              }
            : undefined,
          actor: { uid: actor.uid, email: actor.email },
        });

        // If switching to an existing dataset with a different sessionSecret, re-sign session if matching user exists
        let refreshedToken: string | undefined;
        if (mode === 'use-existing') {
          const nextDb = loadDb();
          const matchedUser =
            nextDb.users.find((u) => u.uid === actor.uid) ||
            nextDb.users.find((u) => u.email.toLowerCase() === actor.email.toLowerCase());
          if (matchedUser && matchedUser.status === 'active') {
            refreshedToken = signSessionToken(matchedUser.uid, nextDb.sessionSecret);
            setSessionCookie(res, refreshedToken);
          }
        }

        res.json({
          ...result,
          ...(refreshedToken ? { token: refreshedToken } : {}),
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Datenbank-Migration fehlgeschlagen.',
        });
      }
    }
  );

  async function buildFullStatusPayload(db: ReturnType<typeof loadDb>) {
    const runtime = await getWireGuardRuntimeStatus(db.serverSettings.interfaceName);
    const nowSec = Math.floor(Date.now() / 1000);
    const peerByKey = new Map(runtime.peers.map((p) => [p.publicKey, p]));

    let connectedPeers = 0;
    let totalTransferRx = 0;
    let totalTransferTx = 0;
    let delegatedIpv4Subnets = 0;
    let delegatedIpv6Subnets = 0;

    for (const peer of runtime.peers) {
      totalTransferRx += peer.transferRx;
      totalTransferTx += peer.transferTx;
      if (peer.latestHandshake > 0 && nowSec - peer.latestHandshake <= 180) {
        connectedPeers += 1;
      }
    }

    for (const client of db.clients) {
      delegatedIpv4Subnets += parseIpv4SubnetList(client.ipv4RoutedSubnets || '').length;
      delegatedIpv6Subnets += parseIpv6SubnetList(client.ipv6RoutedSubnets || '').length;
      if (!runtime.runtimeEnabled) {
        totalTransferRx += client.transferRx || 0;
        totalTransferTx += client.transferTx || 0;
      }
    }

    const dataDir = process.env.WIREGATE_DATA_DIR
      ? path.resolve(process.env.WIREGATE_DATA_DIR)
      : path.resolve(APP_ROOT, 'data');

    const activeUsers = db.users.filter((u) => u.status === 'active').length;
    const suspendedUsers = db.users.filter((u) => u.status === 'suspended').length;
    const adminUsers = db.users.filter((u) => u.role === 'admin').length;
    const enabledClients = db.clients.filter((c) => c.enabled).length;
    const disabledClients = db.clients.length - enabledClients;

    const peerStatuses = db.clients.map((c) => {
      const live = peerByKey.get(c.publicKey);
      const latestHandshake = live?.latestHandshake || 0;
      const connected = latestHandshake > 0 && nowSec - latestHandshake <= 180;
      return {
        clientId: c.id,
        publicKey: c.publicKey,
        endpoint: live?.endpoint || '',
        allowedIps: live?.allowedIps || '',
        latestHandshake,
        connected,
        transferRx: live ? live.transferRx : c.transferRx || 0,
        transferTx: live ? live.transferTx : c.transferTx || 0,
      };
    });

    return {
      checkedAt: new Date().toISOString(),
      wireguard: {
        runtimeEnabled: runtime.runtimeEnabled,
        runtimeConfigured: runtime.runtimeConfigured,
        interfaceUp: runtime.interfaceUp,
        desiredState: runtime.service.desiredState,
        watchdogActive: runtime.service.watchdogActive,
        watchdogIntervalSeconds: runtime.service.watchdogIntervalSeconds,
        autoRecoveryCount: runtime.service.autoRecoveryCount,
        lastAutoRecoveryAt: runtime.service.lastAutoRecoveryAt,
        lastStateChangeAt: runtime.service.lastStateChangeAt,
        lastStateChangeBy: runtime.service.lastStateChangeBy,
        lastError: runtime.service.lastError,
        interfaceName: db.serverSettings.interfaceName,
        listenPort: db.serverSettings.listenPort,
        endpoint: db.serverSettings.endpoint,
        mtu: db.serverSettings.mtu,
        ipv4Cidr: db.serverSettings.ipv4Cidr,
        ipv4DelegationPrefix: db.serverSettings.ipv4DelegationPrefix,
        ipv4DelegationMaxSizePrefix: db.serverSettings.ipv4DelegationMaxSizePrefix,
        ipv6Enabled: db.serverSettings.ipv6Enabled,
        ipv6Cidr: db.serverSettings.ipv6Cidr,
        ipv6DelegationPrefix: db.serverSettings.ipv6DelegationPrefix,
        ipv6Nat66Enabled: db.serverSettings.ipv6Nat66Enabled,
        wanInterface: db.serverSettings.wanInterface,
        configFilePath: runtime.configFilePath,
        configFileExists: runtime.configFileExists,
        peers: peerStatuses,
      },
      summary: {
        totalUsers: db.users.length,
        activeUsers,
        suspendedUsers,
        adminUsers,
        totalClients: db.clients.length,
        enabledClients,
        disabledClients,
        connectedPeers,
        totalTransferRx,
        totalTransferTx,
        delegatedIpv4Subnets,
        delegatedIpv6Subnets,
      },
      auth: {
        localAuthEnabled: db.authConfig.localAuthEnabled,
        localSelfRegisterEnabled: db.authConfig.localSelfRegisterEnabled,
        ssoEnabled: db.authConfig.ssoEnabled,
        oidcConfigured: Boolean(
          db.authConfig.ssoIssuerUrl.trim() && db.authConfig.ssoClientId.trim()
        ),
        ssoProviderName: db.authConfig.ssoProviderName,
      },
      system: {
        hostname: os.hostname(),
        platform: `${os.type()} ${os.release()} (${os.arch()})`,
        nodeVersion: process.version,
        processUptimeSeconds: Math.floor(process.uptime()),
        hostUptimeSeconds: Math.floor(os.uptime()),
        loadAvg: os.loadavg().map((n) => Number(n.toFixed(2))),
        memoryTotalBytes: os.totalmem(),
        memoryFreeBytes: os.freemem(),
        processRssBytes: process.memoryUsage().rss,
        dataDir,
        yamlPath: YAML_FILE,
        database: getDatabaseSummaryForStatus(),
      },
    };
  }

  app.get(
    '/api/admin/wireguard-status',
    requireAuth,
    requirePermission('status.view', 'server.manage', 'server.control'),
    async (_req, res) => {
      const db = loadDb();
      const payload = await buildFullStatusPayload(db);
      res.json(payload);
    }
  );

  app.post('/api/admin/wireguard-sync', requireAuth, requirePermission('server.control'), async (req, res) => {
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const db = loadDb();
    await syncWireGuardRuntime(db, { fullRestart: false });
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'WG_SYNC',
      `server/${db.serverSettings.interfaceName}`,
      `Manuelle WireGuard-Synchronisierung für Interface ${db.serverSettings.interfaceName} ausgelöst`
    );
    saveDb(db);
    res.json({ ok: true });
  });

  app.post('/api/admin/wireguard-control', requireAuth, requirePermission('server.control'), async (req, res) => {
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const body = req.body as { action?: string };
    const action = body.action;
    if (action !== 'start' && action !== 'stop' && action !== 'restart') {
      res.status(400).json({ error: 'Ungültige Aktion. Erlaubt sind: start, stop, restart.' });
      return;
    }

    const db = loadDb();
    const iface = db.serverSettings.interfaceName || 'wg0';
    let result;
    let auditAction = 'WG_SERVICE_START';
    let auditDetail = `WireGuard-Server (${iface}) gestartet`;

    if (action === 'start') {
      result = await startWireGuardService(db, actor.email);
      auditAction = 'WG_SERVICE_START';
      auditDetail = `WireGuard-Server (${iface}) gestartet (Watchdog aktiv)`;
    } else if (action === 'stop') {
      result = await stopWireGuardService(db, actor.email);
      auditAction = 'WG_SERVICE_STOP';
      auditDetail = `WireGuard-Server (${iface}) manuell gestoppt (Watchdog pausiert)`;
    } else {
      result = await restartWireGuardService(db, actor.email);
      auditAction = 'WG_SERVICE_RESTART';
      auditDetail = `WireGuard-Server (${iface}) neu gestartet (Watchdog aktiv)`;
    }

    appendAuditLog(db, actor.uid, actor.email, auditAction, `server/${iface}`, auditDetail);
    saveDb(db);

    res.json({
      ok: result.ok,
      action: result.action as WireGuardControlAction,
      applied: result.applied,
      runtimeEnabled: result.runtimeAvailable,
      interfaceUp: result.interfaceUp,
      service: result.service,
      error: result.error,
    });
  });

  // Admin Firewall / Access Control (ACL) Endpoints
  app.get('/api/admin/firewall', requireAuth, requirePermission('firewall.manage'), (_req, res) => {
    const db = loadDb();
    const plan = compileFirewallPlan(db);
    const knownSubnets: Array<{ cidr: string; clientId: string; clientName: string; ownerName: string }> = [];
    for (const client of db.clients) {
      for (const subnet of parseIpv4SubnetList(client.ipv4RoutedSubnets || '')) {
        knownSubnets.push({
          cidr: subnet,
          clientId: client.id,
          clientName: client.name,
          ownerName: client.ownerName,
        });
      }
      for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
        knownSubnets.push({
          cidr: subnet,
          clientId: client.id,
          clientName: client.name,
          ownerName: client.ownerName,
        });
      }
    }
    res.json({
      firewall: db.firewall,
      script: plan.script,
      runtimeEnabled: isFirewallRuntimeAvailable(),
      knownSubnets,
    });
  });

  app.put('/api/admin/firewall', requireAuth, requirePermission('firewall.manage'), async (req, res) => {
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const db = loadDb();
    const body = req.body as {
      defaultPolicy?: string;
      allowSameUserCommunication?: boolean;
      rules?: Array<Partial<StoredFirewallRule>>;
    };

    const nextDefaultPolicy =
      body.defaultPolicy === 'allow-all-vpn' ? 'allow-all-vpn' : 'internet-only';
    const nextSameUser =
      typeof body.allowSameUserCommunication === 'boolean'
        ? body.allowSameUserCommunication
        : db.firewall.allowSameUserCommunication;

    const validSourceTypes = new Set(['all-vpn', 'user', 'client']);
    const validTargetTypes = new Set(['client', 'user', 'all-vpn', 'subnet', 'internet']);
    const validProtocols = new Set(['all', 'tcp', 'udp', 'icmp']);
    const now = new Date().toISOString();

    const sanitizedRules: StoredFirewallRule[] = [];
    if (Array.isArray(body.rules)) {
      if (body.rules.length > 200) {
        res.status(400).json({ error: 'Maximal 200 Firewall-Regeln erlaubt.' });
        return;
      }

      for (const raw of body.rules) {
        const sourceType = validSourceTypes.has(String(raw.sourceType))
          ? (raw.sourceType as StoredFirewallRule['sourceType'])
          : 'client';
        const targetType = validTargetTypes.has(String(raw.targetType))
          ? (raw.targetType as StoredFirewallRule['targetType'])
          : 'client';
        const action = raw.action === 'deny' ? 'deny' : 'allow';
        const protocol = validProtocols.has(String(raw.protocol))
          ? (raw.protocol as StoredFirewallRule['protocol'])
          : 'all';

        const sourceId = sourceType === 'all-vpn' ? '' : String(raw.sourceId || '').trim().slice(0, 100);
        const targetId =
          targetType === 'all-vpn' || targetType === 'internet'
            ? ''
            : String(raw.targetId || '').trim().slice(0, 100);

        if (sourceType !== 'all-vpn' && !sourceId) {
          res.status(400).json({ error: 'Bitte für jede Regel eine gültige Quelle auswählen.' });
          return;
        }
        if (targetType !== 'all-vpn' && targetType !== 'internet' && !targetId) {
          res.status(400).json({ error: 'Bitte für jede Regel ein gültiges Ziel auswählen.' });
          return;
        }
        if (targetType === 'subnet' && !isValidIpCidr(targetId).valid) {
          res.status(400).json({
            error: `Ungültiges Subnetz-CIDR "${targetId}". Erwartet wird z. B. 192.168.10.0/24 oder fd00:8:1:1::/64.`,
          });
          return;
        }

        let normalizedPorts = '';
        if ((protocol === 'tcp' || protocol === 'udp') && raw.ports) {
          const check = validatePortsSpec(String(raw.ports));
          if (!check.valid) {
            res.status(400).json({
              error: `Ungültige Port-Angabe "${raw.ports}". Erlaubt sind Ports oder Bereiche wie 22, 80,443 oder 8000:8100.`,
            });
            return;
          }
          normalizedPorts = check.normalized;
        }

        sanitizedRules.push({
          id:
            typeof raw.id === 'string' && raw.id.trim()
              ? raw.id.trim().slice(0, 64)
              : generateSafeId('fw'),
          enabled: raw.enabled !== false,
          name: String(raw.name || '').trim().slice(0, 100),
          action,
          sourceType,
          sourceId,
          targetType,
          targetId,
          bidirectional: targetType === 'internet' ? false : Boolean(raw.bidirectional),
          protocol,
          ports: normalizedPorts,
          createdAt: typeof raw.createdAt === 'string' && raw.createdAt ? raw.createdAt : now,
          updatedAt: now,
        });
      }
    }

    db.firewall = {
      defaultPolicy: nextDefaultPolicy,
      allowSameUserCommunication: nextSameUser,
      rules: Array.isArray(body.rules) ? sanitizedRules : db.firewall.rules,
      updatedBy: actor.email,
      updatedAt: now,
    };

    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'FIREWALL_UPDATED',
      'firewall',
      `Firewall aktualisiert (Default=${nextDefaultPolicy}, Eigene Geräte=${nextSameUser ? 'ein' : 'aus'}, Regeln=${db.firewall.rules.length})`
    );
    saveDb(db);

    const runtimeResult = await applyFirewallRuntime(db);
    res.json({
      firewall: db.firewall,
      script: runtimeResult.script,
      applied: runtimeResult.applied,
      runtimeError: runtimeResult.error,
      runtimeEnabled: runtimeResult.runtimeAvailable,
    });
  });

  app.post('/api/admin/firewall/apply', requireAuth, requirePermission('firewall.manage'), async (req, res) => {
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const db = loadDb();
    const runtimeResult = await applyFirewallRuntime(db);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'FIREWALL_APPLIED',
      'firewall',
      `Firewall-Regeln manuell angewendet (applied=${runtimeResult.applied})`
    );
    saveDb(db);
    res.json({
      ok: true,
      applied: runtimeResult.applied,
      script: runtimeResult.script,
      runtimeError: runtimeResult.error,
      runtimeEnabled: runtimeResult.runtimeAvailable,
    });
  });

  // ============================================================================
  // Internet Gateways (Exit Nodes) Management API
  // ============================================================================
  app.get('/api/gateways', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }
    const allGateways = db.internetGateways || [];
    const canSeeAll =
      isAdminUser(actor) ||
      userHasPermission(db, actor, 'clients.manage_all') ||
      userHasPermission(db, actor, 'firewall.manage') ||
      userHasPermission(db, actor, 'server.manage') ||
      userHasPermission(db, actor, 'users.manage') ||
      userHasPermission(db, actor, 'groups.manage');

    if (canSeeAll) {
      res.json({ gateways: allGateways.map((g) => toPublicInternetGatewaySummary(g)) });
      return;
    }

    const actorGroup = resolveUserGroup(db, actor);
    const visibleIds = new Set<string>();
    if (userHasPermission(db, actor, 'gateways.select_own')) {
      for (const gwId of sanitizeAllowedGatewayIds(db, actorGroup.allowedInternetGatewayIds)) {
        visibleIds.add(gwId);
      }
    }
    if (actorGroup.internetGatewayId && actorGroup.internetGatewayId !== GATEWAY_DIRECT_OVERRIDE) {
      visibleIds.add(actorGroup.internetGatewayId);
    }
    if (actor.internetGatewayId && actor.internetGatewayId !== GATEWAY_DIRECT_OVERRIDE) {
      visibleIds.add(actor.internetGatewayId);
    }
    for (const c of db.clients) {
      if (
        c.ownerId === actor.uid &&
        c.internetGatewayId &&
        c.internetGatewayId !== GATEWAY_DIRECT_OVERRIDE
      ) {
        visibleIds.add(c.internetGatewayId);
      }
    }

    const gateways = allGateways
      .filter((g) => visibleIds.has(g.id))
      .map((g) => toPublicInternetGatewaySummary(g));
    res.json({ gateways });
  });

  app.get('/api/admin/gateways', requireAuth, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (!canManageGateways(db, actor)) {
      res.status(403).json({ error: 'Keine Berechtigung zur Verwaltung von Internet-Gateways.' });
      return;
    }
    const runtimeByGateway = await getGatewayRuntimeStatuses(db);
    const gateways = (db.internetGateways || []).map((gw) => ({
      ...toPublicInternetGateway(db, gw),
      runtime: runtimeByGateway[gw.id] || null,
    }));
    res.json({
      gateways,
      routingScript: compileGatewayRoutingScript(db),
      runtimeEnabled: isFirewallRuntimeAvailable(),
      directOverrideToken: GATEWAY_DIRECT_OVERRIDE,
    });
  });

  app.post('/api/admin/gateways', requireAuth, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (!canManageGateways(db, actor)) {
      res.status(403).json({ error: 'Keine Berechtigung zum Anlegen von Internet-Gateways.' });
      return;
    }

    const {
      name,
      description,
      listenPort,
      gatewayWanInterface,
      includeMasqueradeHook,
      mtu,
      persistentKeepalive,
    } = req.body as {
      name?: string;
      description?: string;
      listenPort?: number | string | null;
      gatewayWanInterface?: string;
      includeMasqueradeHook?: boolean;
      mtu?: number | string;
      persistentKeepalive?: number | string;
    };

    const cleanName = (typeof name === 'string' ? name : '').trim().slice(0, 64);
    if (cleanName.length < 2) {
      res.status(400).json({ error: 'Der Gateway-Name muss mindestens 2 Zeichen lang sein.' });
      return;
    }
    if ((db.internetGateways || []).some((g) => g.name.toLowerCase() === cleanName.toLowerCase())) {
      res.status(409).json({
        error: `Ein Internet-Gateway mit dem Namen "${cleanName}" existiert bereits.`,
      });
      return;
    }

    let preferredPort: number | null = null;
    if (listenPort !== undefined && listenPort !== null && listenPort !== '') {
      const parsedPort = Number(listenPort);
      if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
        res.status(400).json({ error: 'Der UDP-Port muss zwischen 1024 und 65535 liegen.' });
        return;
      }
      const portUsed =
        parsedPort === db.serverSettings.listenPort ||
        (db.internetGateways || []).some((g) => g.listenPort === parsedPort);
      if (portUsed) {
        res.status(409).json({
          error: `UDP-Port ${parsedPort} wird bereits vom WireGuard-Server oder einem anderen Gateway verwendet.`,
        });
        return;
      }
      preferredPort = parsedPort;
    }

    const slotInfo = allocateInternetGatewaySlot(db, preferredPort);
    if (!slotInfo) {
      res.status(409).json({
        error: 'Maximal 50 Internet-Gateways erreicht oder kein freier UDP-Port verfügbar.',
      });
      return;
    }

    const cleanWan =
      gatewayWanInterface !== undefined && gatewayWanInterface !== ''
        ? sanitizeWanInterfaceName(gatewayWanInterface)
        : 'eth0';
    if (!cleanWan) {
      res.status(400).json({
        error: 'Ungültiger WAN-Interfacename für den entfernten Gateway-Host (z.B. eth0, ens3).',
      });
      return;
    }

    const parsedMtu =
      mtu !== undefined && mtu !== ''
        ? Math.max(1280, Math.min(1500, Math.round(Number(mtu) || db.serverSettings.mtu || 1420)))
        : db.serverSettings.mtu || 1420;
    const parsedKeepalive =
      persistentKeepalive !== undefined && persistentKeepalive !== ''
        ? Math.max(0, Math.min(300, Math.round(Number(persistentKeepalive) || 25)))
        : 25;

    const serverKeys = generateKeypair();
    const clientKeys = generateKeypair();
    const psk = generatePresharedKey();
    const now = new Date().toISOString();

    const gateway: StoredInternetGateway = {
      id: generateSafeId('gw'),
      name: cleanName,
      description: (typeof description === 'string' ? description : '').trim().slice(0, 240),
      enabled: true,
      slot: slotInfo.slot,
      interfaceName: slotInfo.interfaceName,
      listenPort: slotInfo.listenPort,
      routingTable: slotInfo.routingTable,
      tunnelServerIpv4: slotInfo.tunnelServerIpv4,
      tunnelClientIpv4: slotInfo.tunnelClientIpv4,
      tunnelServerIpv6: slotInfo.tunnelServerIpv6,
      tunnelClientIpv6: slotInfo.tunnelClientIpv6,
      serverPrivateKey: serverKeys.privateKey,
      serverPublicKey: serverKeys.publicKey,
      clientPrivateKey: clientKeys.privateKey,
      clientPublicKey: clientKeys.publicKey,
      presharedKey: psk,
      gatewayWanInterface: cleanWan,
      includeMasqueradeHook: includeMasqueradeHook !== false,
      mtu: parsedMtu,
      persistentKeepalive: parsedKeepalive,
      createdAt: now,
      updatedAt: now,
    };

    db.internetGateways.push(gateway);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GATEWAY_CREATED',
      gateway.id,
      `Internet-Gateway "${gateway.name}" (${gateway.interfaceName}, UDP ${gateway.listenPort}, Tabelle ${gateway.routingTable}) angelegt`
    );
    saveDb(db);
    await syncWireGuardRuntime(db);

    const runtimeByGateway = await getGatewayRuntimeStatuses(db);
    res.status(201).json({
      gateway: {
        ...toPublicInternetGateway(db, gateway),
        runtime: runtimeByGateway[gateway.id] || null,
      },
      routingScript: compileGatewayRoutingScript(db),
    });
  });

  app.patch('/api/admin/gateways/:id', requireAuth, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (!canManageGateways(db, actor)) {
      res.status(403).json({ error: 'Keine Berechtigung zum Bearbeiten von Internet-Gateways.' });
      return;
    }

    const gateway = (db.internetGateways || []).find((g) => g.id === req.params.id);
    if (!gateway) {
      res.status(404).json({ error: 'Internet-Gateway nicht gefunden.' });
      return;
    }

    const {
      name,
      description,
      enabled,
      listenPort,
      gatewayWanInterface,
      includeMasqueradeHook,
      mtu,
      persistentKeepalive,
    } = req.body as {
      name?: string;
      description?: string;
      enabled?: boolean;
      listenPort?: number | string;
      gatewayWanInterface?: string;
      includeMasqueradeHook?: boolean;
      mtu?: number | string;
      persistentKeepalive?: number | string;
    };

    if (typeof name === 'string') {
      const cleanName = name.trim().slice(0, 64);
      if (cleanName.length < 2) {
        res.status(400).json({ error: 'Der Gateway-Name muss mindestens 2 Zeichen lang sein.' });
        return;
      }
      if (
        (db.internetGateways || []).some(
          (g) => g.id !== gateway.id && g.name.toLowerCase() === cleanName.toLowerCase()
        )
      ) {
        res.status(409).json({
          error: `Ein Internet-Gateway mit dem Namen "${cleanName}" existiert bereits.`,
        });
        return;
      }
      gateway.name = cleanName;
    }

    if (typeof description === 'string') {
      gateway.description = description.trim().slice(0, 240);
    }

    let needsRestart = false;
    if (listenPort !== undefined && listenPort !== '') {
      const parsedPort = Number(listenPort);
      if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
        res.status(400).json({ error: 'Der UDP-Port muss zwischen 1024 und 65535 liegen.' });
        return;
      }
      const portUsed =
        parsedPort === db.serverSettings.listenPort ||
        (db.internetGateways || []).some(
          (g) => g.id !== gateway.id && g.listenPort === parsedPort
        );
      if (portUsed) {
        res.status(409).json({
          error: `UDP-Port ${parsedPort} wird bereits verwendet.`,
        });
        return;
      }
      if (gateway.listenPort !== parsedPort) {
        gateway.listenPort = parsedPort;
        needsRestart = true;
      }
    }

    if (gatewayWanInterface !== undefined) {
      const cleanWan = sanitizeWanInterfaceName(gatewayWanInterface);
      if (!cleanWan) {
        res.status(400).json({
          error: 'Ungültiger WAN-Interfacename für den entfernten Gateway-Host.',
        });
        return;
      }
      gateway.gatewayWanInterface = cleanWan;
    }

    if (typeof includeMasqueradeHook === 'boolean') {
      gateway.includeMasqueradeHook = includeMasqueradeHook;
    }
    if (mtu !== undefined && mtu !== '') {
      const nextMtu = Math.max(1280, Math.min(1500, Math.round(Number(mtu) || 1420)));
      if (gateway.mtu !== nextMtu) {
        gateway.mtu = nextMtu;
        needsRestart = true;
      }
    }
    if (persistentKeepalive !== undefined && persistentKeepalive !== '') {
      gateway.persistentKeepalive = Math.max(
        0,
        Math.min(300, Math.round(Number(persistentKeepalive) || 25))
      );
    }
    if (typeof enabled === 'boolean') {
      gateway.enabled = enabled;
    }

    gateway.updatedAt = new Date().toISOString();
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GATEWAY_UPDATED',
      gateway.id,
      `Internet-Gateway "${gateway.name}" (${gateway.interfaceName}, aktiv=${gateway.enabled}, UDP ${gateway.listenPort}) aktualisiert`
    );
    saveDb(db);
    await syncWireGuardRuntime(db, { fullRestart: needsRestart });

    const runtimeByGateway = await getGatewayRuntimeStatuses(db);
    res.json({
      gateway: {
        ...toPublicInternetGateway(db, gateway),
        runtime: runtimeByGateway[gateway.id] || null,
      },
      routingScript: compileGatewayRoutingScript(db),
    });
  });

  app.post('/api/admin/gateways/:id/rotate-keys', requireAuth, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (!canManageGateways(db, actor)) {
      res.status(403).json({ error: 'Keine Berechtigung zum Rotieren der Gateway-Schlüssel.' });
      return;
    }

    const gateway = (db.internetGateways || []).find((g) => g.id === req.params.id);
    if (!gateway) {
      res.status(404).json({ error: 'Internet-Gateway nicht gefunden.' });
      return;
    }

    const clientKeys = generateKeypair();
    gateway.clientPrivateKey = clientKeys.privateKey;
    gateway.clientPublicKey = clientKeys.publicKey;
    gateway.presharedKey = generatePresharedKey();
    gateway.updatedAt = new Date().toISOString();

    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GATEWAY_KEYS_ROTATED',
      gateway.id,
      `Schlüssel für Internet-Gateway "${gateway.name}" (${gateway.interfaceName}) rotiert`
    );
    saveDb(db);
    await syncWireGuardRuntime(db);

    const runtimeByGateway = await getGatewayRuntimeStatuses(db);
    res.json({
      gateway: {
        ...toPublicInternetGateway(db, gateway),
        runtime: runtimeByGateway[gateway.id] || null,
      },
      routingScript: compileGatewayRoutingScript(db),
    });
  });

  app.delete('/api/admin/gateways/:id', requireAuth, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (!canManageGateways(db, actor)) {
      res.status(403).json({ error: 'Keine Berechtigung zum Löschen von Internet-Gateways.' });
      return;
    }

    const idx = (db.internetGateways || []).findIndex((g) => g.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Internet-Gateway nicht gefunden.' });
      return;
    }

    const [removed] = db.internetGateways.splice(idx, 1);
    clearGatewayReferences(db, removed.id);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GATEWAY_DELETED',
      removed.id,
      `Internet-Gateway "${removed.name}" (${removed.interfaceName}) gelöscht und Zuordnungen entfernt`
    );
    saveDb(db);
    await teardownGatewayInterface(removed.interfaceName);
    await applyFirewallRuntime(db);

    res.json({
      ok: true,
      routingScript: compileGatewayRoutingScript(db),
    });
  });

  app.post('/api/admin/gateways/apply', requireAuth, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (!canManageGateways(db, actor)) {
      res.status(403).json({ error: 'Keine Berechtigung zum Anwenden der Gateway-Konfiguration.' });
      return;
    }

    await syncWireGuardRuntime(db);
    const runtimeResult = await applyFirewallRuntime(db);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GATEWAYS_APPLIED',
      'internet-gateways',
      `Internet-Gateway-Interfaces und Policy-Routing manuell synchronisiert (applied=${runtimeResult.applied})`
    );
    saveDb(db);

    res.json({
      ok: true,
      applied: runtimeResult.applied,
      routingScript: compileGatewayRoutingScript(db),
      runtimeError: runtimeResult.error,
      runtimeEnabled: runtimeResult.runtimeAvailable,
    });
  });

  app.post('/api/admin/config-yaml/reload', requireAuth, requirePermission('settings.manage'), (_req, res) => {
    const db = loadDb();
    syncFromYamlIfChanged(db, true);
    void syncWireGuardRuntime(db, { fullRestart: true });
    const state = getConfigYamlState();
    res.json({
      ...state,
      authConfig: db.authConfig,
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
    });
  });

  // ============================================================================
  // API Token Management (Session-Authenticated, governed by group permission api.use)
  // ============================================================================
  app.get('/api/tokens', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }
    const canViewAll =
      isAdminUser(actor) || userHasPermission(db, actor, 'settings.manage');
    const actorCanUseApi = canUserUseApi(db, actor);
    if (!actorCanUseApi && !canViewAll) {
      res.status(403).json({
        error:
          'Deine Benutzergruppe hat keine Berechtigung für den REST-API-Zugriff (api.use).',
      });
      return;
    }
    const scope = req.query.scope === 'all' && canViewAll ? 'all' : 'mine';
    const rawList =
      scope === 'all'
        ? db.apiTokens
        : db.apiTokens.filter((t) => t.userId === actor.uid);

    res.json({
      tokens: rawList.map((t) => toPublicApiToken(db, t)),
      canUseApi: actorCanUseApi,
    });
  });

  app.post('/api/tokens', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }
    if (!canUserUseApi(db, actor)) {
      res.status(403).json({
        error:
          'Deine Benutzergruppe hat keine Berechtigung für den REST-API-Zugriff (api.use). Ein Administrator kann dies in der Gruppenverwaltung aktivieren.',
      });
      return;
    }

    const { name, expiresInDays } = req.body as {
      name?: unknown;
      expiresInDays?: unknown;
    };
    const cleanName = typeof name === 'string' ? name.trim().slice(0, 80) : '';
    if (cleanName.length < 2) {
      res.status(400).json({ error: 'Bitte gib einen Token-Namen mit mindestens 2 Zeichen an.' });
      return;
    }

    const ownTokenCount = db.apiTokens.filter((t) => t.userId === actor.uid).length;
    if (ownTokenCount >= 20) {
      res.status(400).json({
        error: 'Maximal 20 aktive API-Tokens pro Benutzer erlaubt. Bitte widerrufe zuerst nicht mehr benötigte Tokens.',
      });
      return;
    }

    let expiresAt: string | null = null;
    if (expiresInDays !== undefined && expiresInDays !== null && expiresInDays !== '') {
      const daysNum = Number(expiresInDays);
      if (!Number.isInteger(daysNum) || daysNum < 1 || daysNum > 3650) {
        res.status(400).json({
          error: 'Die Gültigkeitsdauer muss eine ganze Zahl zwischen 1 und 3650 Tagen sein (oder leer für unbegrenzt).',
        });
        return;
      }
      expiresAt = new Date(Date.now() + daysNum * 24 * 60 * 60 * 1000).toISOString();
    }

    const { rawToken, tokenPrefix, tokenHash } = generateApiToken();
    const stored: StoredApiToken = {
      id: generateSafeId('tok'),
      userId: actor.uid,
      name: cleanName,
      tokenPrefix,
      tokenHash,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
      expiresAt,
    };

    db.apiTokens.unshift(stored);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'API_TOKEN_CREATED',
      stored.id,
      `API-Token "${stored.name}" (${stored.tokenPrefix}…) für ${actor.email} erstellt${
        expiresAt ? ` (gültig bis ${expiresAt.slice(0, 10)})` : ''
      }`
    );
    saveDb(db);

    res.status(201).json({
      token: toPublicApiToken(db, stored),
      rawToken,
    });
  });

  app.delete('/api/tokens/:id', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
      return;
    }

    const idx = db.apiTokens.findIndex((t) => t.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'API-Token nicht gefunden.' });
      return;
    }
    const target = db.apiTokens[idx];
    const isOwner = target.userId === actor.uid;
    const canManageAny =
      isAdminUser(actor) ||
      userHasPermission(db, actor, 'settings.manage') ||
      userHasPermission(db, actor, 'users.manage');

    if (!isOwner && !canManageAny) {
      res.status(403).json({ error: 'Keine Berechtigung zum Widerrufen dieses API-Tokens.' });
      return;
    }

    const owner = db.users.find((u) => u.uid === target.userId);
    if (!isOwner && owner && isAdminUser(owner) && !isAdminUser(actor)) {
      res.status(403).json({
        error: 'API-Tokens von Administratoren können nur von Administratoren widerrufen werden.',
      });
      return;
    }

    db.apiTokens.splice(idx, 1);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'API_TOKEN_REVOKED',
      target.id,
      `API-Token "${target.name}" (${target.tokenPrefix}…) widerrufen`
    );
    saveDb(db);
    res.json({ ok: true });
  });

  // ============================================================================
  // Programmatic REST API v1 (/api/v1/*) — Authenticated via Personal API Key
  // ============================================================================
  app.get('/api/v1/me', requireApiKey, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser; apiToken?: StoredApiToken })
      .currentUser;
    const token = (req as express.Request & { currentUser: StoredUser; apiToken?: StoredApiToken })
      .apiToken;
    res.json({
      user: toPublicUser(db, actor),
      permissions: getUserPermissions(db, actor),
      token: token ? toPublicApiToken(db, token) : null,
    });
  });

  app.get('/api/v1/status', requireApiKey, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const canViewFullStatus =
      isAdminUser(actor) || userHasPermission(db, actor, 'status.view');

    if (canViewFullStatus) {
      const fullPayload = await buildFullStatusPayload(db);
      res.json({
        scope: 'full',
        ...fullPayload,
      });
      return;
    }

    // Scoped status for non-admin users without status.view:
    // Exposes VPN server connectivity basics and ONLY the caller's own clients/peers & quota.
    const runtime = await getWireGuardRuntimeStatus(db.serverSettings.interfaceName);
    const nowSec = Math.floor(Date.now() / 1000);
    const peerByKey = new Map(runtime.peers.map((p) => [p.publicKey, p]));
    const myClients = db.clients.filter((c) => c.ownerId === actor.uid);
    const actorGroup = resolveUserGroup(db, actor);

    let connectedPeers = 0;
    let totalTransferRx = 0;
    let totalTransferTx = 0;
    let delegatedIpv4Subnets = 0;
    let delegatedIpv6Subnets = 0;

    const ownPeers = myClients.map((c) => {
      const live = peerByKey.get(c.publicKey);
      const latestHandshake = live?.latestHandshake || 0;
      const connected = latestHandshake > 0 && nowSec - latestHandshake <= 180;
      const transferRx = live ? live.transferRx : c.transferRx || 0;
      const transferTx = live ? live.transferTx : c.transferTx || 0;

      if (connected) connectedPeers += 1;
      totalTransferRx += transferRx;
      totalTransferTx += transferTx;
      delegatedIpv4Subnets += parseIpv4SubnetList(c.ipv4RoutedSubnets || '').length;
      delegatedIpv6Subnets += parseIpv6SubnetList(c.ipv6RoutedSubnets || '').length;

      return {
        clientId: c.id,
        clientName: c.name,
        publicKey: c.publicKey,
        endpoint: live?.endpoint || '',
        latestHandshake,
        connected,
        transferRx,
        transferTx,
      };
    });

    const enabledClients = myClients.filter((c) => c.enabled).length;
    const maxConnections = actorGroup.maxConnections;

    res.json({
      scope: 'user',
      checkedAt: new Date().toISOString(),
      wireguard: {
        runtimeEnabled: runtime.runtimeEnabled,
        interfaceUp: runtime.interfaceUp,
        desiredState: runtime.service.desiredState,
        interfaceName: db.serverSettings.interfaceName,
        listenPort: db.serverSettings.listenPort,
        endpoint: db.serverSettings.endpoint,
        mtu: db.serverSettings.mtu,
        ipv6Enabled: db.serverSettings.ipv6Enabled,
        peers: ownPeers,
      },
      summary: {
        totalClients: myClients.length,
        enabledClients,
        disabledClients: myClients.length - enabledClients,
        connectedPeers,
        totalTransferRx,
        totalTransferTx,
        delegatedIpv4Subnets,
        delegatedIpv6Subnets,
        maxConnections,
        remainingConnections:
          maxConnections === null ? null : Math.max(0, maxConnections - myClients.length),
      },
    });
  });

  app.get('/api/v1/clients', requireApiKey, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const canManageAll = userHasPermission(db, actor, 'clients.manage_all');
    const requestedScope = req.query.scope === 'mine' ? 'mine' : req.query.scope === 'all' ? 'all' : null;
    const effectiveScope = canManageAll ? (requestedScope ?? 'all') : 'mine';

    const visibleClients =
      effectiveScope === 'all'
        ? db.clients
        : db.clients.filter((c) => c.ownerId === actor.uid);

    const runtime = await getWireGuardRuntimeStatus(db.serverSettings.interfaceName);
    const nowSec = Math.floor(Date.now() / 1000);
    const peerByKey = new Map(runtime.peers.map((p) => [p.publicKey, p]));

    const clients = visibleClients.map((c) => {
      const live = peerByKey.get(c.publicKey);
      const latestHandshake = live?.latestHandshake || 0;
      const connected = latestHandshake > 0 && nowSec - latestHandshake <= 180;
      return {
        ...enrichClientWithGateway(db, c),
        status: {
          connected,
          latestHandshake,
          endpoint: live?.endpoint || '',
          transferRx: live ? live.transferRx : c.transferRx || 0,
          transferTx: live ? live.transferTx : c.transferTx || 0,
        },
      };
    });

    res.json({
      scope: effectiveScope,
      total: clients.length,
      clients,
    });
  });

  app.get('/api/v1/clients/:id', requireApiKey, async (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const client = db.clients.find((c) => c.id === req.params.id);
    if (!client) {
      res.status(404).json({ error: 'Client nicht gefunden.' });
      return;
    }

    const canManageAll = userHasPermission(db, actor, 'clients.manage_all');
    if (client.ownerId !== actor.uid && !canManageAll) {
      res.status(403).json({ error: 'Keine Berechtigung für diesen Client.' });
      return;
    }

    const runtime = await getWireGuardRuntimeStatus(db.serverSettings.interfaceName);
    const nowSec = Math.floor(Date.now() / 1000);
    const live = runtime.peers.find((p) => p.publicKey === client.publicKey);
    const latestHandshake = live?.latestHandshake || 0;
    const connected = latestHandshake > 0 && nowSec - latestHandshake <= 180;

    res.json({
      client: {
        ...enrichClientWithGateway(db, client),
        status: {
          connected,
          latestHandshake,
          endpoint: live?.endpoint || '',
          transferRx: live ? live.transferRx : client.transferRx || 0,
          transferTx: live ? live.transferTx : client.transferTx || 0,
        },
      },
    });
  });

  app.get('/api/v1/clients/:id/config', requireApiKey, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const client = db.clients.find((c) => c.id === req.params.id);
    if (!client) {
      res.status(404).json({ error: 'Client nicht gefunden.' });
      return;
    }

    const canManageAll = userHasPermission(db, actor, 'clients.manage_all');
    if (client.ownerId !== actor.uid && !canManageAll) {
      res.status(403).json({ error: 'Keine Berechtigung für diesen Client.' });
      return;
    }

    const profile = req.query.profile === 'fritzbox' ? 'fritzbox' : 'standard';
    const config = renderClientWireGuardConfig(client, db.serverSettings, { profile });
    const safeName =
      client.name.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || client.id;
    const filename = profile === 'fritzbox' ? `${safeName}-fritzbox.conf` : `${safeName}.conf`;

    if (req.query.format === 'json') {
      res.json({
        id: client.id,
        name: client.name,
        profile,
        filename,
        config,
      });
      return;
    }

    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `inline; filename="${filename}"`);
    res.send(config);
  });

  app.post('/api/v1/clients', requireApiKey, handleCreateClient('api'));
  app.patch('/api/v1/clients/:id', requireApiKey, handleUpdateClient('api'));
  app.put('/api/v1/clients/:id', requireApiKey, handleUpdateClient('api'));
  app.delete('/api/v1/clients/:id', requireApiKey, handleDeleteClient('api'));

  // OIDC Authorization URL Builder (with PKCE S256 & CSRF state)
  app.post('/api/oidc/auth-url', async (req, res) => {
    try {
      const db = loadDb();
      const { issuerUrl, clientId, redirectUri } = req.body as {
        issuerUrl?: string;
        clientId?: string;
        redirectUri?: string;
      };

      const resolvedIssuer = (issuerUrl || db.authConfig.ssoIssuerUrl || '').trim();
      const resolvedClientId = (clientId || db.authConfig.ssoClientId || '').trim();

      if (!resolvedIssuer || !resolvedClientId || !redirectUri) {
        res.status(400).json({ error: 'OIDC Issuer-URL, Client-ID und Redirect-URI sind erforderlich.' });
        return;
      }

      const normalizedIssuer = resolvedIssuer.replace(/\/+$/, '');
      let authorizationEndpoint = `${normalizedIssuer}/protocol/openid-connect/auth`;

      try {
        const discovery = await fetchOidcDiscovery(normalizedIssuer);
        if (discovery.authorization_endpoint) {
          authorizationEndpoint = discovery.authorization_endpoint;
        }
      } catch {
        // Fallback if discovery URL is unreachable
      }

      cleanupExpiredOidcStates();
      const state = crypto.randomBytes(16).toString('hex');
      const codeVerifier = crypto.randomBytes(32).toString('base64url');
      const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

      if (pendingOidcStates.size > 200) {
        const oldestKey = pendingOidcStates.keys().next().value;
        if (oldestKey) pendingOidcStates.delete(oldestKey);
      }
      pendingOidcStates.set(state, {
        state,
        codeVerifier,
        redirectUri,
        issuerUrl: normalizedIssuer,
        clientId: resolvedClientId,
        expiresAt: Date.now() + 10 * 60 * 1000,
      });

      const params = new URLSearchParams({
        client_id: resolvedClientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid profile email',
        state,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
      });

      res.json({ url: `${authorizationEndpoint}?${params.toString()}`, state });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'OIDC URL Fehler' });
    }
  });

  // OIDC Popup / Redirect Callback Handler
  app.get(['/auth/oidc/callback', '/auth/oidc/callback/'], (req, res) => {
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const state = typeof req.query.state === 'string' ? req.query.state : '';
    const error = typeof req.query.error === 'string' ? req.query.error : '';

    const payload = JSON.stringify({
      type: error ? 'OIDC_AUTH_ERROR' : 'OIDC_AUTH_SUCCESS',
      code,
      state,
      error,
    });
    const fallbackParams = new URLSearchParams();
    if (error) {
      fallbackParams.set('oidc_error', error);
    } else if (code && state) {
      fallbackParams.set('oidc_code', code);
      fallbackParams.set('oidc_state', state);
    }
    const fallbackUrl = fallbackParams.toString() ? `/?${fallbackParams.toString()}` : '/';

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html>
<html lang="de">
  <head><meta charset="utf-8" /><title>SSO Anmeldung</title></head>
  <body style="font-family: sans-serif; padding: 24px; color: #0f172a;">
    <p>${error ? 'SSO Anmeldung abgebrochen oder fehlgeschlagen.' : 'SSO Anmeldung erfolgreich. Dieses Fenster schließt sich automatisch.'}</p>
    <script>
      if (window.opener) {
        window.opener.postMessage(${payload}, window.location.origin);
        window.close();
      } else {
        window.location.href = ${JSON.stringify(fallbackUrl)};
      }
    </script>
  </body>
</html>`);
  });

  if (process.env.NODE_ENV === 'production') {
    const distPath = path.resolve(APP_ROOT, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`WireGate server listening on http://0.0.0.0:${PORT}`);
  });

  const handleShutdown = () => {
    stopWireGuardWatchdog();
    void flushDatabaseWrites()
      .catch(() => {})
      .finally(() => closeDatabaseConnections())
      .finally(() => {
        process.exit(0);
      });
  };
  process.once('SIGTERM', handleShutdown);
  process.once('SIGINT', handleShutdown);
}

startServer().catch((err) => {
  console.error('Failed to start WireGate server:', err);
  process.exit(1);
});
