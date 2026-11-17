import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import fs from 'fs';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  allocateNextIpv6Subnet,
  appendAuditLog,
  buildNatHooks,
  computeClientIpv4,
  computeClientIpv6,
  generateKeypair,
  generatePresharedKey,
  generateSafeId,
  getConfigYamlState,
  hashPassword,
  isInitialSetupRequired,
  isValidIpv6UlaCidr,
  loadDb,
  parseIpv6SubnetList,
  saveDb,
  signSessionToken,
  syncFromYamlIfChanged,
  toPublicUser,
  validateIpv6ClientSubnetCidr,
  verifyPassword,
  verifySessionToken,
  type StoredUser,
  type UserRole,
  type UserStatus,
} from './server/store.ts';
import { getWireGuardRuntimeStatus, syncWireGuardRuntime } from './server/wgRuntime.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.basename(__dirname) === 'dist' ? path.resolve(__dirname, '..') : __dirname;
const PORT = Number(process.env.PORT) || 3000;
const BOOTSTRAP_ADMIN_EMAIL = 'guenther.mario@gmail.com';

// Load Firebase projectId for verifying Google SSO ID tokens
let firebaseProjectId = '';
try {
  const fbCfgPath = path.resolve(APP_ROOT, 'firebase-applet-config.json');
  if (fs.existsSync(fbCfgPath)) {
    const fbCfg = JSON.parse(fs.readFileSync(fbCfgPath, 'utf-8')) as { projectId?: string };
    firebaseProjectId = fbCfg.projectId || '';
  }
} catch {
  firebaseProjectId = '';
}

// Cached Google X.509 certificates for Firebase ID token verification
let cachedCerts: { certs: Record<string, string>; expiresAt: number } | null = null;

async function getGoogleFirebaseCerts(): Promise<Record<string, string>> {
  if (cachedCerts && Date.now() < cachedCerts.expiresAt) {
    return cachedCerts.certs;
  }
  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  );
  if (!res.ok) {
    throw new Error('Google Signatur-Zertifikate konnten nicht abgerufen werden.');
  }
  const certs = (await res.json()) as Record<string, string>;
  const cacheControl = res.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/);
  const maxAgeSec = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 3600;
  cachedCerts = {
    certs,
    expiresAt: Date.now() + maxAgeSec * 1000,
  };
  return certs;
}

interface VerifiedFirebaseToken {
  uid: string;
  email: string;
  emailVerified: boolean;
  name?: string;
  picture?: string;
  providerId: string;
}

async function verifyFirebaseIdToken(idToken: string): Promise<VerifiedFirebaseToken> {
  const segments = idToken.split('.');
  if (segments.length !== 3) {
    throw new Error('Ungültiges Firebase ID-Token.');
  }
  const [headerB64, payloadB64, sigB64] = segments;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8')) as {
    alg?: string;
    kid?: string;
  };
  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8')) as {
    aud?: string;
    iss?: string;
    sub?: string;
    exp?: number;
    iat?: number;
    email?: string;
    email_verified?: boolean;
    name?: string;
    picture?: string;
    firebase?: { sign_in_provider?: string };
  };

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Ungültiger JWT-Algorithmus.');
  }
  const certs = await getGoogleFirebaseCerts();
  const cert = certs[header.kid];
  if (!cert) {
    throw new Error('Unbekannte Signatur-Key-ID.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  const isValidSig = verifier.verify(cert, Buffer.from(sigB64, 'base64url'));
  if (!isValidSig) {
    throw new Error('Ungültige Token-Signatur.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp <= nowSec) {
    throw new Error('SSO-Token ist abgelaufen.');
  }
  if (firebaseProjectId) {
    if (
      payload.aud !== firebaseProjectId ||
      payload.iss !== `https://securetoken.google.com/${firebaseProjectId}`
    ) {
      throw new Error('Token gehört nicht zu diesem Projekt.');
    }
  }
  if (!payload.sub || !payload.email || !payload.email_verified) {
    throw new Error('Verifizierte E-Mail-Adresse erforderlich.');
  }

  return {
    uid: payload.sub,
    email: payload.email.trim().toLowerCase(),
    emailVerified: true,
    name: payload.name,
    picture: payload.picture,
    providerId: payload.firebase?.sign_in_provider || 'google.com',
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

  // Ensure DB is initialized on startup (creates Default Admin "admin" / "Admin!2026" and wiregate.yaml)
  const initialDb = loadDb();
  void syncWireGuardRuntime(initialDb);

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
    (req as express.Request & { currentUser: StoredUser }).currentUser = user;
    next();
  };

  const requireAdmin: express.RequestHandler = (req, res, next) => {
    const user = (req as express.Request & { currentUser?: StoredUser }).currentUser;
    if (!user || user.role !== 'admin') {
      res.status(403).json({ error: 'Administratorrechte erforderlich.' });
      return;
    }
    next();
  };

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'wiregate-control-plane' });
  });

  // Public Auth Configuration for Login Screen & First-Run Setup Wizard
  app.get('/api/auth/config', (_req, res) => {
    const db = loadDb();
    const adminUser = db.users.find((u) => u.uid === 'usr_default_admin');
    const showDefaultHint = Boolean(adminUser?.mustChangePassword);
    res.json({
      ...db.authConfig,
      needsSetup: isInitialSetupRequired(db),
      showDefaultHint,
    });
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

    const { username, displayName, email, password, endpoint, listenPort } = req.body as {
      username?: string;
      displayName?: string;
      email?: string;
      password?: string;
      endpoint?: string;
      listenPort?: number;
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

    const now = new Date().toISOString();
    const uid = generateSafeId('usr_admin');
    const { salt, hash } = hashPassword(password);

    const adminUser: StoredUser = {
      uid,
      username: cleanUsername,
      email: cleanEmail,
      displayName: cleanDisplayName,
      role: 'admin',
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

    appendAuditLog(
      db,
      uid,
      cleanEmail,
      'INITIAL_SETUP_COMPLETED',
      uid,
      `Ersteinrichtung abgeschlossen: Administrator "${cleanUsername}" angelegt${
        serverChanged ? ` (Endpunkt: ${db.serverSettings.endpoint}:${db.serverSettings.listenPort})` : ''
      }`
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

    const { displayName, email, password } = req.body as {
      displayName?: string;
      email?: string;
      password?: string;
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
    const newUser: StoredUser = {
      uid,
      username: cleanEmail,
      email: cleanEmail,
      displayName: cleanName,
      role: 'user',
      status: 'active',
      maxConnections: db.serverSettings.defaultConnectionLimit,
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
      uid,
      cleanEmail,
      'LOCAL_REGISTER',
      uid,
      `Lokale Selbstregistrierung (Limit: ${newUser.maxConnections})`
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

  // Google SSO Login (verifies Firebase Google ID token against Google certs)
  app.post('/api/auth/sso/google', async (req, res) => {
    try {
      const db = loadDb();
      if (isInitialSetupRequired(db)) {
        res.status(403).json({
          error: 'Bitte schließe zuerst die Ersteinrichtung über den Einrichtungsassistenten ab.',
        });
        return;
      }
      const { idToken } = req.body as { idToken?: string };
      if (!idToken) {
        res.status(400).json({ error: 'Firebase ID-Token fehlt.' });
        return;
      }

      const verified = await verifyFirebaseIdToken(idToken);
      const isBootstrap = verified.email === BOOTSTRAP_ADMIN_EMAIL;

      if (!db.authConfig.ssoEnabled || !db.authConfig.googleSsoEnabled) {
        res.status(403).json({
          error: 'Google SSO ist deaktiviert. Ein Administrator muss SSO zunächst unter „Auth & Audit“ aktivieren.',
        });
        return;
      }

      const now = new Date().toISOString();
      let user = db.users.find(
        (u) => u.uid === verified.uid || u.email.toLowerCase() === verified.email
      );

      if (user) {
        if (user.status === 'suspended') {
          res.status(403).json({ error: 'Dieses Benutzerkonto ist gesperrt.' });
          return;
        }
        user.displayName = (verified.name || user.displayName).slice(0, 100);
        if (verified.picture) user.photoURL = verified.picture;
        user.lastLoginAt = now;
        user.updatedAt = now;
        appendAuditLog(db, user.uid, user.email, 'SSO_LOGIN', user.uid, `Anmeldung über Google SSO`);
        saveDb(db);
      } else {
        const invite = db.invites.find(
          (i) => i.email.toLowerCase() === verified.email && !i.claimed
        );

        if (!isBootstrap && !invite && !db.serverSettings.ssoAutoProvision) {
          res.status(403).json({
            error: 'Automatische SSO-Registrierung ist deaktiviert. Bitte wende dich an einen Administrator.',
          });
          return;
        }

        const allowedDomains = db.serverSettings.ssoAllowedDomains
          .split(',')
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean);
        const domain = verified.email.split('@')[1] || '';
        if (!isBootstrap && !invite && allowedDomains.length > 0 && !allowedDomains.includes(domain)) {
          res.status(403).json({
            error: `Die Domain "@${domain}" ist für SSO nicht freigegeben.`,
          });
          return;
        }

        const role: UserRole = isBootstrap ? 'admin' : invite?.role || 'user';
        const maxConnections = invite
          ? invite.maxConnections
          : db.serverSettings.defaultConnectionLimit;

        user = {
          uid: verified.uid,
          username: verified.email,
          email: verified.email,
          displayName: (verified.name || verified.email.split('@')[0]).slice(0, 100),
          photoURL: verified.picture,
          role,
          status: 'active',
          maxConnections,
          ssoProvider: 'google.com',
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
          `Erstanmeldung über Google SSO (Gruppe: ${role}, Limit: ${maxConnections})`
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
        error: err instanceof Error ? err.message : 'Google SSO Verifizierung fehlgeschlagen.',
      });
    }
  });

  app.post('/api/auth/logout', (_req, res) => {
    res.clearCookie('wg_session', { path: '/', sameSite: 'none', secure: true });
    res.json({ ok: true });
  });

  // WireGuard Clients API
  app.get('/api/clients', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const scope = req.query.scope === 'all' && actor.role === 'admin' ? 'all' : 'mine';
    const clients =
      scope === 'all'
        ? db.clients
        : db.clients.filter((c) => c.ownerId === actor.uid);
    res.json({ clients });
  });

  app.post('/api/clients', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    if (actor.status !== 'active') {
      res.status(403).json({ error: 'Dein Konto ist gesperrt.' });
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
      ipv6RoutedSubnets?: string;
      assignIpv6Subnet?: boolean;
      ipv6SubnetPrefixLength?: number;
    };

    const cleanName = (name || '').trim().slice(0, 64);
    if (!cleanName) {
      res.status(400).json({ error: 'Bitte gib einen Verbindungsnamen an.' });
      return;
    }

    if (actor.role !== 'admin' && (Boolean(ipv6RoutedSubnets?.trim()) || Boolean(assignIpv6Subnet))) {
      res.status(403).json({ error: 'Nur Administratoren dürfen ganze IPv6-Subnetze zuweisen.' });
      return;
    }

    let resolvedSubnets = '';
    if (actor.role === 'admin') {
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
        resolvedSubnets = canonicalized.join(', ');
      } else if (assignIpv6Subnet) {
        const reqPrefix = Number(ipv6SubnetPrefixLength);
        if (
          ipv6SubnetPrefixLength !== undefined &&
          (!Number.isInteger(reqPrefix) || reqPrefix < 56 || reqPrefix > 64)
        ) {
          res.status(400).json({
            error: 'Subnetz-Präfixlänge muss zwischen /56 und /64 liegen.',
          });
          return;
        }
        resolvedSubnets = allocateNextIpv6Subnet(
          db.serverSettings.ipv6DelegationPrefix,
          db.clients,
          Number.isInteger(reqPrefix) ? reqPrefix : 64
        );
      }
    }

    const owner =
      actor.role === 'admin' && targetUid
        ? db.users.find((u) => u.uid === targetUid)
        : actor;

    if (!owner) {
      res.status(404).json({ error: 'Zielbenutzer nicht gefunden.' });
      return;
    }

    const currentOwnerCount = db.clients.filter((c) => c.ownerId === owner.uid).length;
    if (actor.role !== 'admin' && currentOwnerCount >= owner.maxConnections) {
      res.status(403).json({
        error: `Verbindungslimit erreicht (${currentOwnerCount}/${owner.maxConnections}).`,
      });
      return;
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
      ipv6Address,
      ipv6RoutedSubnets: resolvedSubnets,
      publicKey: keypair.publicKey,
      privateKey: keypair.privateKey,
      presharedKey: psk,
      allowedIPs: (allowedIPs || '').trim().slice(0, 200) || db.serverSettings.defaultAllowedIPs,
      dns: (dns ?? db.serverSettings.dns).trim().slice(0, 120),
      persistentKeepalive: Math.max(
        0,
        Math.min(300, Math.round(persistentKeepalive ?? db.serverSettings.persistentKeepalive))
      ),
      notes: (notes || '').trim().slice(0, 240),
      transferRx: 0,
      transferTx: 0,
      createdAt: now,
      updatedAt: now,
    };

    db.clients.unshift(client);
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'CLIENT_CREATED',
      client.id,
      `Client "${client.name}" (${ipv4Address}${ipv6Address ? `, ${ipv6Address}` : ''}${
        resolvedSubnets ? `, Subnetz: ${resolvedSubnets}` : ''
      }) für ${owner.email} erstellt`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);

    res.status(201).json({ client });
  });

  app.patch('/api/clients/:id', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const client = db.clients.find((c) => c.id === req.params.id);
    if (!client) {
      res.status(404).json({ error: 'Client nicht gefunden.' });
      return;
    }
    if (actor.role !== 'admin' && client.ownerId !== actor.uid) {
      res.status(403).json({ error: 'Keine Berechtigung für diesen Client.' });
      return;
    }

    const {
      name,
      enabled,
      allowedIPs,
      dns,
      persistentKeepalive,
      notes,
      regenerateKeys,
      ipv6RoutedSubnets,
    } = req.body as {
      name?: string;
      enabled?: boolean;
      allowedIPs?: string;
      dns?: string;
      persistentKeepalive?: number;
      notes?: string;
      regenerateKeys?: boolean;
      ipv6RoutedSubnets?: string;
    };

    if (typeof ipv6RoutedSubnets === 'string') {
      const normalized = parseIpv6SubnetList(ipv6RoutedSubnets);
      const nextSubnets = normalized.join(', ');
      if (actor.role !== 'admin' && nextSubnets !== (client.ipv6RoutedSubnets || '')) {
        res.status(403).json({ error: 'Nur Administratoren dürfen geroutete IPv6-Subnetze ändern.' });
        return;
      }
      if (actor.role === 'admin') {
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
        client.ipv6RoutedSubnets = canonicalized.join(', ');
      }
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

    if (regenerateKeys) {
      const next = generateKeypair();
      client.publicKey = next.publicKey;
      client.privateKey = next.privateKey;
    }

    client.updatedAt = new Date().toISOString();
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      regenerateKeys
        ? 'CLIENT_KEYS_ROTATED'
        : typeof enabled === 'boolean' && name === undefined && ipv6RoutedSubnets === undefined
          ? enabled
            ? 'CLIENT_ENABLED'
            : 'CLIENT_DISABLED'
          : 'CLIENT_UPDATED',
      client.id,
      `Client "${client.name}" (${client.ipv4Address}${
        client.ipv6RoutedSubnets ? `, Subnetz: ${client.ipv6RoutedSubnets}` : ''
      }) aktualisiert`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);

    res.json({ client });
  });

  app.delete('/api/clients/:id', requireAuth, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const idx = db.clients.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Client nicht gefunden.' });
      return;
    }
    const client = db.clients[idx];
    if (actor.role !== 'admin' && client.ownerId !== actor.uid) {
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
      `Client "${client.name}" (${client.ipv4Address}) gelöscht`
    );
    saveDb(db);
    void syncWireGuardRuntime(db);
    res.json({ ok: true });
  });

  // Admin: Users & Invites
  app.get('/api/admin/users', requireAuth, requireAdmin, (_req, res) => {
    const db = loadDb();
    res.json({
      users: db.users.map((u) => toPublicUser(db, u)),
      invites: db.invites,
    });
  });

  app.post('/api/admin/users/local', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { displayName, email, password, role, maxConnections } = req.body as {
      displayName?: string;
      email?: string;
      password?: string;
      role?: UserRole;
      maxConnections?: number;
    };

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

    const now = new Date().toISOString();
    const uid = generateSafeId('usr');
    const { salt, hash } = hashPassword(password);
    const assignedRole: UserRole = role === 'admin' ? 'admin' : 'user';
    const limit = Math.max(0, Math.min(100, Math.round(maxConnections ?? db.serverSettings.defaultConnectionLimit)));

    const newUser: StoredUser = {
      uid,
      username: cleanEmail,
      email: cleanEmail,
      displayName: cleanName,
      role: assignedRole,
      status: 'active',
      maxConnections: limit,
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
      `Lokaler Benutzer "${cleanName}" (${cleanEmail}, Gruppe: ${assignedRole}, Limit: ${limit}) angelegt`
    );
    saveDb(db);

    res.status(201).json({ user: toPublicUser(db, newUser) });
  });

  app.patch('/api/admin/users/:uid', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const target = db.users.find((u) => u.uid === req.params.uid);
    if (!target) {
      res.status(404).json({ error: 'Benutzer nicht gefunden.' });
      return;
    }

    const { role, status, maxConnections, newPassword } = req.body as {
      role?: UserRole;
      status?: UserStatus;
      maxConnections?: number;
      newPassword?: string;
    };

    if (target.uid === actor.uid && role && role !== 'admin') {
      res.status(400).json({ error: 'Eigene Admin-Rechte können nicht entzogen werden.' });
      return;
    }
    if (target.uid === actor.uid && status && status !== 'active') {
      res.status(400).json({ error: 'Das eigene Konto kann nicht gesperrt werden.' });
      return;
    }

    if (role === 'admin' || role === 'user') target.role = role;
    if (status === 'active' || status === 'suspended') target.status = status;
    if (typeof maxConnections === 'number') {
      target.maxConnections = Math.max(0, Math.min(100, Math.round(maxConnections)));
    }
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

    target.updatedAt = new Date().toISOString();
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'USER_UPDATED',
      target.uid,
      `${target.email}: Gruppe=${target.role}, Status=${target.status}, Limit=${target.maxConnections}`
    );
    saveDb(db);
    res.json({ user: toPublicUser(db, target) });
  });

  app.delete('/api/admin/users/:uid', requireAuth, requireAdmin, (req, res) => {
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

  app.post('/api/admin/invites', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { email, role, maxConnections } = req.body as {
      email?: string;
      role?: UserRole;
      maxConnections?: number;
    };

    const cleanEmail = (email || '').trim().toLowerCase();
    if (!cleanEmail.includes('@')) {
      res.status(400).json({ error: 'Bitte eine gültige E-Mail-Adresse eingeben.' });
      return;
    }

    const now = new Date().toISOString();
    const invite = {
      id: generateSafeId('inv'),
      email: cleanEmail,
      role: role === 'admin' ? ('admin' as const) : ('user' as const),
      maxConnections: Math.max(0, Math.min(100, Math.round(maxConnections ?? db.serverSettings.defaultConnectionLimit))),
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
      `SSO-Einladung für ${cleanEmail} (Gruppe: ${invite.role}, Limit: ${invite.maxConnections})`
    );
    saveDb(db);
    res.status(201).json({ invite });
  });

  app.delete('/api/admin/invites/:id', requireAuth, requireAdmin, (req, res) => {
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
  app.get('/api/admin/server', requireAuth, requireAdmin, (_req, res) => {
    const db = loadDb();
    res.json({
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
    });
  });

  app.put('/api/admin/server', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { settings, secrets, autoGenerateNatHooks } = req.body as {
      settings: Partial<typeof db.serverSettings>;
      secrets: Partial<typeof db.serverSecrets>;
      autoGenerateNatHooks?: boolean;
    };

    const nextIpv6Enabled = settings.ipv6Enabled ?? db.serverSettings.ipv6Enabled;
    const nextIpv6Cidr = (settings.ipv6Cidr ?? db.serverSettings.ipv6Cidr).trim();
    const nextDelegationPrefix = (
      settings.ipv6DelegationPrefix ?? db.serverSettings.ipv6DelegationPrefix
    ).trim();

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
      ipv6Enabled: nextIpv6Enabled,
      ipv6Cidr: nextIpv6Cidr,
      ipv6DelegationPrefix: nextDelegationPrefix || 'fd00:8:1::/48',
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
      `Server gespeichert (Endpunkt: ${db.serverSettings.endpoint}:${db.serverSettings.listenPort}, IPv6: ${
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

  app.post('/api/admin/server/apply-limit', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const actor = (req as express.Request & { currentUser: StoredUser }).currentUser;
    const { limit } = req.body as { limit?: number };
    const clamped = Math.max(0, Math.min(100, Math.round(Number(limit ?? db.serverSettings.defaultConnectionLimit))));

    for (const u of db.users) {
      if (u.role === 'user') {
        u.maxConnections = clamped;
        u.updatedAt = new Date().toISOString();
      }
    }
    appendAuditLog(
      db,
      actor.uid,
      actor.email,
      'GLOBAL_LIMIT_APPLIED',
      'users',
      `Standard-Verbindungslimit (${clamped}) auf alle Benutzer der User-Gruppe angewendet`
    );
    saveDb(db);
    res.json({ ok: true });
  });

  // Admin: Auth Config (Local & SSO toggles)
  app.put('/api/admin/auth-config', requireAuth, requireAdmin, (req, res) => {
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
      ...authConfig,
      ssoEnabled: nextSsoEnabled,
      localAuthEnabled: nextLocalEnabled,
      localMinPasswordLength: Math.max(6, Math.min(32, Math.round(Number(authConfig.localMinPasswordLength ?? db.authConfig.localMinPasswordLength)))),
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

  app.get('/api/admin/audit-logs', requireAuth, requireAdmin, (_req, res) => {
    const db = loadDb();
    res.json({ auditLogs: db.auditLogs.slice(0, 150) });
  });

  app.get('/api/admin/config-yaml', requireAuth, requireAdmin, (_req, res) => {
    const state = getConfigYamlState();
    res.json(state);
  });

  app.get('/api/admin/wireguard-status', requireAuth, requireAdmin, async (_req, res) => {
    const db = loadDb();
    const status = await getWireGuardRuntimeStatus(db.serverSettings.interfaceName);
    res.json(status);
  });

  app.post('/api/admin/config-yaml/reload', requireAuth, requireAdmin, (_req, res) => {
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

  // External OIDC Authorization URL Builder
  app.post('/api/oidc/auth-url', async (req, res) => {
    try {
      const { issuerUrl, clientId, redirectUri, state } = req.body as {
        issuerUrl?: string;
        clientId?: string;
        redirectUri?: string;
        state?: string;
      };

      if (!issuerUrl || !clientId || !redirectUri) {
        res.status(400).json({ error: 'issuerUrl, clientId und redirectUri sind erforderlich.' });
        return;
      }

      const normalizedIssuer = issuerUrl.replace(/\/+$/, '');
      let authorizationEndpoint = `${normalizedIssuer}/protocol/openid-connect/auth`;

      try {
        const discoveryRes = await fetch(`${normalizedIssuer}/.well-known/openid-configuration`);
        if (discoveryRes.ok) {
          const discovery = (await discoveryRes.json()) as { authorization_endpoint?: string };
          if (discovery.authorization_endpoint) {
            authorizationEndpoint = discovery.authorization_endpoint;
          }
        }
      } catch {
        // Fallback if discovery URL is unreachable
      }

      const params = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid profile email',
        state: state || crypto.randomBytes(8).toString('hex'),
      });

      res.json({ url: `${authorizationEndpoint}?${params.toString()}` });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'OIDC URL Fehler' });
    }
  });

  // OIDC Popup Callback Handler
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

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html>
<html lang="de">
  <head><meta charset="utf-8" /><title>SSO Anmeldung</title></head>
  <body style="font-family: sans-serif; padding: 24px; color: #0f172a;">
    <p>${error ? 'SSO Anmeldung abgebrochen oder fehlgeschlagen.' : 'SSO Anmeldung erfolgreich. Dieses Fenster schließt sich automatisch.'}</p>
    <script>
      if (window.opener) {
        window.opener.postMessage(${payload}, '*');
        window.close();
      } else {
        window.location.href = '/';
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
}

startServer().catch((err) => {
  console.error('Failed to start WireGate server:', err);
  process.exit(1);
});
