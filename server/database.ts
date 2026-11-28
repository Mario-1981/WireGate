import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';
import mysql, { type Pool, type PoolConnection, type RowDataPacket } from 'mysql2/promise';
import type {
  PermissionKey,
  StoredApiToken,
  StoredAuditLog,
  StoredAuthConfig,
  StoredClient,
  StoredFirewallConfig,
  StoredInternetGateway,
  StoredInvite,
  StoredIpPool,
  StoredServerSecrets,
  StoredServerSettings,
  StoredUser,
  StoredUserGroup,
  UserRole,
  UserStatus,
  WireGateDatabase,
} from './store.ts';

export type DatabaseEngine = 'sqlite' | 'mariadb';

export interface MariaDbConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  ssl: boolean;
}

export interface MariaDbPublicConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  hasPassword: boolean;
  ssl: boolean;
}

export interface DatabaseRecordCounts {
  groups: number;
  users: number;
  invites: number;
  clients: number;
  internetGateways?: number;
  apiTokens: number;
  auditLogs: number;
  firewallRules: number;
}

export interface DatabaseMigrationSummary {
  from: DatabaseEngine;
  to: DatabaseEngine;
  mode: 'copy' | 'use-existing';
  migratedAt: string;
  actorEmail: string;
  counts: DatabaseRecordCounts;
}

export interface DatabaseRuntimeConfig {
  engine: DatabaseEngine;
  sqlitePath: string;
  mariadb: MariaDbConfig;
  lastMigration: DatabaseMigrationSummary | null;
  updatedAt: string;
  updatedBy: string;
}

export interface SqliteFileStats {
  path: string;
  exists: boolean;
  sizeBytes: number;
  hasExistingData: boolean;
  existingCounts: DatabaseRecordCounts | null;
}

export interface DatabaseStatusInfo {
  engine: DatabaseEngine;
  sqlite: SqliteFileStats;
  mariadb: MariaDbPublicConfig & {
    configured: boolean;
    connected: boolean;
    serverVersion: string | null;
    lastWriteError: string | null;
    pendingWrites: number;
  };
  activeCounts: DatabaseRecordCounts;
  lastMigration: DatabaseMigrationSummary | null;
  legacyJsonBackupPresent: boolean;
  envOverridesActive: boolean;
  updatedAt: string;
  updatedBy: string;
}

export interface MariaDbTestResult {
  ok: boolean;
  serverVersion: string | null;
  latencyMs: number;
  hasExistingData: boolean;
  existingCounts: DatabaseRecordCounts | null;
  error?: string;
}

export interface DatabaseMigrationResult {
  ok: boolean;
  from: DatabaseEngine;
  to: DatabaseEngine;
  mode: 'copy' | 'use-existing';
  counts: DatabaseRecordCounts;
  status: DatabaseStatusInfo;
}

const META_KEYS = [
  'sessionSecret',
  'serverSettings',
  'serverSecrets',
  'authConfig',
  'ipPool',
  'firewall',
  'internetGateways',
] as const;

type MetaKey = (typeof META_KEYS)[number];

const DATABASE_CONFIG_FILENAME = 'database.json';
const DEFAULT_SQLITE_FILENAME = 'wiregate.db';

export function getDatabaseConfigPath(dataDir: string): string {
  return path.join(dataDir, DATABASE_CONFIG_FILENAME);
}

export function getDefaultSqlitePath(dataDir: string): string {
  if (process.env.WIREGATE_SQLITE_PATH && process.env.WIREGATE_SQLITE_PATH.trim()) {
    return path.resolve(process.env.WIREGATE_SQLITE_PATH.trim());
  }
  return path.join(dataDir, DEFAULT_SQLITE_FILENAME);
}

function isConfinedToDir(targetPath: string, baseDir: string): boolean {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedBase, resolvedTarget);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export function resolveSafeSqlitePath(dataDir: string, candidate?: string): string {
  const fallback = getDefaultSqlitePath(dataDir);
  if (!candidate || typeof candidate !== 'string' || !candidate.trim()) {
    return fallback;
  }
  const resolved = path.resolve(candidate.trim());
  // Allow either explicit env-configured path or a file strictly inside DATA_DIR
  if (
    (process.env.WIREGATE_SQLITE_PATH && resolved === path.resolve(process.env.WIREGATE_SQLITE_PATH.trim())) ||
    isConfinedToDir(resolved, dataDir)
  ) {
    return resolved;
  }
  return fallback;
}

export function countDatabaseRecords(db: WireGateDatabase): DatabaseRecordCounts {
  return {
    groups: Array.isArray(db.groups) ? db.groups.length : 0,
    users: Array.isArray(db.users) ? db.users.length : 0,
    invites: Array.isArray(db.invites) ? db.invites.length : 0,
    clients: Array.isArray(db.clients) ? db.clients.length : 0,
    internetGateways: Array.isArray(db.internetGateways) ? db.internetGateways.length : 0,
    apiTokens: Array.isArray(db.apiTokens) ? db.apiTokens.length : 0,
    auditLogs: Array.isArray(db.auditLogs) ? db.auditLogs.length : 0,
    firewallRules: Array.isArray(db.firewall?.rules) ? db.firewall.rules.length : 0,
  };
}

export function toPublicMariaDbConfig(cfg: MariaDbConfig): MariaDbPublicConfig {
  return {
    host: cfg.host,
    port: cfg.port,
    database: cfg.database,
    user: cfg.user,
    hasPassword: Boolean(cfg.password),
    ssl: Boolean(cfg.ssl),
  };
}

export function isMariaDbConfigured(cfg: MariaDbConfig): boolean {
  return Boolean(cfg.host.trim() && cfg.database.trim() && cfg.user.trim());
}

export interface ValidateMariaDbInput {
  host?: unknown;
  port?: unknown;
  database?: unknown;
  user?: unknown;
  password?: unknown;
  clearPassword?: unknown;
  ssl?: unknown;
}

export function validateMariaDbConfig(
  input: ValidateMariaDbInput,
  existing?: MariaDbConfig
): { valid: true; config: MariaDbConfig } | { valid: false; error: string } {
  const host = typeof input.host === 'string' ? input.host.trim() : existing?.host || '';
  if (!host || host.length > 253) {
    return { valid: false, error: 'Bitte gib einen gültigen MariaDB-Host oder eine IP-Adresse an.' };
  }
  if (/[\s\r\n\0'"`;\\]/.test(host)) {
    return { valid: false, error: 'Der MariaDB-Host enthält ungültige Zeichen.' };
  }

  const rawPort =
    input.port !== undefined && input.port !== null && input.port !== ''
      ? Number(input.port)
      : existing?.port || 3306;
  if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
    return { valid: false, error: 'Der MariaDB-Port muss zwischen 1 und 65535 liegen.' };
  }

  const database =
    typeof input.database === 'string' ? input.database.trim() : existing?.database || '';
  if (!database || database.length > 64 || !/^[a-zA-Z0-9_$-]+$/.test(database)) {
    return {
      valid: false,
      error:
        'Der Datenbankname darf nur Buchstaben, Zahlen, Unterstriche, Bindestriche oder $ enthalten (max. 64 Zeichen).',
    };
  }

  const user = typeof input.user === 'string' ? input.user.trim() : existing?.user || '';
  if (!user || user.length > 80 || /[\r\n\0]/.test(user)) {
    return { valid: false, error: 'Bitte gib einen gültigen MariaDB-Benutzernamen an.' };
  }

  let password = existing?.password || '';
  if (input.clearPassword === true) {
    password = '';
  } else if (typeof input.password === 'string' && input.password.length > 0) {
    if (input.password.length > 256 || /[\0]/.test(input.password)) {
      return { valid: false, error: 'Das MariaDB-Passwort ist ungültig (max. 256 Zeichen).' };
    }
    password = input.password;
  }

  const ssl = typeof input.ssl === 'boolean' ? input.ssl : Boolean(existing?.ssl);

  return {
    valid: true,
    config: {
      host,
      port: rawPort,
      database,
      user,
      password,
      ssl,
    },
  };
}

export function hasEnvDatabaseOverrides(): boolean {
  return Boolean(
    process.env.WIREGATE_DB_TYPE?.trim() ||
      process.env.WIREGATE_MARIADB_HOST?.trim() ||
      process.env.WIREGATE_MARIADB_DATABASE?.trim()
  );
}

export function loadDatabaseRuntimeConfig(dataDir: string): DatabaseRuntimeConfig {
  const now = new Date().toISOString();
  const defaultConfig: DatabaseRuntimeConfig = {
    engine: 'sqlite',
    sqlitePath: getDefaultSqlitePath(dataDir),
    mariadb: {
      host: '',
      port: 3306,
      database: 'wiregate',
      user: 'wiregate',
      password: '',
      ssl: false,
    },
    lastMigration: null,
    updatedAt: now,
    updatedBy: 'system',
  };

  const cfgPath = getDatabaseConfigPath(dataDir);
  if (fs.existsSync(cfgPath)) {
    try {
      const raw = fs.readFileSync(cfgPath, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<DatabaseRuntimeConfig>;
      if (parsed && typeof parsed === 'object') {
        if (parsed.engine === 'sqlite' || parsed.engine === 'mariadb') {
          defaultConfig.engine = parsed.engine;
        }
        if (typeof parsed.sqlitePath === 'string') {
          defaultConfig.sqlitePath = resolveSafeSqlitePath(dataDir, parsed.sqlitePath);
        }
        if (parsed.mariadb && typeof parsed.mariadb === 'object') {
          defaultConfig.mariadb = {
            host: typeof parsed.mariadb.host === 'string' ? parsed.mariadb.host : '',
            port:
              typeof parsed.mariadb.port === 'number' &&
              Number.isInteger(parsed.mariadb.port) &&
              parsed.mariadb.port >= 1 &&
              parsed.mariadb.port <= 65535
                ? parsed.mariadb.port
                : 3306,
            database:
              typeof parsed.mariadb.database === 'string' && parsed.mariadb.database.trim()
                ? parsed.mariadb.database.trim()
                : 'wiregate',
            user: typeof parsed.mariadb.user === 'string' ? parsed.mariadb.user : 'wiregate',
            password: typeof parsed.mariadb.password === 'string' ? parsed.mariadb.password : '',
            ssl: Boolean(parsed.mariadb.ssl),
          };
        }
        if (parsed.lastMigration && typeof parsed.lastMigration === 'object') {
          defaultConfig.lastMigration = parsed.lastMigration;
        }
        if (typeof parsed.updatedAt === 'string') {
          defaultConfig.updatedAt = parsed.updatedAt;
        }
        if (typeof parsed.updatedBy === 'string') {
          defaultConfig.updatedBy = parsed.updatedBy;
        }
      }
    } catch {
      // Keep default SQLite config if database.json is malformed
    }
  } else {
    // Only apply env bootstrap defaults when database.json does not yet exist
    const envType = process.env.WIREGATE_DB_TYPE?.trim().toLowerCase();
    if (envType === 'mariadb' || envType === 'sqlite') {
      defaultConfig.engine = envType;
    }
    if (process.env.WIREGATE_MARIADB_HOST?.trim()) {
      defaultConfig.mariadb.host = process.env.WIREGATE_MARIADB_HOST.trim();
    }
    if (process.env.WIREGATE_MARIADB_PORT?.trim()) {
      const p = Number(process.env.WIREGATE_MARIADB_PORT.trim());
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        defaultConfig.mariadb.port = p;
      }
    }
    if (process.env.WIREGATE_MARIADB_DATABASE?.trim()) {
      defaultConfig.mariadb.database = process.env.WIREGATE_MARIADB_DATABASE.trim();
    }
    if (process.env.WIREGATE_MARIADB_USER?.trim()) {
      defaultConfig.mariadb.user = process.env.WIREGATE_MARIADB_USER.trim();
    }
    if (typeof process.env.WIREGATE_MARIADB_PASSWORD === 'string') {
      defaultConfig.mariadb.password = process.env.WIREGATE_MARIADB_PASSWORD;
    }
    if (process.env.WIREGATE_MARIADB_SSL?.trim().toLowerCase() === 'true') {
      defaultConfig.mariadb.ssl = true;
    }
  }

  return defaultConfig;
}

export function saveDatabaseRuntimeConfig(dataDir: string, cfg: DatabaseRuntimeConfig): void {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  const cfgPath = getDatabaseConfigPath(dataDir);
  const tmpPath = `${cfgPath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(cfg, null, 2), { encoding: 'utf-8', mode: 0o600 });
  fs.renameSync(tmpPath, cfgPath);
  try {
    fs.chmodSync(cfgPath, 0o600);
  } catch {
    // Ignore on platforms where chmod is unsupported
  }
}

// ============================================================================
// SQLite Driver (Built-in Node.js node:sqlite DatabaseSync)
// ============================================================================

let activeSqliteHandle: { path: string; conn: DatabaseSync } | null = null;

function ensureSqliteSchema(conn: DatabaseSync): void {
  conn.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = OFF;

    CREATE TABLE IF NOT EXISTS wg_meta (
      key_name TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wg_groups (
      id TEXT PRIMARY KEY,
      sort_order INTEGER NOT NULL DEFAULT 0,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      is_system INTEGER NOT NULL DEFAULT 0,
      is_read_only INTEGER NOT NULL DEFAULT 0,
      permissions_json TEXT NOT NULL,
      max_connections INTEGER,
      max_ipv4_subnet_prefix INTEGER,
      max_ipv6_subnet_prefix INTEGER,
      internet_gateway_id TEXT,
      allowed_internet_gateway_ids TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wg_users (
      uid TEXT PRIMARY KEY,
      sort_order INTEGER NOT NULL DEFAULT 0,
      username TEXT NOT NULL,
      email TEXT NOT NULL,
      display_name TEXT NOT NULL,
      photo_url TEXT,
      role TEXT NOT NULL,
      group_id TEXT,
      status TEXT NOT NULL,
      max_connections INTEGER NOT NULL DEFAULT 4,
      can_request_ipv4_subnets INTEGER,
      max_ipv4_subnet_prefix INTEGER,
      max_ipv6_subnet_prefix INTEGER,
      internet_gateway_id TEXT,
      sso_provider TEXT NOT NULL,
      password_hash TEXT,
      password_salt TEXT,
      must_change_password INTEGER,
      terms_accepted_at TEXT,
      terms_accepted_version INTEGER,
      last_login_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wg_invites (
      id TEXT PRIMARY KEY,
      sort_order INTEGER NOT NULL DEFAULT 0,
      email TEXT NOT NULL,
      role TEXT NOT NULL,
      group_id TEXT,
      max_connections INTEGER NOT NULL DEFAULT 4,
      can_request_ipv4_subnets INTEGER,
      max_ipv4_subnet_prefix INTEGER,
      max_ipv6_subnet_prefix INTEGER,
      claimed INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wg_clients (
      id TEXT PRIMARY KEY,
      sort_order INTEGER NOT NULL DEFAULT 0,
      owner_id TEXT NOT NULL,
      owner_email TEXT NOT NULL,
      owner_name TEXT NOT NULL,
      name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      host_offset INTEGER NOT NULL,
      ipv4_address TEXT NOT NULL,
      ipv4_routed_subnets TEXT NOT NULL DEFAULT '',
      ipv6_address TEXT NOT NULL DEFAULT '',
      ipv6_routed_subnets TEXT NOT NULL DEFAULT '',
      public_key TEXT NOT NULL,
      private_key TEXT NOT NULL,
      preshared_key TEXT NOT NULL DEFAULT '',
      allowed_ips TEXT NOT NULL,
      dns TEXT NOT NULL,
      persistent_keepalive INTEGER NOT NULL DEFAULT 25,
      notes TEXT NOT NULL DEFAULT '',
      internet_gateway_id TEXT,
      transfer_rx INTEGER NOT NULL DEFAULT 0,
      transfer_tx INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wg_api_tokens (
      id TEXT PRIMARY KEY,
      sort_order INTEGER NOT NULL DEFAULT 0,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL,
      token_prefix TEXT NOT NULL,
      token_hash TEXT NOT NULL,
      expires_at TEXT,
      last_used_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wg_audit_logs (
      id TEXT PRIMARY KEY,
      sort_order INTEGER NOT NULL DEFAULT 0,
      actor_uid TEXT NOT NULL,
      actor_email TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      detail TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  // Idempotent column migrations for existing SQLite databases
  const ensureSqliteColumn = (table: string, column: string, colDef: string) => {
    const cols = conn.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
    if (!cols.some((c) => c.name === column)) {
      conn.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${colDef}`);
    }
  };
  ensureSqliteColumn('wg_groups', 'internet_gateway_id', 'TEXT');
  ensureSqliteColumn('wg_groups', 'allowed_internet_gateway_ids', 'TEXT');
  ensureSqliteColumn('wg_users', 'internet_gateway_id', 'TEXT');
  ensureSqliteColumn('wg_clients', 'internet_gateway_id', 'TEXT');
}

function getSqliteConnection(sqlitePath: string): DatabaseSync {
  const dir = path.dirname(sqlitePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  if (activeSqliteHandle && activeSqliteHandle.path === sqlitePath) {
    return activeSqliteHandle.conn;
  }
  closeSqliteConnection();
  const conn = new DatabaseSync(sqlitePath);
  ensureSqliteSchema(conn);
  activeSqliteHandle = { path: sqlitePath, conn };
  return conn;
}

export function closeSqliteConnection(): void {
  if (activeSqliteHandle) {
    try {
      activeSqliteHandle.conn.close();
    } catch {
      // Ignore close errors
    }
    activeSqliteHandle = null;
  }
}

function assembleDatabaseFromRows(
  metaRows: Array<{ key_name: string; value_json: string }>,
  groupRows: Array<Record<string, unknown>>,
  userRows: Array<Record<string, unknown>>,
  inviteRows: Array<Record<string, unknown>>,
  clientRows: Array<Record<string, unknown>>,
  tokenRows: Array<Record<string, unknown>>,
  auditRows: Array<Record<string, unknown>>
): WireGateDatabase | null {
  const metaMap = new Map<string, unknown>();
  for (const row of metaRows) {
    try {
      metaMap.set(row.key_name, JSON.parse(String(row.value_json)));
    } catch {
      return null;
    }
  }

  const sessionSecret = metaMap.get('sessionSecret');
  const serverSettings = metaMap.get('serverSettings') as StoredServerSettings | undefined;
  const serverSecrets = metaMap.get('serverSecrets') as StoredServerSecrets | undefined;
  const authConfig = metaMap.get('authConfig') as StoredAuthConfig | undefined;
  const ipPool = metaMap.get('ipPool') as StoredIpPool | undefined;
  const firewall = metaMap.get('firewall') as StoredFirewallConfig | undefined;
  const rawGateways = metaMap.get('internetGateways');
  const internetGateways: StoredInternetGateway[] = Array.isArray(rawGateways)
    ? (rawGateways as StoredInternetGateway[])
    : [];

  if (typeof sessionSecret !== 'string' || !serverSettings || !serverSecrets || !authConfig || !ipPool) {
    return null;
  }

  const groups: StoredUserGroup[] = groupRows.map((r) => {
    let permissions: PermissionKey[] = [];
    try {
      const parsed = JSON.parse(String(r.permissions_json || '[]'));
      if (Array.isArray(parsed)) permissions = parsed as PermissionKey[];
    } catch {
      permissions = [];
    }
    let allowedInternetGatewayIds: string[] = [];
    if (r.allowed_internet_gateway_ids !== null && r.allowed_internet_gateway_ids !== undefined) {
      try {
        const parsedGwIds = JSON.parse(String(r.allowed_internet_gateway_ids));
        if (Array.isArray(parsedGwIds)) {
          allowedInternetGatewayIds = parsedGwIds.filter((item): item is string => typeof item === 'string');
        }
      } catch {
        allowedInternetGatewayIds = [];
      }
    }
    return {
      id: String(r.id),
      name: String(r.name),
      description: String(r.description || ''),
      isSystem: Boolean(Number(r.is_system)),
      isReadOnly: Boolean(Number(r.is_read_only)),
      permissions,
      maxConnections: r.max_connections === null || r.max_connections === undefined ? null : Number(r.max_connections),
      maxIpv4SubnetPrefix:
        r.max_ipv4_subnet_prefix === null || r.max_ipv4_subnet_prefix === undefined
          ? null
          : Number(r.max_ipv4_subnet_prefix),
      maxIpv6SubnetPrefix:
        r.max_ipv6_subnet_prefix === null || r.max_ipv6_subnet_prefix === undefined
          ? null
          : Number(r.max_ipv6_subnet_prefix),
      internetGatewayId:
        r.internet_gateway_id === null || r.internet_gateway_id === undefined
          ? null
          : String(r.internet_gateway_id),
      allowedInternetGatewayIds,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  });

  const users: StoredUser[] = userRows.map((r) => {
    const user: StoredUser = {
      uid: String(r.uid),
      username: String(r.username),
      email: String(r.email),
      displayName: String(r.display_name),
      role: (String(r.role) === 'admin' ? 'admin' : 'user') as UserRole,
      status: (String(r.status) === 'suspended' ? 'suspended' : 'active') as UserStatus,
      maxConnections: Number(r.max_connections ?? 4),
      ssoProvider: String(r.sso_provider || 'local'),
      lastLoginAt: String(r.last_login_at),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
    if (r.photo_url !== null && r.photo_url !== undefined) user.photoURL = String(r.photo_url);
    if (r.group_id !== null && r.group_id !== undefined) user.groupId = String(r.group_id);
    if (r.can_request_ipv4_subnets !== null && r.can_request_ipv4_subnets !== undefined) {
      user.canRequestIpv4Subnets = Boolean(Number(r.can_request_ipv4_subnets));
    }
    if (r.max_ipv4_subnet_prefix !== null && r.max_ipv4_subnet_prefix !== undefined) {
      user.maxIpv4SubnetPrefix = Number(r.max_ipv4_subnet_prefix);
    }
    if (r.max_ipv6_subnet_prefix !== null && r.max_ipv6_subnet_prefix !== undefined) {
      user.maxIpv6SubnetPrefix = Number(r.max_ipv6_subnet_prefix);
    }
    if (r.internet_gateway_id !== null && r.internet_gateway_id !== undefined) {
      user.internetGatewayId = String(r.internet_gateway_id);
    } else {
      user.internetGatewayId = null;
    }
    if (r.password_hash !== null && r.password_hash !== undefined) user.passwordHash = String(r.password_hash);
    if (r.password_salt !== null && r.password_salt !== undefined) user.passwordSalt = String(r.password_salt);
    if (r.must_change_password !== null && r.must_change_password !== undefined) {
      user.mustChangePassword = Boolean(Number(r.must_change_password));
    }
    if (r.terms_accepted_at !== null && r.terms_accepted_at !== undefined) {
      user.termsAcceptedAt = String(r.terms_accepted_at);
    } else {
      user.termsAcceptedAt = null;
    }
    if (r.terms_accepted_version !== null && r.terms_accepted_version !== undefined) {
      user.termsAcceptedVersion = Number(r.terms_accepted_version);
    } else {
      user.termsAcceptedVersion = null;
    }
    return user;
  });

  const invites: StoredInvite[] = inviteRows.map((r) => {
    const inv: StoredInvite = {
      id: String(r.id),
      email: String(r.email),
      role: (String(r.role) === 'admin' ? 'admin' : 'user') as UserRole,
      maxConnections: Number(r.max_connections ?? 4),
      claimed: Boolean(Number(r.claimed)),
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
    if (r.group_id !== null && r.group_id !== undefined) inv.groupId = String(r.group_id);
    if (r.can_request_ipv4_subnets !== null && r.can_request_ipv4_subnets !== undefined) {
      inv.canRequestIpv4Subnets = Boolean(Number(r.can_request_ipv4_subnets));
    }
    if (r.max_ipv4_subnet_prefix !== null && r.max_ipv4_subnet_prefix !== undefined) {
      inv.maxIpv4SubnetPrefix = Number(r.max_ipv4_subnet_prefix);
    }
    if (r.max_ipv6_subnet_prefix !== null && r.max_ipv6_subnet_prefix !== undefined) {
      inv.maxIpv6SubnetPrefix = Number(r.max_ipv6_subnet_prefix);
    }
    return inv;
  });

  const clients: StoredClient[] = clientRows.map((r) => ({
    id: String(r.id),
    ownerId: String(r.owner_id),
    ownerEmail: String(r.owner_email),
    ownerName: String(r.owner_name),
    name: String(r.name),
    enabled: Boolean(Number(r.enabled)),
    hostOffset: Number(r.host_offset),
    ipv4Address: String(r.ipv4_address),
    ipv4RoutedSubnets: String(r.ipv4_routed_subnets || ''),
    ipv6Address: String(r.ipv6_address || ''),
    ipv6RoutedSubnets: String(r.ipv6_routed_subnets || ''),
    publicKey: String(r.public_key),
    privateKey: String(r.private_key),
    presharedKey: String(r.preshared_key || ''),
    allowedIPs: String(r.allowed_ips),
    dns: String(r.dns),
    persistentKeepalive: Number(r.persistent_keepalive ?? 25),
    notes: String(r.notes || ''),
    internetGatewayId:
      r.internet_gateway_id === null || r.internet_gateway_id === undefined
        ? null
        : String(r.internet_gateway_id),
    transferRx: Number(r.transfer_rx ?? 0),
    transferTx: Number(r.transfer_tx ?? 0),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  }));

  const apiTokens: StoredApiToken[] = tokenRows.map((r) => ({
    id: String(r.id),
    userId: String(r.user_id),
    name: String(r.name),
    tokenPrefix: String(r.token_prefix),
    tokenHash: String(r.token_hash),
    expiresAt: r.expires_at === null || r.expires_at === undefined ? null : String(r.expires_at),
    lastUsedAt: r.last_used_at === null || r.last_used_at === undefined ? null : String(r.last_used_at),
    createdAt: String(r.created_at),
  }));

  const auditLogs: StoredAuditLog[] = auditRows.map((r) => ({
    id: String(r.id),
    actorUid: String(r.actor_uid),
    actorEmail: String(r.actor_email),
    action: String(r.action),
    target: String(r.target),
    detail: String(r.detail),
    createdAt: String(r.created_at),
  }));

  return {
    sessionSecret,
    groups,
    users,
    invites,
    clients,
    internetGateways,
    apiTokens,
    auditLogs,
    serverSettings,
    serverSecrets,
    authConfig,
    ipPool,
    firewall: firewall || {
      defaultPolicy: 'internet-only',
      allowSameUserCommunication: false,
      rules: [],
      updatedBy: 'system',
      updatedAt: new Date().toISOString(),
    },
  };
}

export function readWireGateFromSqlite(sqlitePath: string): WireGateDatabase | null {
  const conn = getSqliteConnection(sqlitePath);
  const metaRows = conn
    .prepare('SELECT key_name, value_json FROM wg_meta')
    .all() as Array<{ key_name: string; value_json: string }>;
  if (metaRows.length === 0) {
    return null;
  }
  const groupRows = conn
    .prepare('SELECT * FROM wg_groups ORDER BY sort_order ASC')
    .all() as Array<Record<string, unknown>>;
  const userRows = conn
    .prepare('SELECT * FROM wg_users ORDER BY sort_order ASC')
    .all() as Array<Record<string, unknown>>;
  const inviteRows = conn
    .prepare('SELECT * FROM wg_invites ORDER BY sort_order ASC')
    .all() as Array<Record<string, unknown>>;
  const clientRows = conn
    .prepare('SELECT * FROM wg_clients ORDER BY sort_order ASC')
    .all() as Array<Record<string, unknown>>;
  const tokenRows = conn
    .prepare('SELECT * FROM wg_api_tokens ORDER BY sort_order ASC')
    .all() as Array<Record<string, unknown>>;
  const auditRows = conn
    .prepare('SELECT * FROM wg_audit_logs ORDER BY sort_order ASC')
    .all() as Array<Record<string, unknown>>;

  return assembleDatabaseFromRows(
    metaRows,
    groupRows,
    userRows,
    inviteRows,
    clientRows,
    tokenRows,
    auditRows
  );
}

export function writeWireGateToSqlite(sqlitePath: string, db: WireGateDatabase): void {
  const conn = getSqliteConnection(sqlitePath);
  const now = new Date().toISOString();

  conn.exec('BEGIN IMMEDIATE');
  try {
    conn.exec(`
      DELETE FROM wg_meta;
      DELETE FROM wg_groups;
      DELETE FROM wg_users;
      DELETE FROM wg_invites;
      DELETE FROM wg_clients;
      DELETE FROM wg_api_tokens;
      DELETE FROM wg_audit_logs;
    `);

    const insertMeta = conn.prepare(
      'INSERT INTO wg_meta (key_name, value_json, updated_at) VALUES (?, ?, ?)'
    );
    const metaPayload: Record<MetaKey, unknown> = {
      sessionSecret: db.sessionSecret,
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
      authConfig: db.authConfig,
      ipPool: db.ipPool,
      firewall: db.firewall,
      internetGateways: db.internetGateways || [],
    };
    for (const key of META_KEYS) {
      insertMeta.run(key, JSON.stringify(metaPayload[key]), now);
    }

    const insertGroup = conn.prepare(`
      INSERT INTO wg_groups (
        id, sort_order, name, description, is_system, is_read_only,
        permissions_json, max_connections, max_ipv4_subnet_prefix, max_ipv6_subnet_prefix,
        internet_gateway_id, allowed_internet_gateway_ids, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    db.groups.forEach((g, idx) => {
      insertGroup.run(
        g.id,
        idx,
        g.name,
        g.description || '',
        g.isSystem ? 1 : 0,
        g.isReadOnly ? 1 : 0,
        JSON.stringify(g.permissions || []),
        g.maxConnections ?? null,
        g.maxIpv4SubnetPrefix ?? null,
        g.maxIpv6SubnetPrefix ?? null,
        g.internetGatewayId ?? null,
        JSON.stringify(g.allowedInternetGatewayIds || []),
        g.createdAt,
        g.updatedAt
      );
    });

    const insertUser = conn.prepare(`
      INSERT INTO wg_users (
        uid, sort_order, username, email, display_name, photo_url, role, group_id,
        status, max_connections, can_request_ipv4_subnets, max_ipv4_subnet_prefix,
        max_ipv6_subnet_prefix, internet_gateway_id, sso_provider, password_hash, password_salt,
        must_change_password, terms_accepted_at, terms_accepted_version,
        last_login_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    db.users.forEach((u, idx) => {
      insertUser.run(
        u.uid,
        idx,
        u.username,
        u.email,
        u.displayName,
        u.photoURL ?? null,
        u.role,
        u.groupId ?? null,
        u.status,
        u.maxConnections,
        u.canRequestIpv4Subnets === undefined ? null : u.canRequestIpv4Subnets ? 1 : 0,
        u.maxIpv4SubnetPrefix ?? null,
        u.maxIpv6SubnetPrefix ?? null,
        u.internetGatewayId ?? null,
        u.ssoProvider,
        u.passwordHash ?? null,
        u.passwordSalt ?? null,
        u.mustChangePassword === undefined ? null : u.mustChangePassword ? 1 : 0,
        u.termsAcceptedAt ?? null,
        u.termsAcceptedVersion ?? null,
        u.lastLoginAt,
        u.createdAt,
        u.updatedAt
      );
    });

    const insertInvite = conn.prepare(`
      INSERT INTO wg_invites (
        id, sort_order, email, role, group_id, max_connections,
        can_request_ipv4_subnets, max_ipv4_subnet_prefix, max_ipv6_subnet_prefix,
        claimed, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    db.invites.forEach((inv, idx) => {
      insertInvite.run(
        inv.id,
        idx,
        inv.email,
        inv.role,
        inv.groupId ?? null,
        inv.maxConnections,
        inv.canRequestIpv4Subnets === undefined ? null : inv.canRequestIpv4Subnets ? 1 : 0,
        inv.maxIpv4SubnetPrefix ?? null,
        inv.maxIpv6SubnetPrefix ?? null,
        inv.claimed ? 1 : 0,
        inv.createdBy,
        inv.createdAt,
        inv.updatedAt
      );
    });

    const insertClient = conn.prepare(`
      INSERT INTO wg_clients (
        id, sort_order, owner_id, owner_email, owner_name, name, enabled,
        host_offset, ipv4_address, ipv4_routed_subnets, ipv6_address, ipv6_routed_subnets,
        public_key, private_key, preshared_key, allowed_ips, dns,
        persistent_keepalive, notes, internet_gateway_id, transfer_rx, transfer_tx, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    db.clients.forEach((c, idx) => {
      insertClient.run(
        c.id,
        idx,
        c.ownerId,
        c.ownerEmail,
        c.ownerName,
        c.name,
        c.enabled ? 1 : 0,
        c.hostOffset,
        c.ipv4Address,
        c.ipv4RoutedSubnets || '',
        c.ipv6Address || '',
        c.ipv6RoutedSubnets || '',
        c.publicKey,
        c.privateKey,
        c.presharedKey || '',
        c.allowedIPs,
        c.dns,
        c.persistentKeepalive,
        c.notes || '',
        c.internetGatewayId ?? null,
        c.transferRx || 0,
        c.transferTx || 0,
        c.createdAt,
        c.updatedAt
      );
    });

    const insertToken = conn.prepare(`
      INSERT INTO wg_api_tokens (
        id, sort_order, user_id, name, token_prefix, token_hash,
        expires_at, last_used_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    db.apiTokens.forEach((t, idx) => {
      insertToken.run(
        t.id,
        idx,
        t.userId,
        t.name,
        t.tokenPrefix,
        t.tokenHash,
        t.expiresAt ?? null,
        t.lastUsedAt ?? null,
        t.createdAt
      );
    });

    const insertAudit = conn.prepare(`
      INSERT INTO wg_audit_logs (
        id, sort_order, actor_uid, actor_email, action, target, detail, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    db.auditLogs.forEach((log, idx) => {
      insertAudit.run(
        log.id,
        idx,
        log.actorUid,
        log.actorEmail,
        log.action,
        log.target,
        log.detail,
        log.createdAt
      );
    });

    conn.exec('COMMIT');
  } catch (err) {
    try {
      conn.exec('ROLLBACK');
    } catch {
      // Ignore rollback errors
    }
    throw err;
  }
}

export function inspectSqliteFile(sqlitePath: string): SqliteFileStats {
  if (!fs.existsSync(sqlitePath)) {
    return {
      path: sqlitePath,
      exists: false,
      sizeBytes: 0,
      hasExistingData: false,
      existingCounts: null,
    };
  }
  let sizeBytes = 0;
  try {
    sizeBytes = fs.statSync(sqlitePath).size;
  } catch {
    sizeBytes = 0;
  }

  let hasExistingData = false;
  let existingCounts: DatabaseRecordCounts | null = null;
  try {
    // Open read-only check without disturbing active connection
    const isActive = activeSqliteHandle && activeSqliteHandle.path === sqlitePath;
    const conn = isActive ? activeSqliteHandle!.conn : new DatabaseSync(sqlitePath);
    try {
      const tableCheck = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='wg_meta'")
        .all();
      if (tableCheck.length > 0) {
        const snapshot = readWireGateFromSqliteWithConn(conn);
        if (snapshot) {
          hasExistingData = true;
          existingCounts = countDatabaseRecords(snapshot);
        }
      }
    } finally {
      if (!isActive) {
        conn.close();
      }
    }
  } catch {
    hasExistingData = false;
    existingCounts = null;
  }

  return {
    path: sqlitePath,
    exists: true,
    sizeBytes,
    hasExistingData,
    existingCounts,
  };
}

function readWireGateFromSqliteWithConn(conn: DatabaseSync): WireGateDatabase | null {
  const metaRows = conn
    .prepare('SELECT key_name, value_json FROM wg_meta')
    .all() as Array<{ key_name: string; value_json: string }>;
  if (metaRows.length === 0) return null;

  const safeAll = (sql: string): Array<Record<string, unknown>> => {
    try {
      return conn.prepare(sql).all() as Array<Record<string, unknown>>;
    } catch {
      return [];
    }
  };

  return assembleDatabaseFromRows(
    metaRows,
    safeAll('SELECT * FROM wg_groups ORDER BY sort_order ASC'),
    safeAll('SELECT * FROM wg_users ORDER BY sort_order ASC'),
    safeAll('SELECT * FROM wg_invites ORDER BY sort_order ASC'),
    safeAll('SELECT * FROM wg_clients ORDER BY sort_order ASC'),
    safeAll('SELECT * FROM wg_api_tokens ORDER BY sort_order ASC'),
    safeAll('SELECT * FROM wg_audit_logs ORDER BY sort_order ASC')
  );
}

// ============================================================================
// MariaDB Driver (mysql2/promise Connection Pool + Parameterized Transactions)
// ============================================================================

let activeMariaDbPool: Pool | null = null;
let activeMariaDbVersion: string | null = null;
let mariadbWriteQueue: Promise<void> = Promise.resolve();
let mariadbPendingWrites = 0;
let mariadbLastWriteError: string | null = null;

export function createMariaDbPool(cfg: MariaDbConfig): Pool {
  return mysql.createPool({
    host: cfg.host,
    port: cfg.port,
    database: cfg.database,
    user: cfg.user,
    password: cfg.password,
    ssl: cfg.ssl ? { rejectUnauthorized: false } : undefined,
    waitForConnections: true,
    connectionLimit: 5,
    queueLimit: 25,
    connectTimeout: 6000,
    charset: 'utf8mb4',
  });
}

async function ensureMariaDbSchema(conn: PoolConnection | Pool): Promise<void> {
  const ddlStatements = [
    `CREATE TABLE IF NOT EXISTS wg_meta (
      key_name VARCHAR(64) PRIMARY KEY,
      value_json LONGTEXT NOT NULL,
      updated_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

    `CREATE TABLE IF NOT EXISTS wg_groups (
      id VARCHAR(128) PRIMARY KEY,
      sort_order INT NOT NULL DEFAULT 0,
      name VARCHAR(128) NOT NULL,
      description TEXT NOT NULL,
      is_system TINYINT(1) NOT NULL DEFAULT 0,
      is_read_only TINYINT(1) NOT NULL DEFAULT 0,
      permissions_json TEXT NOT NULL,
      max_connections INT NULL,
      max_ipv4_subnet_prefix INT NULL,
      max_ipv6_subnet_prefix INT NULL,
      internet_gateway_id VARCHAR(128) NULL,
      allowed_internet_gateway_ids TEXT NULL,
      created_at VARCHAR(40) NOT NULL,
      updated_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

    `CREATE TABLE IF NOT EXISTS wg_users (
      uid VARCHAR(128) PRIMARY KEY,
      sort_order INT NOT NULL DEFAULT 0,
      username VARCHAR(128) NOT NULL,
      email VARCHAR(255) NOT NULL,
      display_name VARCHAR(255) NOT NULL,
      photo_url TEXT NULL,
      role VARCHAR(32) NOT NULL,
      group_id VARCHAR(128) NULL,
      status VARCHAR(32) NOT NULL,
      max_connections INT NOT NULL DEFAULT 4,
      can_request_ipv4_subnets TINYINT(1) NULL,
      max_ipv4_subnet_prefix INT NULL,
      max_ipv6_subnet_prefix INT NULL,
      internet_gateway_id VARCHAR(128) NULL,
      sso_provider VARCHAR(64) NOT NULL,
      password_hash VARCHAR(255) NULL,
      password_salt VARCHAR(255) NULL,
      must_change_password TINYINT(1) NULL,
      terms_accepted_at VARCHAR(40) NULL,
      terms_accepted_version INT NULL,
      last_login_at VARCHAR(40) NOT NULL,
      created_at VARCHAR(40) NOT NULL,
      updated_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

    `CREATE TABLE IF NOT EXISTS wg_invites (
      id VARCHAR(128) PRIMARY KEY,
      sort_order INT NOT NULL DEFAULT 0,
      email VARCHAR(255) NOT NULL,
      role VARCHAR(32) NOT NULL,
      group_id VARCHAR(128) NULL,
      max_connections INT NOT NULL DEFAULT 4,
      can_request_ipv4_subnets TINYINT(1) NULL,
      max_ipv4_subnet_prefix INT NULL,
      max_ipv6_subnet_prefix INT NULL,
      claimed TINYINT(1) NOT NULL DEFAULT 0,
      created_by VARCHAR(128) NOT NULL,
      created_at VARCHAR(40) NOT NULL,
      updated_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

    `CREATE TABLE IF NOT EXISTS wg_clients (
      id VARCHAR(128) PRIMARY KEY,
      sort_order INT NOT NULL DEFAULT 0,
      owner_id VARCHAR(128) NOT NULL,
      owner_email VARCHAR(255) NOT NULL,
      owner_name VARCHAR(255) NOT NULL,
      name VARCHAR(255) NOT NULL,
      enabled TINYINT(1) NOT NULL DEFAULT 1,
      host_offset INT NOT NULL,
      ipv4_address VARCHAR(64) NOT NULL,
      ipv4_routed_subnets TEXT NOT NULL,
      ipv6_address VARCHAR(128) NOT NULL,
      ipv6_routed_subnets TEXT NOT NULL,
      public_key VARCHAR(128) NOT NULL,
      private_key VARCHAR(128) NOT NULL,
      preshared_key VARCHAR(128) NOT NULL,
      allowed_ips TEXT NOT NULL,
      dns VARCHAR(255) NOT NULL,
      persistent_keepalive INT NOT NULL DEFAULT 25,
      notes TEXT NOT NULL,
      internet_gateway_id VARCHAR(128) NULL,
      transfer_rx BIGINT NOT NULL DEFAULT 0,
      transfer_tx BIGINT NOT NULL DEFAULT 0,
      created_at VARCHAR(40) NOT NULL,
      updated_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

    `CREATE TABLE IF NOT EXISTS wg_api_tokens (
      id VARCHAR(128) PRIMARY KEY,
      sort_order INT NOT NULL DEFAULT 0,
      user_id VARCHAR(128) NOT NULL,
      name VARCHAR(128) NOT NULL,
      token_prefix VARCHAR(32) NOT NULL,
      token_hash VARCHAR(128) NOT NULL,
      expires_at VARCHAR(40) NULL,
      last_used_at VARCHAR(40) NULL,
      created_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

    `CREATE TABLE IF NOT EXISTS wg_audit_logs (
      id VARCHAR(128) PRIMARY KEY,
      sort_order INT NOT NULL DEFAULT 0,
      actor_uid VARCHAR(128) NOT NULL,
      actor_email VARCHAR(255) NOT NULL,
      action VARCHAR(128) NOT NULL,
      target VARCHAR(255) NOT NULL,
      detail TEXT NOT NULL,
      created_at VARCHAR(40) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  ];

  for (const sql of ddlStatements) {
    await conn.execute(sql);
  }

  // Idempotent column migrations for existing MariaDB databases
  const migrateColumns: Array<{ table: string; column: string; colDef: string }> = [
    { table: 'wg_groups', column: 'internet_gateway_id', colDef: 'VARCHAR(128) NULL' },
    { table: 'wg_groups', column: 'allowed_internet_gateway_ids', colDef: 'TEXT NULL' },
    { table: 'wg_users', column: 'internet_gateway_id', colDef: 'VARCHAR(128) NULL' },
    { table: 'wg_clients', column: 'internet_gateway_id', colDef: 'VARCHAR(128) NULL' },
  ];
  for (const { table, column, colDef } of migrateColumns) {
    try {
      const [colRows] = await conn.query<RowDataPacket[]>(
        'SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
        [table, column]
      );
      if (colRows.length === 0) {
        await conn.execute(`ALTER TABLE ${table} ADD COLUMN ${column} ${colDef}`);
      }
    } catch {
      // Ignore if column already exists or schema check unsupported
    }
  }
}

export async function readWireGateFromMariaDb(pool: Pool): Promise<WireGateDatabase | null> {
  await ensureMariaDbSchema(pool);
  const [metaRows] = await pool.query<RowDataPacket[]>(
    'SELECT key_name, value_json FROM wg_meta'
  );
  if (metaRows.length === 0) {
    return null;
  }

  const [groupRows] = await pool.query<RowDataPacket[]>(
    'SELECT * FROM wg_groups ORDER BY sort_order ASC'
  );
  const [userRows] = await pool.query<RowDataPacket[]>(
    'SELECT * FROM wg_users ORDER BY sort_order ASC'
  );
  const [inviteRows] = await pool.query<RowDataPacket[]>(
    'SELECT * FROM wg_invites ORDER BY sort_order ASC'
  );
  const [clientRows] = await pool.query<RowDataPacket[]>(
    'SELECT * FROM wg_clients ORDER BY sort_order ASC'
  );
  const [tokenRows] = await pool.query<RowDataPacket[]>(
    'SELECT * FROM wg_api_tokens ORDER BY sort_order ASC'
  );
  const [auditRows] = await pool.query<RowDataPacket[]>(
    'SELECT * FROM wg_audit_logs ORDER BY sort_order ASC'
  );

  return assembleDatabaseFromRows(
    metaRows as Array<{ key_name: string; value_json: string }>,
    groupRows as Array<Record<string, unknown>>,
    userRows as Array<Record<string, unknown>>,
    inviteRows as Array<Record<string, unknown>>,
    clientRows as Array<Record<string, unknown>>,
    tokenRows as Array<Record<string, unknown>>,
    auditRows as Array<Record<string, unknown>>
  );
}

export async function writeWireGateToMariaDb(pool: Pool, db: WireGateDatabase): Promise<void> {
  const conn = await pool.getConnection();
  const now = new Date().toISOString();
  try {
    await ensureMariaDbSchema(conn);
    await conn.beginTransaction();

    await conn.execute('DELETE FROM wg_meta');
    await conn.execute('DELETE FROM wg_groups');
    await conn.execute('DELETE FROM wg_users');
    await conn.execute('DELETE FROM wg_invites');
    await conn.execute('DELETE FROM wg_clients');
    await conn.execute('DELETE FROM wg_api_tokens');
    await conn.execute('DELETE FROM wg_audit_logs');

    const metaPayload: Record<MetaKey, unknown> = {
      sessionSecret: db.sessionSecret,
      serverSettings: db.serverSettings,
      serverSecrets: db.serverSecrets,
      authConfig: db.authConfig,
      ipPool: db.ipPool,
      firewall: db.firewall,
      internetGateways: db.internetGateways || [],
    };
    for (const key of META_KEYS) {
      await conn.execute(
        'INSERT INTO wg_meta (key_name, value_json, updated_at) VALUES (?, ?, ?)',
        [key, JSON.stringify(metaPayload[key]), now]
      );
    }

    for (let idx = 0; idx < db.groups.length; idx++) {
      const g = db.groups[idx];
      await conn.execute(
        `INSERT INTO wg_groups (
          id, sort_order, name, description, is_system, is_read_only,
          permissions_json, max_connections, max_ipv4_subnet_prefix, max_ipv6_subnet_prefix,
          internet_gateway_id, allowed_internet_gateway_ids, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          g.id,
          idx,
          g.name,
          g.description || '',
          g.isSystem ? 1 : 0,
          g.isReadOnly ? 1 : 0,
          JSON.stringify(g.permissions || []),
          g.maxConnections ?? null,
          g.maxIpv4SubnetPrefix ?? null,
          g.maxIpv6SubnetPrefix ?? null,
          g.internetGatewayId ?? null,
          JSON.stringify(g.allowedInternetGatewayIds || []),
          g.createdAt,
          g.updatedAt,
        ]
      );
    }

    for (let idx = 0; idx < db.users.length; idx++) {
      const u = db.users[idx];
      await conn.execute(
        `INSERT INTO wg_users (
          uid, sort_order, username, email, display_name, photo_url, role, group_id,
          status, max_connections, can_request_ipv4_subnets, max_ipv4_subnet_prefix,
          max_ipv6_subnet_prefix, internet_gateway_id, sso_provider, password_hash, password_salt,
          must_change_password, terms_accepted_at, terms_accepted_version,
          last_login_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          u.uid,
          idx,
          u.username,
          u.email,
          u.displayName,
          u.photoURL ?? null,
          u.role,
          u.groupId ?? null,
          u.status,
          u.maxConnections,
          u.canRequestIpv4Subnets === undefined ? null : u.canRequestIpv4Subnets ? 1 : 0,
          u.maxIpv4SubnetPrefix ?? null,
          u.maxIpv6SubnetPrefix ?? null,
          u.internetGatewayId ?? null,
          u.ssoProvider,
          u.passwordHash ?? null,
          u.passwordSalt ?? null,
          u.mustChangePassword === undefined ? null : u.mustChangePassword ? 1 : 0,
          u.termsAcceptedAt ?? null,
          u.termsAcceptedVersion ?? null,
          u.lastLoginAt,
          u.createdAt,
          u.updatedAt,
        ]
      );
    }

    for (let idx = 0; idx < db.invites.length; idx++) {
      const inv = db.invites[idx];
      await conn.execute(
        `INSERT INTO wg_invites (
          id, sort_order, email, role, group_id, max_connections,
          can_request_ipv4_subnets, max_ipv4_subnet_prefix, max_ipv6_subnet_prefix,
          claimed, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          inv.id,
          idx,
          inv.email,
          inv.role,
          inv.groupId ?? null,
          inv.maxConnections,
          inv.canRequestIpv4Subnets === undefined ? null : inv.canRequestIpv4Subnets ? 1 : 0,
          inv.maxIpv4SubnetPrefix ?? null,
          inv.maxIpv6SubnetPrefix ?? null,
          inv.claimed ? 1 : 0,
          inv.createdBy,
          inv.createdAt,
          inv.updatedAt,
        ]
      );
    }

    for (let idx = 0; idx < db.clients.length; idx++) {
      const c = db.clients[idx];
      await conn.execute(
        `INSERT INTO wg_clients (
          id, sort_order, owner_id, owner_email, owner_name, name, enabled,
          host_offset, ipv4_address, ipv4_routed_subnets, ipv6_address, ipv6_routed_subnets,
          public_key, private_key, preshared_key, allowed_ips, dns,
          persistent_keepalive, notes, internet_gateway_id, transfer_rx, transfer_tx, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          c.id,
          idx,
          c.ownerId,
          c.ownerEmail,
          c.ownerName,
          c.name,
          c.enabled ? 1 : 0,
          c.hostOffset,
          c.ipv4Address,
          c.ipv4RoutedSubnets || '',
          c.ipv6Address || '',
          c.ipv6RoutedSubnets || '',
          c.publicKey,
          c.privateKey,
          c.presharedKey || '',
          c.allowedIPs,
          c.dns,
          c.persistentKeepalive,
          c.notes || '',
          c.internetGatewayId ?? null,
          c.transferRx || 0,
          c.transferTx || 0,
          c.createdAt,
          c.updatedAt,
        ]
      );
    }

    for (let idx = 0; idx < db.apiTokens.length; idx++) {
      const t = db.apiTokens[idx];
      await conn.execute(
        `INSERT INTO wg_api_tokens (
          id, sort_order, user_id, name, token_prefix, token_hash,
          expires_at, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          t.id,
          idx,
          t.userId,
          t.name,
          t.tokenPrefix,
          t.tokenHash,
          t.expiresAt ?? null,
          t.lastUsedAt ?? null,
          t.createdAt,
        ]
      );
    }

    for (let idx = 0; idx < db.auditLogs.length; idx++) {
      const log = db.auditLogs[idx];
      await conn.execute(
        `INSERT INTO wg_audit_logs (
          id, sort_order, actor_uid, actor_email, action, target, detail, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          log.id,
          idx,
          log.actorUid,
          log.actorEmail,
          log.action,
          log.target,
          log.detail,
          log.createdAt,
        ]
      );
    }

    await conn.commit();
  } catch (err) {
    try {
      await conn.rollback();
    } catch {
      // Ignore rollback errors
    }
    throw err;
  } finally {
    conn.release();
  }
}

export async function connectActiveMariaDbPool(cfg: MariaDbConfig): Promise<Pool> {
  await closeActiveMariaDbPool();
  const pool = createMariaDbPool(cfg);
  try {
    const [rows] = await pool.query<RowDataPacket[]>('SELECT VERSION() AS version');
    activeMariaDbVersion = rows[0]?.version ? String(rows[0].version) : null;
    await ensureMariaDbSchema(pool);
    activeMariaDbPool = pool;
    mariadbLastWriteError = null;
    return pool;
  } catch (err) {
    try {
      await pool.end();
    } catch {
      // Ignore cleanup error
    }
    throw err;
  }
}

export function getActiveMariaDbPool(): Pool | null {
  return activeMariaDbPool;
}

export function getActiveMariaDbState(): {
  connected: boolean;
  serverVersion: string | null;
  lastWriteError: string | null;
  pendingWrites: number;
} {
  return {
    connected: activeMariaDbPool !== null,
    serverVersion: activeMariaDbVersion,
    lastWriteError: mariadbLastWriteError,
    pendingWrites: mariadbPendingWrites,
  };
}

export function enqueueMariaDbWrite(db: WireGateDatabase): void {
  const pool = activeMariaDbPool;
  if (!pool) return;
  const snapshot = structuredClone(db);
  mariadbPendingWrites += 1;
  mariadbWriteQueue = mariadbWriteQueue
    .then(async () => {
      if (activeMariaDbPool !== pool) return;
      await writeWireGateToMariaDb(pool, snapshot);
      mariadbLastWriteError = null;
    })
    .catch((err) => {
      mariadbLastWriteError = err instanceof Error ? err.message : String(err);
      console.error('MariaDB Schreibfehler:', mariadbLastWriteError);
    })
    .finally(() => {
      mariadbPendingWrites = Math.max(0, mariadbPendingWrites - 1);
    });
}

export async function flushMariaDbWrites(): Promise<void> {
  await mariadbWriteQueue;
}

export async function closeActiveMariaDbPool(): Promise<void> {
  await flushMariaDbWrites();
  if (activeMariaDbPool) {
    const pool = activeMariaDbPool;
    activeMariaDbPool = null;
    activeMariaDbVersion = null;
    try {
      await pool.end();
    } catch {
      // Ignore shutdown error
    }
  }
}

export async function testMariaDbConnection(cfg: MariaDbConfig): Promise<MariaDbTestResult> {
  const started = Date.now();
  const pool = createMariaDbPool(cfg);
  try {
    const [versionRows] = await pool.query<RowDataPacket[]>('SELECT VERSION() AS version');
    const serverVersion = versionRows[0]?.version ? String(versionRows[0].version) : null;
    const latencyMs = Math.max(1, Date.now() - started);

    let hasExistingData = false;
    let existingCounts: DatabaseRecordCounts | null = null;

    const [tables] = await pool.query<RowDataPacket[]>(
      "SHOW TABLES LIKE 'wg_meta'"
    );
    if (tables.length > 0) {
      const existing = await readWireGateFromMariaDb(pool);
      if (existing) {
        hasExistingData = true;
        existingCounts = countDatabaseRecords(existing);
      }
    }

    return {
      ok: true,
      serverVersion,
      latencyMs,
      hasExistingData,
      existingCounts,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Verbindung zu MariaDB fehlgeschlagen.';
    return {
      ok: false,
      serverVersion: null,
      latencyMs: Math.max(1, Date.now() - started),
      hasExistingData: false,
      existingCounts: null,
      error: message,
    };
  } finally {
    try {
      await pool.end();
    } catch {
      // Ignore cleanup error
    }
  }
}

export async function closeAllDatabaseDrivers(): Promise<void> {
  await closeActiveMariaDbPool();
  closeSqliteConnection();
}
