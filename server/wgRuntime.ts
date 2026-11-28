import { execFile } from 'child_process';
import fs from 'fs';
import path from 'path';
import { promisify } from 'util';
import { applyFirewallRuntime } from './firewall.ts';
import {
  parseIpv4SubnetList,
  parseIpv6SubnetList,
  type StoredInternetGateway,
  type WireGateDatabase,
} from './store.ts';

const execFileAsync = promisify(execFile);

const WG_RUNTIME_ENABLED = process.env.WG_RUNTIME_ENABLED === 'true';
const WG_CONFIG_DIR = process.env.WG_CONFIG_DIR || '/etc/wireguard';
const WATCHDOG_INTERVAL_MS = 15_000;

export type WireGuardDesiredState = 'running' | 'stopped';
export type WireGuardControlAction = 'start' | 'stop' | 'restart';

export interface WireGuardServiceSnapshot {
  runtimeConfigured: boolean;
  runtimeAvailable: boolean;
  desiredState: WireGuardDesiredState;
  watchdogActive: boolean;
  watchdogIntervalSeconds: number;
  autoRecoveryCount: number;
  lastAutoRecoveryAt: string | null;
  lastStateChangeAt: string;
  lastStateChangeBy: string;
  lastError: string | null;
}

export interface WireGuardControlResult {
  ok: boolean;
  action: WireGuardControlAction;
  applied: boolean;
  runtimeAvailable: boolean;
  interfaceUp: boolean;
  service: WireGuardServiceSnapshot;
  error?: string;
}

interface SupervisorState {
  desiredState: WireGuardDesiredState;
  autoRecoveryCount: number;
  lastAutoRecoveryAt: string | null;
  lastStateChangeAt: string;
  lastStateChangeBy: string;
  lastError: string | null;
  watchdogTimer: ReturnType<typeof setInterval> | null;
  watchdogRunningCheck: boolean;
}

const supervisor: SupervisorState = {
  // Always starts as "running" on process/system boot so WireGuard comes up automatically
  desiredState: 'running',
  autoRecoveryCount: 0,
  lastAutoRecoveryAt: null,
  lastStateChangeAt: new Date().toISOString(),
  lastStateChangeBy: 'system-boot',
  lastError: null,
  watchdogTimer: null,
  watchdogRunningCheck: false,
};

// Serializes all wg-quick / wg / ip operations so concurrent requests & watchdog never collide
let operationQueue: Promise<unknown> = Promise.resolve();

function enqueueOperation<T>(task: () => Promise<T>): Promise<T> {
  const run = operationQueue.then(task, task);
  operationQueue = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

function resolveBinary(binary: 'wg' | 'wg-quick' | 'ip' | 'bash'): string | null {
  const candidates = [
    `/usr/sbin/${binary}`,
    `/sbin/${binary}`,
    `/usr/bin/${binary}`,
    `/bin/${binary}`,
  ];
  const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const full = path.join(dir, binary);
    if (!candidates.includes(full)) {
      candidates.push(full);
    }
  }
  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // try next candidate
    }
  }
  return null;
}

export function isWireGuardRuntimeAvailable(): boolean {
  return (
    WG_RUNTIME_ENABLED &&
    resolveBinary('wg-quick') !== null &&
    resolveBinary('ip') !== null
  );
}

export function getWireGuardServiceSnapshot(): WireGuardServiceSnapshot {
  const runtimeAvailable = isWireGuardRuntimeAvailable();
  return {
    runtimeConfigured: WG_RUNTIME_ENABLED,
    runtimeAvailable,
    desiredState: supervisor.desiredState,
    watchdogActive: supervisor.desiredState === 'running',
    watchdogIntervalSeconds: Math.round(WATCHDOG_INTERVAL_MS / 1000),
    autoRecoveryCount: supervisor.autoRecoveryCount,
    lastAutoRecoveryAt: supervisor.lastAutoRecoveryAt,
    lastStateChangeAt: supervisor.lastStateChangeAt,
    lastStateChangeBy: supervisor.lastStateChangeBy,
    lastError: supervisor.lastError,
  };
}

function computeServerGatewayIpv4(ipv4Cidr: string): string {
  const [baseIp, prefix] = ipv4Cidr.split('/');
  const octets = (baseIp || '10.8.0.0').trim().split('.').map((n) => parseInt(n, 10));
  const mask = prefix?.trim() || '24';
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n))) {
    return '10.8.0.1/24';
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.1/${mask}`;
}

function sanitizeIface(name: string): string {
  return (name || 'wg0').replace(/[^a-zA-Z0-9_-]/g, '') || 'wg0';
}

function getConfinedConfPath(iface: string): string | null {
  const safe = sanitizeIface(iface);
  const resolvedDir = path.resolve(WG_CONFIG_DIR);
  const resolvedPath = path.resolve(resolvedDir, `${safe}.conf`);
  const rel = path.relative(resolvedDir, resolvedPath);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return null;
  }
  return resolvedPath;
}

export function renderGatewayServerWgConf(
  db: WireGateDatabase,
  gw: StoredInternetGateway
): string {
  const iface = sanitizeIface(gw.interfaceName);
  const ipv6Enabled = Boolean(db.serverSettings.ipv6Enabled);
  const addresses = [`${gw.tunnelServerIpv4}/30`];
  const allowedIps = ['0.0.0.0/0'];

  if (ipv6Enabled && gw.tunnelServerIpv6) {
    addresses.push(`${gw.tunnelServerIpv6}/64`);
    allowedIps.push('::/0');
  }

  const lines: string[] = [
    `# WireGate Internet-Gateway Server Interface: ${gw.name} (${iface})`,
    `# Dedicated Routing Table: ${gw.routingTable} (managed via WireGate Policy Routing)`,
    '[Interface]',
    `PrivateKey = ${gw.serverPrivateKey}`,
    `Address = ${addresses.join(', ')}`,
    `ListenPort = ${gw.listenPort}`,
    'Table = off',
  ];

  if (gw.mtu > 0) {
    lines.push(`MTU = ${gw.mtu}`);
  }

  lines.push('');
  lines.push(`# Remote Exit Node Peer: ${gw.name}`);
  lines.push('[Peer]');
  lines.push(`PublicKey = ${gw.clientPublicKey}`);
  if (gw.presharedKey) {
    lines.push(`PresharedKey = ${gw.presharedKey}`);
  }
  lines.push(`AllowedIPs = ${allowedIps.join(', ')}`);

  return `${lines.join('\n')}\n`;
}

export function renderServerWgConf(db: WireGateDatabase): string {
  const server = db.serverSettings;
  const secrets = db.serverSecrets;
  const iface = sanitizeIface(server.interfaceName);
  const addresses = [computeServerGatewayIpv4(server.ipv4Cidr)];

  if (server.ipv6Enabled && server.ipv6Cidr) {
    const base6 = server.ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
    const mask6 = server.ipv6Cidr.split('/')[1]?.trim() || '64';
    const clean6 = base6.endsWith('::') ? `${base6}1` : `${base6.replace(/:+$/, '')}::1`;
    addresses.push(`${clean6}/${mask6}`);
  }

  const lines: string[] = [
    `# WireGate Server Configuration (${iface})`,
    '[Interface]',
    `PrivateKey = ${secrets.serverPrivateKey}`,
    `Address = ${addresses.join(', ')}`,
    `ListenPort = ${server.listenPort}`,
  ];

  if (server.mtu > 0) {
    lines.push(`MTU = ${server.mtu}`);
  }
  if (secrets.postUp?.trim()) {
    lines.push(`PostUp = ${secrets.postUp.trim()}`);
  }
  const fwScript = path.join(WG_CONFIG_DIR, `${iface}-firewall.sh`);
  if (!secrets.postUp?.includes('-firewall.sh')) {
    lines.push(`PostUp = [ -x ${fwScript} ] && ${fwScript} || true`);
  }
  if (secrets.postDown?.trim()) {
    lines.push(`PostDown = ${secrets.postDown.trim()}`);
  }

  for (const client of db.clients) {
    if (!client.enabled) continue;
    const allowed = [`${client.ipv4Address}/32`];
    const routedIpv4 = parseIpv4SubnetList(client.ipv4RoutedSubnets || '');
    for (const subnet of routedIpv4) {
      if (!allowed.includes(subnet)) {
        allowed.push(subnet);
      }
    }
    if (server.ipv6Enabled && client.ipv6Address) {
      allowed.push(`${client.ipv6Address}/128`);
    }
    const routedIpv6 = server.ipv6Enabled
      ? parseIpv6SubnetList(client.ipv6RoutedSubnets || '')
      : [];
    for (const subnet of routedIpv6) {
      if (!allowed.includes(subnet)) {
        allowed.push(subnet);
      }
    }

    const subnetNotes: string[] = [];
    if (routedIpv4.length > 0) subnetNotes.push(`IPv4: ${routedIpv4.join(', ')}`);
    if (routedIpv6.length > 0) subnetNotes.push(`IPv6: ${routedIpv6.join(', ')}`);

    lines.push('');
    lines.push(
      `# Client: ${client.name} (${client.ownerEmail})${
        subnetNotes.length > 0 ? ` | Subnetz: ${subnetNotes.join(' ; ')}` : ''
      }`
    );
    lines.push('[Peer]');
    lines.push(`PublicKey = ${client.publicKey}`);
    if (client.presharedKey) {
      lines.push(`PresharedKey = ${client.presharedKey}`);
    }
    lines.push(`AllowedIPs = ${allowed.join(', ')}`);
  }

  return `${lines.join('\n')}\n`;
}

function writeWgConfFile(db: WireGateDatabase): string | null {
  if (!WG_RUNTIME_ENABLED) return null;
  try {
    if (!fs.existsSync(WG_CONFIG_DIR)) {
      fs.mkdirSync(WG_CONFIG_DIR, { recursive: true });
    }
    const iface = sanitizeIface(db.serverSettings.interfaceName);
    const confPath = getConfinedConfPath(iface);
    if (!confPath) return null;
    const content = renderServerWgConf(db);
    fs.writeFileSync(confPath, content, { encoding: 'utf-8', mode: 0o600 });
    return confPath;
  } catch (err) {
    console.warn('WireGuard-Konfigurationsdatei konnte nicht geschrieben werden:', err);
    return null;
  }
}

function writeGatewayWgConfFiles(db: WireGateDatabase): Map<string, string> {
  const written = new Map<string, string>();
  if (!WG_RUNTIME_ENABLED) return written;
  try {
    if (!fs.existsSync(WG_CONFIG_DIR)) {
      fs.mkdirSync(WG_CONFIG_DIR, { recursive: true });
    }
    for (const gw of db.internetGateways || []) {
      const confPath = getConfinedConfPath(gw.interfaceName);
      if (!confPath) continue;
      if (gw.enabled) {
        const content = renderGatewayServerWgConf(db, gw);
        fs.writeFileSync(confPath, content, { encoding: 'utf-8', mode: 0o600 });
        written.set(gw.id, confPath);
      }
    }
  } catch (err) {
    console.warn('Gateway-WireGuard-Konfigurationsdateien konnten nicht geschrieben werden:', err);
  }
  return written;
}

async function isInterfaceUp(iface: string): Promise<boolean> {
  const ipBin = resolveBinary('ip');
  if (!ipBin) return false;
  try {
    await execFileAsync(ipBin, ['link', 'show', 'dev', iface]);
    return true;
  } catch {
    return false;
  }
}

async function bringInterfaceDown(iface: string, confPath: string | null): Promise<void> {
  const wgQuickBin = resolveBinary('wg-quick');
  const ipBin = resolveBinary('ip');

  if (wgQuickBin && confPath && fs.existsSync(confPath)) {
    await execFileAsync(wgQuickBin, ['down', confPath]).catch(() => undefined);
  }
  if (ipBin && (await isInterfaceUp(iface))) {
    await execFileAsync(ipBin, ['link', 'delete', 'dev', iface]).catch(() => undefined);
  }
}

async function syncGatewayInterfaces(
  db: WireGateDatabase,
  options: { fullRestart?: boolean } = {}
): Promise<void> {
  const writtenMap = writeGatewayWgConfFiles(db);
  if (!isWireGuardRuntimeAvailable()) return;

  const wgQuickBin = resolveBinary('wg-quick')!;
  const wgBin = resolveBinary('wg');
  const bashBin = resolveBinary('bash') || '/bin/bash';
  const gateways = db.internetGateways || [];

  for (const gw of gateways) {
    const gwIface = sanitizeIface(gw.interfaceName);
    const confPath = writtenMap.get(gw.id) || getConfinedConfPath(gwIface);
    try {
      const up = await isInterfaceUp(gwIface);
      if (!gw.enabled) {
        if (up) {
          await bringInterfaceDown(gwIface, confPath);
        }
        continue;
      }
      if (!confPath) continue;

      if (options.fullRestart && up) {
        await bringInterfaceDown(gwIface, confPath);
        await execFileAsync(wgQuickBin, ['up', confPath]);
      } else if (!up) {
        await execFileAsync(wgQuickBin, ['up', confPath]);
      } else if (wgBin) {
        await execFileAsync(bashBin, [
          '-c',
          `"${wgBin}" syncconf "${gwIface}" <("${wgQuickBin}" strip "${confPath}")`,
        ]);
      } else {
        await bringInterfaceDown(gwIface, confPath);
        await execFileAsync(wgQuickBin, ['up', confPath]);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.warn(`Internet-Gateway-Interface "${gwIface}" konnte nicht synchronisiert werden:`, msg);
    }
  }
}

export async function teardownGatewayInterface(interfaceName: string): Promise<void> {
  await enqueueOperation(async () => {
    const gwIface = sanitizeIface(interfaceName);
    const confPath = getConfinedConfPath(gwIface);
    if (isWireGuardRuntimeAvailable()) {
      await bringInterfaceDown(gwIface, confPath);
    }
    if (confPath && fs.existsSync(confPath)) {
      try {
        fs.unlinkSync(confPath);
      } catch {
        // Ignore cleanup errors
      }
    }
  });
}

async function bringInterfaceUpOrSync(
  db: WireGateDatabase,
  options: { fullRestart?: boolean } = {}
): Promise<{ applied: boolean; interfaceUp: boolean; error?: string }> {
  const confPath = writeWgConfFile(db);
  writeGatewayWgConfFiles(db);
  if (!isWireGuardRuntimeAvailable() || !confPath) {
    return { applied: false, interfaceUp: false };
  }

  const iface = sanitizeIface(db.serverSettings.interfaceName);
  const wgQuickBin = resolveBinary('wg-quick')!;
  const wgBin = resolveBinary('wg');
  const bashBin = resolveBinary('bash') || '/bin/bash';

  try {
    const up = await isInterfaceUp(iface);

    if (options.fullRestart && up) {
      await bringInterfaceDown(iface, confPath);
      await execFileAsync(wgQuickBin, ['up', confPath]);
      await syncGatewayInterfaces(db, { fullRestart: true });
      await applyFirewallRuntime(db);
      supervisor.lastError = null;
      return { applied: true, interfaceUp: true };
    }

    if (!up) {
      await execFileAsync(wgQuickBin, ['up', confPath]);
    } else if (wgBin) {
      await execFileAsync(bashBin, [
        '-c',
        `"${wgBin}" syncconf "${iface}" <("${wgQuickBin}" strip "${confPath}")`,
      ]);
    } else {
      await bringInterfaceDown(iface, confPath);
      await execFileAsync(wgQuickBin, ['up', confPath]);
    }
    await syncGatewayInterfaces(db, { fullRestart: options.fullRestart });
    await applyFirewallRuntime(db);
    supervisor.lastError = null;
    return { applied: true, interfaceUp: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    supervisor.lastError = msg;
    console.warn(
      `WireGuard-Interface "${iface}" konnte nicht synchronisiert werden (läuft Container mit NET_ADMIN?):`,
      msg
    );
    const upNow = await isInterfaceUp(iface);
    return { applied: false, interfaceUp: upNow, error: msg };
  }
}

export async function startWireGuardService(
  db: WireGateDatabase,
  actor = 'admin'
): Promise<WireGuardControlResult> {
  return enqueueOperation(async () => {
    supervisor.desiredState = 'running';
    supervisor.lastStateChangeAt = new Date().toISOString();
    supervisor.lastStateChangeBy = actor;
    supervisor.lastError = null;

    if (!isWireGuardRuntimeAvailable()) {
      writeWgConfFile(db);
      await applyFirewallRuntime(db);
      return {
        ok: true,
        action: 'start',
        applied: false,
        runtimeAvailable: false,
        interfaceUp: false,
        service: getWireGuardServiceSnapshot(),
      };
    }

    const res = await bringInterfaceUpOrSync(db, { fullRestart: false });
    return {
      ok: !res.error,
      action: 'start',
      applied: res.applied,
      runtimeAvailable: true,
      interfaceUp: res.interfaceUp,
      service: getWireGuardServiceSnapshot(),
      ...(res.error ? { error: res.error } : {}),
    };
  });
}

export async function stopWireGuardService(
  db: WireGateDatabase,
  actor = 'admin'
): Promise<WireGuardControlResult> {
  return enqueueOperation(async () => {
    supervisor.desiredState = 'stopped';
    supervisor.lastStateChangeAt = new Date().toISOString();
    supervisor.lastStateChangeBy = actor;
    supervisor.lastError = null;

    const iface = sanitizeIface(db.serverSettings.interfaceName);
    const confPath = path.join(WG_CONFIG_DIR, `${iface}.conf`);

    if (!isWireGuardRuntimeAvailable()) {
      return {
        ok: true,
        action: 'stop',
        applied: false,
        runtimeAvailable: false,
        interfaceUp: false,
        service: getWireGuardServiceSnapshot(),
      };
    }

    try {
      await bringInterfaceDown(iface, confPath);
      for (const gw of db.internetGateways || []) {
        const gwIface = sanitizeIface(gw.interfaceName);
        await bringInterfaceDown(gwIface, getConfinedConfPath(gwIface));
      }
      const stillUp = await isInterfaceUp(iface);
      if (stillUp) {
        const msg = `WireGuard-Interface "${iface}" konnte nicht vollständig gestoppt werden.`;
        supervisor.lastError = msg;
        return {
          ok: false,
          action: 'stop',
          applied: false,
          runtimeAvailable: true,
          interfaceUp: true,
          service: getWireGuardServiceSnapshot(),
          error: msg,
        };
      }
      return {
        ok: true,
        action: 'stop',
        applied: true,
        runtimeAvailable: true,
        interfaceUp: false,
        service: getWireGuardServiceSnapshot(),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      supervisor.lastError = msg;
      return {
        ok: false,
        action: 'stop',
        applied: false,
        runtimeAvailable: true,
        interfaceUp: await isInterfaceUp(iface),
        service: getWireGuardServiceSnapshot(),
        error: msg,
      };
    }
  });
}

export async function restartWireGuardService(
  db: WireGateDatabase,
  actor = 'admin'
): Promise<WireGuardControlResult> {
  return enqueueOperation(async () => {
    supervisor.desiredState = 'running';
    supervisor.lastStateChangeAt = new Date().toISOString();
    supervisor.lastStateChangeBy = actor;
    supervisor.lastError = null;

    if (!isWireGuardRuntimeAvailable()) {
      writeWgConfFile(db);
      await applyFirewallRuntime(db);
      return {
        ok: true,
        action: 'restart',
        applied: false,
        runtimeAvailable: false,
        interfaceUp: false,
        service: getWireGuardServiceSnapshot(),
      };
    }

    const res = await bringInterfaceUpOrSync(db, { fullRestart: true });
    return {
      ok: !res.error,
      action: 'restart',
      applied: res.applied,
      runtimeAvailable: true,
      interfaceUp: res.interfaceUp,
      service: getWireGuardServiceSnapshot(),
      ...(res.error ? { error: res.error } : {}),
    };
  });
}

export async function syncWireGuardRuntime(
  db: WireGateDatabase,
  options: { fullRestart?: boolean } = {}
): Promise<void> {
  await enqueueOperation(async () => {
    // Always keep wg0.conf and gateway .conf files on disk in sync with DB changes
    writeWgConfFile(db);
    writeGatewayWgConfFiles(db);
    // Respect explicit admin Stop: do not revive a manually stopped WireGuard interface
    if (supervisor.desiredState === 'stopped') {
      return;
    }
    await bringInterfaceUpOrSync(db, options);
  });
}

/**
 * Starts WireGuard automatically on system/server boot and runs a periodic keep-alive watchdog
 * that restores the WireGuard interface whenever it unexpectedly drops — unless an admin
 * explicitly clicked Stop.
 */
export function bootAndWatchWireGuardService(
  getDb: () => WireGateDatabase,
  onAutoRecovered?: (iface: string) => void
): void {
  // On system/process boot, always start WireGuard automatically
  void startWireGuardService(getDb(), 'system-boot');

  if (supervisor.watchdogTimer) {
    clearInterval(supervisor.watchdogTimer);
  }

  supervisor.watchdogTimer = setInterval(() => {
    if (supervisor.desiredState !== 'running') return;
    if (supervisor.watchdogRunningCheck) return;
    if (!isWireGuardRuntimeAvailable()) return;

    supervisor.watchdogRunningCheck = true;
    void enqueueOperation(async () => {
      try {
        if (supervisor.desiredState !== 'running') return;
        const db = getDb();
        const iface = sanitizeIface(db.serverSettings.interfaceName);
        const up = await isInterfaceUp(iface);
        let anyGatewayDown = false;
        for (const gw of db.internetGateways || []) {
          if (!gw.enabled) continue;
          const gwUp = await isInterfaceUp(sanitizeIface(gw.interfaceName));
          if (!gwUp) {
            anyGatewayDown = true;
            break;
          }
        }
        if (!up || anyGatewayDown) {
          console.warn(
            `[WireGate Watchdog] Interface "${iface}" oder aktives Internet-Gateway ist unerwartet inaktiv — automatischer Neustart wird ausgeführt...`
          );
          const res = await bringInterfaceUpOrSync(db, { fullRestart: false });
          if (res.interfaceUp) {
            supervisor.autoRecoveryCount += 1;
            supervisor.lastAutoRecoveryAt = new Date().toISOString();
            supervisor.lastStateChangeAt = supervisor.lastAutoRecoveryAt;
            supervisor.lastStateChangeBy = 'watchdog';
            console.log(
              `[WireGate Watchdog] Interface "${iface}" wurde erfolgreich wiederhergestellt (Recovery #${supervisor.autoRecoveryCount}).`
            );
            onAutoRecovered?.(iface);
          }
        }
      } finally {
        supervisor.watchdogRunningCheck = false;
      }
    });
  }, WATCHDOG_INTERVAL_MS);

  supervisor.watchdogTimer.unref();
}

export function stopWireGuardWatchdog(): void {
  if (supervisor.watchdogTimer) {
    clearInterval(supervisor.watchdogTimer);
    supervisor.watchdogTimer = null;
  }
}

export async function getWireGuardRuntimeStatus(ifaceName: string): Promise<{
  runtimeEnabled: boolean;
  runtimeConfigured: boolean;
  interfaceUp: boolean;
  configFilePath: string;
  configFileExists: boolean;
  service: WireGuardServiceSnapshot;
  peers: Array<{
    publicKey: string;
    endpoint: string;
    allowedIps: string;
    latestHandshake: number;
    transferRx: number;
    transferTx: number;
  }>;
}> {
  const iface = sanitizeIface(ifaceName);
  const configFilePath = path.join(WG_CONFIG_DIR, `${iface}.conf`);
  const configFileExists = fs.existsSync(configFilePath);
  const runtimeAvailable = isWireGuardRuntimeAvailable();
  const service = getWireGuardServiceSnapshot();

  if (!runtimeAvailable) {
    return {
      runtimeEnabled: false,
      runtimeConfigured: WG_RUNTIME_ENABLED,
      interfaceUp: false,
      configFilePath,
      configFileExists,
      service,
      peers: [],
    };
  }

  try {
    const up = await isInterfaceUp(iface);
    if (!up) {
      return {
        runtimeEnabled: true,
        runtimeConfigured: WG_RUNTIME_ENABLED,
        interfaceUp: false,
        configFilePath,
        configFileExists,
        service,
        peers: [],
      };
    }
    const wgBin = resolveBinary('wg');
    if (!wgBin) {
      return {
        runtimeEnabled: true,
        runtimeConfigured: WG_RUNTIME_ENABLED,
        interfaceUp: true,
        configFilePath,
        configFileExists,
        service,
        peers: [],
      };
    }
    const { stdout } = await execFileAsync(wgBin, ['show', iface, 'dump']);
    const lines = stdout.trim().split('\n').slice(1);
    const peers = lines
      .map((line) => line.split('\t'))
      .filter((cols) => cols.length >= 7)
      .map((cols) => ({
        publicKey: cols[0],
        endpoint: cols[2] && cols[2] !== '(none)' ? cols[2] : '',
        allowedIps: cols[3] && cols[3] !== '(none)' ? cols[3] : '',
        latestHandshake: parseInt(cols[4] || '0', 10) || 0,
        transferRx: parseInt(cols[5] || '0', 10) || 0,
        transferTx: parseInt(cols[6] || '0', 10) || 0,
      }));
    return {
      runtimeEnabled: true,
      runtimeConfigured: WG_RUNTIME_ENABLED,
      interfaceUp: true,
      configFilePath,
      configFileExists,
      service,
      peers,
    };
  } catch {
    return {
      runtimeEnabled: true,
      runtimeConfigured: WG_RUNTIME_ENABLED,
      interfaceUp: false,
      configFilePath,
      configFileExists,
      service,
      peers: [],
    };
  }
}

export interface GatewayRuntimeStatus {
  gatewayId: string;
  interfaceName: string;
  runtimeEnabled: boolean;
  interfaceUp: boolean;
  configFileExists: boolean;
  connected: boolean;
  endpoint: string;
  latestHandshake: number;
  transferRx: number;
  transferTx: number;
}

export async function getGatewayRuntimeStatuses(
  db: WireGateDatabase
): Promise<Record<string, GatewayRuntimeStatus>> {
  const result: Record<string, GatewayRuntimeStatus> = {};
  const runtimeAvailable = isWireGuardRuntimeAvailable();
  const wgBin = runtimeAvailable ? resolveBinary('wg') : null;
  const nowSec = Math.floor(Date.now() / 1000);

  for (const gw of db.internetGateways || []) {
    const iface = sanitizeIface(gw.interfaceName);
    const confPath = getConfinedConfPath(iface);
    const configFileExists = confPath ? fs.existsSync(confPath) : false;

    const base: GatewayRuntimeStatus = {
      gatewayId: gw.id,
      interfaceName: iface,
      runtimeEnabled: runtimeAvailable,
      interfaceUp: false,
      configFileExists,
      connected: false,
      endpoint: '',
      latestHandshake: 0,
      transferRx: 0,
      transferTx: 0,
    };

    if (!runtimeAvailable || !gw.enabled) {
      result[gw.id] = base;
      continue;
    }

    try {
      const up = await isInterfaceUp(iface);
      base.interfaceUp = up;
      if (up && wgBin) {
        const { stdout } = await execFileAsync(wgBin, ['show', iface, 'dump']);
        const lines = stdout.trim().split('\n').slice(1);
        const peerCols = lines
          .map((line) => line.split('\t'))
          .find((cols) => cols.length >= 7 && cols[0] === gw.clientPublicKey);
        if (peerCols) {
          const latestHandshake = parseInt(peerCols[4] || '0', 10) || 0;
          base.endpoint = peerCols[2] && peerCols[2] !== '(none)' ? peerCols[2] : '';
          base.latestHandshake = latestHandshake;
          base.transferRx = parseInt(peerCols[5] || '0', 10) || 0;
          base.transferTx = parseInt(peerCols[6] || '0', 10) || 0;
          base.connected = latestHandshake > 0 && nowSec - latestHandshake <= 180;
        }
      }
    } catch {
      // Leave defaults on read error
    }

    result[gw.id] = base;
  }

  return result;
}

