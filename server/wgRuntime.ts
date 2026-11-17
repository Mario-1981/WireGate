import { execFile } from 'child_process';
import fs from 'fs';
import path from 'path';
import { promisify } from 'util';
import { parseIpv6SubnetList, type WireGateDatabase } from './store.ts';

const execFileAsync = promisify(execFile);

const WG_RUNTIME_ENABLED = process.env.WG_RUNTIME_ENABLED === 'true';
const WG_CONFIG_DIR = process.env.WG_CONFIG_DIR || '/etc/wireguard';

function computeServerGatewayIpv4(ipv4Cidr: string): string {
  const [baseIp, prefix] = ipv4Cidr.split('/');
  const octets = (baseIp || '10.8.0.0').trim().split('.').map((n) => parseInt(n, 10));
  const mask = prefix?.trim() || '24';
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n))) {
    return '10.8.0.1/24';
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.1/${mask}`;
}

export function renderServerWgConf(db: WireGateDatabase): string {
  const server = db.serverSettings;
  const secrets = db.serverSecrets;
  const addresses = [computeServerGatewayIpv4(server.ipv4Cidr)];

  if (server.ipv6Enabled && server.ipv6Cidr) {
    const base6 = server.ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
    const mask6 = server.ipv6Cidr.split('/')[1]?.trim() || '64';
    const clean6 = base6.endsWith('::') ? `${base6}1` : `${base6.replace(/:+$/, '')}::1`;
    addresses.push(`${clean6}/${mask6}`);
  }

  const lines: string[] = [
    `# WireGate Server Configuration (${server.interfaceName})`,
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
  if (secrets.postDown?.trim()) {
    lines.push(`PostDown = ${secrets.postDown.trim()}`);
  }

  for (const client of db.clients) {
    if (!client.enabled) continue;
    const allowed = [`${client.ipv4Address}/32`];
    if (server.ipv6Enabled && client.ipv6Address) {
      allowed.push(`${client.ipv6Address}/128`);
    }
    const routedSubnets = server.ipv6Enabled
      ? parseIpv6SubnetList(client.ipv6RoutedSubnets || '')
      : [];
    for (const subnet of routedSubnets) {
      if (!allowed.includes(subnet)) {
        allowed.push(subnet);
      }
    }

    lines.push('');
    lines.push(`# Client: ${client.name} (${client.ownerEmail})`);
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
    const iface = (db.serverSettings.interfaceName || 'wg0').replace(/[^a-zA-Z0-9_-]/g, '');
    const confPath = path.join(WG_CONFIG_DIR, `${iface}.conf`);
    const content = renderServerWgConf(db);
    fs.writeFileSync(confPath, content, { encoding: 'utf-8', mode: 0o600 });
    return confPath;
  } catch (err) {
    console.warn('WireGuard-Konfigurationsdatei konnte nicht geschrieben werden:', err);
    return null;
  }
}

async function isInterfaceUp(iface: string): Promise<boolean> {
  try {
    await execFileAsync('ip', ['link', 'show', 'dev', iface]);
    return true;
  } catch {
    return false;
  }
}

export async function syncWireGuardRuntime(
  db: WireGateDatabase,
  options: { fullRestart?: boolean } = {}
): Promise<void> {
  const confPath = writeWgConfFile(db);
  if (!WG_RUNTIME_ENABLED || !confPath) return;

  const iface = (db.serverSettings.interfaceName || 'wg0').replace(/[^a-zA-Z0-9_-]/g, '');
  try {
    const up = await isInterfaceUp(iface);

    if (options.fullRestart && up) {
      await execFileAsync('wg-quick', ['down', confPath]).catch(() => undefined);
      await execFileAsync('wg-quick', ['up', confPath]);
      return;
    }

    if (!up) {
      await execFileAsync('wg-quick', ['up', confPath]);
    } else {
      await execFileAsync('bash', ['-c', `wg syncconf "${iface}" <(wg-quick strip "${confPath}")`]);
    }
  } catch (err) {
    console.warn(
      `WireGuard-Interface "${iface}" konnte nicht synchronisiert werden (läuft Container mit NET_ADMIN?):`,
      err instanceof Error ? err.message : err
    );
  }
}

export async function getWireGuardRuntimeStatus(ifaceName: string): Promise<{
  runtimeEnabled: boolean;
  interfaceUp: boolean;
  peers: Array<{
    publicKey: string;
    latestHandshake: number;
    transferRx: number;
    transferTx: number;
  }>;
}> {
  const iface = (ifaceName || 'wg0').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!WG_RUNTIME_ENABLED) {
    return { runtimeEnabled: false, interfaceUp: false, peers: [] };
  }

  try {
    const up = await isInterfaceUp(iface);
    if (!up) {
      return { runtimeEnabled: true, interfaceUp: false, peers: [] };
    }
    const { stdout } = await execFileAsync('wg', ['show', iface, 'dump']);
    const lines = stdout.trim().split('\n').slice(1);
    const peers = lines
      .map((line) => line.split('\t'))
      .filter((cols) => cols.length >= 7)
      .map((cols) => ({
        publicKey: cols[0],
        latestHandshake: parseInt(cols[4] || '0', 10) || 0,
        transferRx: parseInt(cols[5] || '0', 10) || 0,
        transferTx: parseInt(cols[6] || '0', 10) || 0,
      }));
    return { runtimeEnabled: true, interfaceUp: true, peers };
  } catch {
    return { runtimeEnabled: true, interfaceUp: false, peers: [] };
  }
}
