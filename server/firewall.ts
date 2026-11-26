import { execFile } from 'child_process';
import fs from 'fs';
import path from 'path';
import { promisify } from 'util';
import {
  parseIpv4SubnetList,
  parseIpv6CidrRange,
  parseIpv6SubnetList,
  type StoredFirewallConfig,
  type StoredFirewallRule,
  type WireGateDatabase,
} from './store.ts';

const execFileAsync = promisify(execFile);

const WG_RUNTIME_ENABLED = process.env.WG_RUNTIME_ENABLED === 'true';
const WG_CONFIG_DIR = process.env.WG_CONFIG_DIR || '/etc/wireguard';
const CHAIN_NAME = 'WIREGATE_FWD';

export function isValidIpv4Cidr(cidr: string): boolean {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  const [ip, prefixStr] = parts;
  if (!/^\d+$/.test(prefixStr)) return false;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 0 || prefix > 32) return false;
  const octets = ip.split('.');
  if (octets.length !== 4) return false;
  return octets.every((o) => /^\d+$/.test(o) && parseInt(o, 10) >= 0 && parseInt(o, 10) <= 255);
}

export function isValidIpCidr(cidr: string): { valid: boolean; family?: 'ipv4' | 'ipv6' } {
  const clean = cidr.trim();
  if (!clean) return { valid: false };
  if (isValidIpv4Cidr(clean)) return { valid: true, family: 'ipv4' };
  if (parseIpv6CidrRange(clean)) return { valid: true, family: 'ipv6' };
  return { valid: false };
}

export function validatePortsSpec(ports: string): { valid: boolean; normalized: string } {
  const clean = ports.replace(/\s+/g, '');
  if (!clean) return { valid: true, normalized: '' };
  const tokens = clean.split(',').filter(Boolean);
  if (tokens.length === 0 || tokens.length > 12) return { valid: false, normalized: '' };
  for (const token of tokens) {
    const rangeMatch = token.match(/^(\d+)(?::(\d+))?$/);
    if (!rangeMatch) return { valid: false, normalized: '' };
    const start = parseInt(rangeMatch[1], 10);
    const end = rangeMatch[2] ? parseInt(rangeMatch[2], 10) : start;
    if (start < 1 || start > 65535 || end < 1 || end > 65535 || end < start) {
      return { valid: false, normalized: '' };
    }
  }
  return { valid: true, normalized: tokens.join(',') };
}

function sanitizeIface(name: string, fallback: string): string {
  const clean = (name || '').trim().replace(/[^a-zA-Z0-9_.-]/g, '');
  return clean || fallback;
}

interface ResolvedEndpoints {
  ipv4: string[];
  ipv6: string[];
}

function dedupe(items: string[]): string[] {
  return Array.from(new Set(items.filter(Boolean)));
}

function resolveEntityAddresses(
  db: WireGateDatabase,
  type: 'all-vpn' | 'user' | 'client' | 'subnet',
  id: string
): ResolvedEndpoints {
  const ipv4: string[] = [];
  const ipv6: string[] = [];

  if (type === 'all-vpn') {
    if (db.serverSettings.ipv4Cidr) ipv4.push(db.serverSettings.ipv4Cidr.trim());
    if (
      db.serverSettings.ipv4DelegationPrefix &&
      db.serverSettings.ipv4DelegationPrefix.trim().toLowerCase() !==
        db.serverSettings.ipv4Cidr.trim().toLowerCase()
    ) {
      ipv4.push(db.serverSettings.ipv4DelegationPrefix.trim());
    }
    if (db.serverSettings.ipv6Enabled) {
      if (db.serverSettings.ipv6Cidr) ipv6.push(db.serverSettings.ipv6Cidr.trim());
      if (
        db.serverSettings.ipv6DelegationPrefix &&
        db.serverSettings.ipv6DelegationPrefix.trim().toLowerCase() !==
          db.serverSettings.ipv6Cidr.trim().toLowerCase()
      ) {
        ipv6.push(db.serverSettings.ipv6DelegationPrefix.trim());
      }
    }
    return { ipv4: dedupe(ipv4), ipv6: dedupe(ipv6) };
  }

  if (type === 'subnet') {
    const check = isValidIpCidr(id);
    if (check.valid && check.family === 'ipv4') ipv4.push(id.trim());
    if (check.valid && check.family === 'ipv6') ipv6.push(id.trim());
    return { ipv4: dedupe(ipv4), ipv6: dedupe(ipv6) };
  }

  const matchedClients =
    type === 'client'
      ? db.clients.filter((c) => c.enabled && c.id === id)
      : db.clients.filter((c) => c.enabled && c.ownerId === id);

  for (const client of matchedClients) {
    if (client.ipv4Address) {
      ipv4.push(`${client.ipv4Address.trim()}/32`);
    }
    for (const subnet of parseIpv4SubnetList(client.ipv4RoutedSubnets || '')) {
      ipv4.push(subnet);
    }
    if (db.serverSettings.ipv6Enabled) {
      if (client.ipv6Address) {
        ipv6.push(`${client.ipv6Address.trim()}/128`);
      }
      for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
        ipv6.push(subnet);
      }
    }
  }

  return { ipv4: dedupe(ipv4), ipv6: dedupe(ipv6) };
}

function buildProtoArgs(rule: StoredFirewallRule, family: 'ipv4' | 'ipv6'): string[] {
  if (rule.protocol === 'all') return [];
  if (rule.protocol === 'icmp') {
    return ['-p', family === 'ipv6' ? 'ipv6-icmp' : 'icmp'];
  }
  const args = ['-p', rule.protocol];
  const { valid, normalized } = validatePortsSpec(rule.ports || '');
  if (valid && normalized) {
    if (normalized.includes(',')) {
      args.push('-m', 'multiport', '--dports', normalized);
    } else {
      args.push('--dport', normalized);
    }
  }
  return args;
}

export interface CompiledFirewallPlan {
  ipv4Rules: string[][];
  ipv6Rules: string[][];
  script: string;
}

export function compileFirewallPlan(db: WireGateDatabase): CompiledFirewallPlan {
  const fw: StoredFirewallConfig = db.firewall || {
    defaultPolicy: 'internet-only',
    allowSameUserCommunication: false,
    rules: [],
    updatedBy: 'system',
    updatedAt: new Date().toISOString(),
  };

  const iface = sanitizeIface(db.serverSettings.interfaceName, 'wg0');
  const wan = sanitizeIface(db.serverSettings.wanInterface, 'eth0');
  const ipv6Active = Boolean(db.serverSettings.ipv6Enabled);

  const ipv4Rules: string[][] = [];
  const ipv6Rules: string[][] = [];

  const pushRule = (family: 'ipv4' | 'ipv6', args: string[]) => {
    if (family === 'ipv4') ipv4Rules.push(args);
    else if (ipv6Active) ipv6Rules.push(args);
  };

  // 1. Always allow established & related return traffic
  pushRule('ipv4', ['-A', CHAIN_NAME, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT']);
  pushRule('ipv6', ['-A', CHAIN_NAME, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT']);

  // 2. Explicit ACL rules (evaluated in order)
  for (const rule of fw.rules) {
    if (!rule.enabled) continue;
    const jump = rule.action === 'deny' ? 'DROP' : 'ACCEPT';
    const src = resolveEntityAddresses(db, rule.sourceType, rule.sourceId);

    if (rule.targetType === 'internet') {
      const proto4 = buildProtoArgs(rule, 'ipv4');
      const proto6 = buildProtoArgs(rule, 'ipv6');
      for (const s4 of src.ipv4) {
        pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-s', s4, ...proto4, '-j', jump]);
      }
      for (const s6 of src.ipv6) {
        pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-s', s6, ...proto6, '-j', jump]);
      }
      continue;
    }

    const dst = resolveEntityAddresses(db, rule.targetType, rule.targetId);
    const restrictOutToVpn = rule.targetType !== 'subnet';
    const proto4 = buildProtoArgs(rule, 'ipv4');
    const proto6 = buildProtoArgs(rule, 'ipv6');

    for (const s4 of src.ipv4) {
      for (const d4 of dst.ipv4) {
        const outArgs = restrictOutToVpn ? ['-o', iface] : [];
        pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, ...outArgs, '-s', s4, '-d', d4, ...proto4, '-j', jump]);
        if (rule.bidirectional && !(s4 === d4 && rule.sourceType === rule.targetType)) {
          const revInArgs = restrictOutToVpn ? ['-i', iface] : [];
          pushRule('ipv4', ['-A', CHAIN_NAME, ...revInArgs, '-o', iface, '-s', d4, '-d', s4, ...proto4, '-j', jump]);
        }
      }
    }

    for (const s6 of src.ipv6) {
      for (const d6 of dst.ipv6) {
        const outArgs = restrictOutToVpn ? ['-o', iface] : [];
        pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, ...outArgs, '-s', s6, '-d', d6, ...proto6, '-j', jump]);
        if (rule.bidirectional && !(s6 === d6 && rule.sourceType === rule.targetType)) {
          const revInArgs = restrictOutToVpn ? ['-i', iface] : [];
          pushRule('ipv6', ['-A', CHAIN_NAME, ...revInArgs, '-o', iface, '-s', d6, '-d', s6, ...proto6, '-j', jump]);
        }
      }
    }
  }

  // 3. Optional Same-User Device Mesh (a user's own devices can talk to each other)
  if (fw.allowSameUserCommunication) {
    const byOwner = new Map<string, typeof db.clients>();
    for (const client of db.clients) {
      if (!client.enabled) continue;
      const list = byOwner.get(client.ownerId) || [];
      list.push(client);
      byOwner.set(client.ownerId, list);
    }

    for (const userClients of byOwner.values()) {
      if (userClients.length < 2) continue;
      for (let i = 0; i < userClients.length; i++) {
        for (let j = i + 1; j < userClients.length; j++) {
          const a = userClients[i];
          const b = userClients[j];
          if (a.ipv4Address && b.ipv4Address) {
            const a4List = dedupe([`${a.ipv4Address}/32`, ...parseIpv4SubnetList(a.ipv4RoutedSubnets || '')]);
            const b4List = dedupe([`${b.ipv4Address}/32`, ...parseIpv4SubnetList(b.ipv4RoutedSubnets || '')]);
            for (const a4 of a4List) {
              for (const b4 of b4List) {
                pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-s', a4, '-d', b4, '-j', 'ACCEPT']);
                pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-s', b4, '-d', a4, '-j', 'ACCEPT']);
              }
            }
          }
          if (ipv6Active && a.ipv6Address && b.ipv6Address) {
            const a6List = dedupe([`${a.ipv6Address}/128`, ...parseIpv6SubnetList(a.ipv6RoutedSubnets || '')]);
            const b6List = dedupe([`${b.ipv6Address}/128`, ...parseIpv6SubnetList(b.ipv6RoutedSubnets || '')]);
            for (const a6 of a6List) {
              for (const b6 of b6List) {
                pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-s', a6, '-d', b6, '-j', 'ACCEPT']);
                pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-s', b6, '-d', a6, '-j', 'ACCEPT']);
              }
            }
          }
        }
      }
    }
  }

  // 4. Default Policy (Internet-Only Isolation vs Open VPN)
  if (fw.defaultPolicy === 'internet-only') {
    // Allow Internet access over WAN
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-j', 'ACCEPT']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-j', 'ACCEPT']);
    // Isolate VPN peers & block everything else not explicitly permitted above
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-j', 'DROP']);
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-j', 'DROP']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-j', 'DROP']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-j', 'DROP']);
  } else {
    // Open VPN: allow internet & all peer-to-peer traffic
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-j', 'ACCEPT']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-j', 'ACCEPT']);
  }

  // Build readable shell preview script
  const lines: string[] = [
    '#!/usr/bin/env bash',
    `# WireGate Firewall Policy (${fw.defaultPolicy}) — Interface: ${iface}, WAN: ${wan}`,
    `# Same-User Mesh: ${fw.allowSameUserCommunication ? 'enabled' : 'disabled'} | Active Rules: ${fw.rules.filter((r) => r.enabled).length}`,
    '',
    '# --- IPv4 (iptables) ---',
    `iptables -N ${CHAIN_NAME} 2>/dev/null || true`,
    `iptables -F ${CHAIN_NAME}`,
    `iptables -C FORWARD -i ${iface} -j ${CHAIN_NAME} 2>/dev/null || iptables -I FORWARD 1 -i ${iface} -j ${CHAIN_NAME}`,
    `iptables -C FORWARD -o ${iface} -j ${CHAIN_NAME} 2>/dev/null || iptables -I FORWARD 1 -o ${iface} -j ${CHAIN_NAME}`,
    ...ipv4Rules.map((args) => `iptables ${args.join(' ')}`),
  ];

  if (ipv6Active) {
    lines.push(
      '',
      '# --- IPv6 (ip6tables) ---',
      `ip6tables -N ${CHAIN_NAME} 2>/dev/null || true`,
      `ip6tables -F ${CHAIN_NAME}`,
      `ip6tables -C FORWARD -i ${iface} -j ${CHAIN_NAME} 2>/dev/null || ip6tables -I FORWARD 1 -i ${iface} -j ${CHAIN_NAME}`,
      `ip6tables -C FORWARD -o ${iface} -j ${CHAIN_NAME} 2>/dev/null || ip6tables -I FORWARD 1 -o ${iface} -j ${CHAIN_NAME}`,
      ...ipv6Rules.map((args) => `ip6tables ${args.join(' ')}`)
    );
  }

  return {
    ipv4Rules,
    ipv6Rules,
    script: `${lines.join('\n')}\n`,
  };
}

function resolveBinaryPath(binary: 'iptables' | 'ip6tables'): string | null {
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
      // try next path
    }
  }
  return null;
}

export function isFirewallRuntimeAvailable(): boolean {
  return WG_RUNTIME_ENABLED && resolveBinaryPath('iptables') !== null;
}

async function applyTableRules(
  binaryPath: string,
  iface: string,
  rules: string[][]
): Promise<void> {
  // Ensure chain exists
  await execFileAsync(binaryPath, ['-N', CHAIN_NAME]).catch(() => undefined);
  // Flush existing rules cleanly
  await execFileAsync(binaryPath, ['-F', CHAIN_NAME]);

  // Ensure FORWARD jumps to WIREGATE_FWD at position 1 (takes precedence over generic ACCEPT hooks)
  const hasInHook = await execFileAsync(binaryPath, ['-C', 'FORWARD', '-i', iface, '-j', CHAIN_NAME])
    .then(() => true)
    .catch(() => false);
  if (!hasInHook) {
    await execFileAsync(binaryPath, ['-I', 'FORWARD', '1', '-i', iface, '-j', CHAIN_NAME]);
  }

  const hasOutHook = await execFileAsync(binaryPath, ['-C', 'FORWARD', '-o', iface, '-j', CHAIN_NAME])
    .then(() => true)
    .catch(() => false);
  if (!hasOutHook) {
    await execFileAsync(binaryPath, ['-I', 'FORWARD', '1', '-o', iface, '-j', CHAIN_NAME]);
  }

  for (const args of rules) {
    await execFileAsync(binaryPath, args);
  }
}

export async function applyFirewallRuntime(
  db: WireGateDatabase
): Promise<{ applied: boolean; runtimeAvailable: boolean; script: string; error?: string }> {
  const plan = compileFirewallPlan(db);
  const iface = sanitizeIface(db.serverSettings.interfaceName, 'wg0');

  if (!WG_RUNTIME_ENABLED) {
    return { applied: false, runtimeAvailable: false, script: plan.script };
  }

  try {
    if (!fs.existsSync(WG_CONFIG_DIR)) {
      fs.mkdirSync(WG_CONFIG_DIR, { recursive: true });
    }
    const scriptPath = path.join(WG_CONFIG_DIR, `${iface}-firewall.sh`);
    fs.writeFileSync(scriptPath, plan.script, { encoding: 'utf-8', mode: 0o700 });
  } catch (err) {
    console.warn('Firewall-Skript konnte nicht geschrieben werden:', err);
  }

  const iptablesPath = resolveBinaryPath('iptables');
  if (!iptablesPath) {
    return { applied: false, runtimeAvailable: false, script: plan.script };
  }

  try {
    await applyTableRules(iptablesPath, iface, plan.ipv4Rules);
    if (db.serverSettings.ipv6Enabled) {
      const ip6tablesPath = resolveBinaryPath('ip6tables');
      if (ip6tablesPath) {
        await applyTableRules(ip6tablesPath, iface, plan.ipv6Rules);
      }
    }
    return { applied: true, runtimeAvailable: true, script: plan.script };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`Firewall-Regeln (${CHAIN_NAME}) konnten nicht angewendet werden:`, msg);
    return { applied: false, runtimeAvailable: true, script: plan.script, error: msg };
  }
}
