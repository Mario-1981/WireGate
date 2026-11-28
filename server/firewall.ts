import { execFile } from 'child_process';
import fs from 'fs';
import path from 'path';
import { promisify } from 'util';
import {
  parseIpv4SubnetList,
  parseIpv6CidrRange,
  parseIpv6SubnetList,
  resolveEffectiveInternetGateway,
  type StoredFirewallConfig,
  type StoredFirewallRule,
  type StoredInternetGateway,
  type WireGateDatabase,
} from './store.ts';

const execFileAsync = promisify(execFile);

const WG_RUNTIME_ENABLED = process.env.WG_RUNTIME_ENABLED === 'true';
const WG_CONFIG_DIR = process.env.WG_CONFIG_DIR || '/etc/wireguard';
const CHAIN_NAME = 'WIREGATE_FWD';
const GW_NAT_CHAIN = 'WIREGATE_GW_NAT';
const PBR_SUPPRESS_PREF = 10000;
const PBR_GATEWAY_PREF = 20000;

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

interface GatewayRoutingBinding {
  gateway: StoredInternetGateway;
  interfaceName: string;
  routingTable: number;
  ipv4Sources: string[];
  ipv6Sources: string[];
}

function dedupe(items: string[]): string[] {
  return Array.from(new Set(items.filter(Boolean)));
}

function collectGatewayBindings(db: WireGateDatabase): {
  activeGateways: Array<{ gateway: StoredInternetGateway; interfaceName: string }>;
  bindings: GatewayRoutingBinding[];
} {
  const enabledGateways = (db.internetGateways || [])
    .filter((g) => g.enabled)
    .map((g) => ({
      gateway: g,
      interfaceName: sanitizeIface(g.interfaceName, `wg-gw${g.slot || 1}`),
    }));

  const ipv6Active = Boolean(db.serverSettings.ipv6Enabled);
  const byGatewayId = new Map<string, { ipv4: string[]; ipv6: string[] }>();

  for (const client of db.clients) {
    if (!client.enabled) continue;
    const effective = resolveEffectiveInternetGateway(db, client);
    if (!effective.gateway) continue;

    const bucket = byGatewayId.get(effective.gateway.id) || { ipv4: [], ipv6: [] };
    if (client.ipv4Address) {
      bucket.ipv4.push(`${client.ipv4Address.trim()}/32`);
    }
    for (const subnet of parseIpv4SubnetList(client.ipv4RoutedSubnets || '')) {
      bucket.ipv4.push(subnet);
    }
    if (ipv6Active) {
      if (client.ipv6Address) {
        bucket.ipv6.push(`${client.ipv6Address.trim()}/128`);
      }
      for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
        bucket.ipv6.push(subnet);
      }
    }
    byGatewayId.set(effective.gateway.id, bucket);
  }

  const bindings: GatewayRoutingBinding[] = [];
  for (const item of enabledGateways) {
    const bucket = byGatewayId.get(item.gateway.id);
    if (!bucket) continue;
    const ipv4Sources = dedupe(bucket.ipv4);
    const ipv6Sources = dedupe(bucket.ipv6);
    if (ipv4Sources.length === 0 && ipv6Sources.length === 0) continue;
    bindings.push({
      gateway: item.gateway,
      interfaceName: item.interfaceName,
      routingTable: Math.max(201, Math.min(250, Math.floor(item.gateway.routingTable || 201))),
      ipv4Sources,
      ipv6Sources,
    });
  }

  return { activeGateways: enabledGateways, bindings };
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
  gatewayInterfaces: string[];
  gatewayBindings: GatewayRoutingBinding[];
  gatewayScript: string;
  script: string;
}

function buildGatewayRoutingScriptSection(
  iface: string,
  ipv6Active: boolean,
  activeGateways: Array<{ gateway: StoredInternetGateway; interfaceName: string }>,
  bindings: GatewayRoutingBinding[]
): string[] {
  const lines: string[] = [
    '# --- Internet-Gateways: Policy-Based Routing & Tunnel-NAT ---',
    `# Interne Netze (VPN, delegierte Subnetze, lokales LAN) laufen per suppress_prefixlength 0 immer über den Server (main).`,
    `while ip -4 rule del pref ${PBR_SUPPRESS_PREF} 2>/dev/null; do :; done`,
    `while ip -4 rule del pref ${PBR_GATEWAY_PREF} 2>/dev/null; do :; done`,
  ];

  if (ipv6Active) {
    lines.push(
      `while ip -6 rule del pref ${PBR_SUPPRESS_PREF} 2>/dev/null; do :; done`,
      `while ip -6 rule del pref ${PBR_GATEWAY_PREF} 2>/dev/null; do :; done`
    );
  }

  lines.push(
    `iptables -t nat -N ${GW_NAT_CHAIN} 2>/dev/null || true`,
    `iptables -t nat -F ${GW_NAT_CHAIN}`,
    `iptables -t nat -C POSTROUTING -j ${GW_NAT_CHAIN} 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j ${GW_NAT_CHAIN}`
  );
  if (ipv6Active) {
    lines.push(
      `ip6tables -t nat -N ${GW_NAT_CHAIN} 2>/dev/null || true`,
      `ip6tables -t nat -F ${GW_NAT_CHAIN}`,
      `ip6tables -t nat -C POSTROUTING -j ${GW_NAT_CHAIN} 2>/dev/null || ip6tables -t nat -I POSTROUTING 1 -j ${GW_NAT_CHAIN}`
    );
  }

  if (activeGateways.length === 0) {
    lines.push('# Keine aktiven Internet-Gateways konfiguriert.');
    return lines;
  }

  for (const item of activeGateways) {
    lines.push(`iptables -t nat -A ${GW_NAT_CHAIN} -o ${item.interfaceName} -j MASQUERADE`);
    if (ipv6Active) {
      lines.push(`ip6tables -t nat -A ${GW_NAT_CHAIN} -o ${item.interfaceName} -j MASQUERADE`);
    }
  }

  if (bindings.length > 0) {
    lines.push(`ip -4 rule add pref ${PBR_SUPPRESS_PREF} lookup main suppress_prefixlength 0`);
    if (ipv6Active) {
      lines.push(`ip -6 rule add pref ${PBR_SUPPRESS_PREF} lookup main suppress_prefixlength 0`);
    }

    for (const binding of bindings) {
      lines.push(
        `# Gateway "${binding.gateway.name}" -> Interface ${binding.interfaceName} (Tabelle ${binding.routingTable})`
      );
      lines.push(
        `ip link show dev ${binding.interfaceName} >/dev/null 2>&1 && ip -4 route replace default dev ${binding.interfaceName} table ${binding.routingTable} || true`
      );
      for (const s4 of binding.ipv4Sources) {
        lines.push(
          `ip -4 rule add pref ${PBR_GATEWAY_PREF} iif ${iface} from ${s4} lookup ${binding.routingTable}`
        );
      }
      if (ipv6Active && binding.ipv6Sources.length > 0) {
        lines.push(
          `ip link show dev ${binding.interfaceName} >/dev/null 2>&1 && ip -6 route replace default dev ${binding.interfaceName} table ${binding.routingTable} || true`
        );
        for (const s6 of binding.ipv6Sources) {
          lines.push(
            `ip -6 rule add pref ${PBR_GATEWAY_PREF} iif ${iface} from ${s6} lookup ${binding.routingTable}`
          );
        }
      }
    }
  } else {
    lines.push('# Aktive Internet-Gateways vorhanden, aktuell sind keine Clients zugeordnet.');
  }

  return lines;
}

export function compileGatewayRoutingScript(db: WireGateDatabase): string {
  const iface = sanitizeIface(db.serverSettings.interfaceName, 'wg0');
  const ipv6Active = Boolean(db.serverSettings.ipv6Enabled);
  const { activeGateways, bindings } = collectGatewayBindings(db);
  const lines = [
    '#!/usr/bin/env bash',
    ...buildGatewayRoutingScriptSection(iface, ipv6Active, activeGateways, bindings),
  ];
  return `${lines.join('\n')}\n`;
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
  const { activeGateways, bindings } = collectGatewayBindings(db);
  const gatewayInterfaces = activeGateways.map((g) => g.interfaceName);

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
      const exitIfaces = dedupe([wan, ...gatewayInterfaces]);
      for (const exitIface of exitIfaces) {
        for (const s4 of src.ipv4) {
          pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', exitIface, '-s', s4, ...proto4, '-j', jump]);
        }
        for (const s6 of src.ipv6) {
          pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', exitIface, '-s', s6, ...proto6, '-j', jump]);
        }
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

  // 4. Internet Gateway Forwarding & WAN Kill-Switch for Gateway-Assigned Clients
  for (const binding of bindings) {
    for (const s4 of binding.ipv4Sources) {
      pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', binding.interfaceName, '-s', s4, '-j', 'ACCEPT']);
      // Prevent silent fallback to server WAN if gateway tunnel is down
      pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-s', s4, '-j', 'DROP']);
    }
    for (const s6 of binding.ipv6Sources) {
      pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', binding.interfaceName, '-s', s6, '-j', 'ACCEPT']);
      pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-s', s6, '-j', 'DROP']);
    }
  }

  // 5. Default Policy (Internet-Only Isolation vs Open VPN)
  if (fw.defaultPolicy === 'internet-only') {
    // Allow Internet access over Server WAN for non-gateway clients
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-j', 'ACCEPT']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', wan, '-j', 'ACCEPT']);
    // Isolate VPN peers & block everything else not explicitly permitted above
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-j', 'DROP']);
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-j', 'DROP']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-o', iface, '-j', 'DROP']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-j', 'DROP']);
  } else {
    // Open VPN: allow internet & all peer-to-peer traffic (gateway clients already blocked from WAN above)
    pushRule('ipv4', ['-A', CHAIN_NAME, '-i', iface, '-j', 'ACCEPT']);
    pushRule('ipv6', ['-A', CHAIN_NAME, '-i', iface, '-j', 'ACCEPT']);
  }

  const hookIfaces = dedupe([iface, ...gatewayInterfaces]);
  const gatewaySection = buildGatewayRoutingScriptSection(iface, ipv6Active, activeGateways, bindings);

  // Build readable shell preview script
  const lines: string[] = [
    '#!/usr/bin/env bash',
    `# WireGate Firewall Policy (${fw.defaultPolicy}) — Interface: ${iface}, WAN: ${wan}`,
    `# Same-User Mesh: ${fw.allowSameUserCommunication ? 'enabled' : 'disabled'} | Active Rules: ${fw.rules.filter((r) => r.enabled).length} | Active Internet Gateways: ${activeGateways.length}`,
    '',
    '# --- IPv4 (iptables) ---',
    `iptables -N ${CHAIN_NAME} 2>/dev/null || true`,
    `iptables -F ${CHAIN_NAME}`,
    ...hookIfaces.flatMap((h) => [
      `iptables -C FORWARD -i ${h} -j ${CHAIN_NAME} 2>/dev/null || iptables -I FORWARD 1 -i ${h} -j ${CHAIN_NAME}`,
      `iptables -C FORWARD -o ${h} -j ${CHAIN_NAME} 2>/dev/null || iptables -I FORWARD 1 -o ${h} -j ${CHAIN_NAME}`,
    ]),
    ...ipv4Rules.map((args) => `iptables ${args.join(' ')}`),
  ];

  if (ipv6Active) {
    lines.push(
      '',
      '# --- IPv6 (ip6tables) ---',
      `ip6tables -N ${CHAIN_NAME} 2>/dev/null || true`,
      `ip6tables -F ${CHAIN_NAME}`,
      ...hookIfaces.flatMap((h) => [
        `ip6tables -C FORWARD -i ${h} -j ${CHAIN_NAME} 2>/dev/null || ip6tables -I FORWARD 1 -i ${h} -j ${CHAIN_NAME}`,
        `ip6tables -C FORWARD -o ${h} -j ${CHAIN_NAME} 2>/dev/null || ip6tables -I FORWARD 1 -o ${h} -j ${CHAIN_NAME}`,
      ]),
      ...ipv6Rules.map((args) => `ip6tables ${args.join(' ')}`)
    );
  }

  lines.push('', ...gatewaySection);

  return {
    ipv4Rules,
    ipv6Rules,
    gatewayInterfaces,
    gatewayBindings: bindings,
    gatewayScript: `#!/usr/bin/env bash\n${gatewaySection.join('\n')}\n`,
    script: `${lines.join('\n')}\n`,
  };
}

function resolveBinaryPath(binary: 'iptables' | 'ip6tables' | 'ip'): string | null {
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
  hookIfaces: string[],
  rules: string[][]
): Promise<void> {
  // Ensure chain exists
  await execFileAsync(binaryPath, ['-N', CHAIN_NAME]).catch(() => undefined);
  // Flush existing rules cleanly
  await execFileAsync(binaryPath, ['-F', CHAIN_NAME]);

  // Ensure FORWARD jumps to WIREGATE_FWD at position 1 (takes precedence over generic ACCEPT hooks)
  for (const hookIface of hookIfaces) {
    const hasInHook = await execFileAsync(binaryPath, ['-C', 'FORWARD', '-i', hookIface, '-j', CHAIN_NAME])
      .then(() => true)
      .catch(() => false);
    if (!hasInHook) {
      await execFileAsync(binaryPath, ['-I', 'FORWARD', '1', '-i', hookIface, '-j', CHAIN_NAME]);
    }

    const hasOutHook = await execFileAsync(binaryPath, ['-C', 'FORWARD', '-o', hookIface, '-j', CHAIN_NAME])
      .then(() => true)
      .catch(() => false);
    if (!hasOutHook) {
      await execFileAsync(binaryPath, ['-I', 'FORWARD', '1', '-o', hookIface, '-j', CHAIN_NAME]);
    }
  }

  for (const args of rules) {
    await execFileAsync(binaryPath, args);
  }
}

async function applyGatewayNatChain(
  binaryPath: string,
  gatewayInterfaces: string[]
): Promise<void> {
  await execFileAsync(binaryPath, ['-t', 'nat', '-N', GW_NAT_CHAIN]).catch(() => undefined);
  await execFileAsync(binaryPath, ['-t', 'nat', '-F', GW_NAT_CHAIN]);

  const hasHook = await execFileAsync(binaryPath, ['-t', 'nat', '-C', 'POSTROUTING', '-j', GW_NAT_CHAIN])
    .then(() => true)
    .catch(() => false);
  if (!hasHook) {
    await execFileAsync(binaryPath, ['-t', 'nat', '-I', 'POSTROUTING', '1', '-j', GW_NAT_CHAIN]);
  }

  for (const gwIface of gatewayInterfaces) {
    await execFileAsync(binaryPath, ['-t', 'nat', '-A', GW_NAT_CHAIN, '-o', gwIface, '-j', 'MASQUERADE']);
  }
}

async function flushIpRulesByPref(ipPath: string, familyFlag: '-4' | '-6', pref: number): Promise<void> {
  for (let attempt = 0; attempt < 256; attempt += 1) {
    const removed = await execFileAsync(ipPath, [familyFlag, 'rule', 'del', 'pref', String(pref)])
      .then(() => true)
      .catch(() => false);
    if (!removed) break;
  }
}

async function applyGatewayPolicyRouting(
  ipPath: string,
  iface: string,
  ipv6Active: boolean,
  bindings: GatewayRoutingBinding[]
): Promise<void> {
  await flushIpRulesByPref(ipPath, '-4', PBR_SUPPRESS_PREF);
  await flushIpRulesByPref(ipPath, '-4', PBR_GATEWAY_PREF);
  if (ipv6Active) {
    await flushIpRulesByPref(ipPath, '-6', PBR_SUPPRESS_PREF);
    await flushIpRulesByPref(ipPath, '-6', PBR_GATEWAY_PREF);
  }

  if (bindings.length === 0) return;

  // Priority 1: Always route specific internal subnets (VPN, delegated subnets, local LANs) via main
  await execFileAsync(ipPath, [
    '-4',
    'rule',
    'add',
    'pref',
    String(PBR_SUPPRESS_PREF),
    'lookup',
    'main',
    'suppress_prefixlength',
    '0',
  ]);
  if (ipv6Active) {
    await execFileAsync(ipPath, [
      '-6',
      'rule',
      'add',
      'pref',
      String(PBR_SUPPRESS_PREF),
      'lookup',
      'main',
      'suppress_prefixlength',
      '0',
    ]).catch(() => undefined);
  }

  // Priority 2: Send Internet-bound traffic of assigned clients into their gateway routing table
  for (const binding of bindings) {
    const tableStr = String(binding.routingTable);
    const linkUp = await execFileAsync(ipPath, ['link', 'show', 'dev', binding.interfaceName])
      .then(() => true)
      .catch(() => false);

    if (linkUp) {
      await execFileAsync(ipPath, [
        '-4',
        'route',
        'replace',
        'default',
        'dev',
        binding.interfaceName,
        'table',
        tableStr,
      ]).catch(() => undefined);

      if (ipv6Active && binding.ipv6Sources.length > 0) {
        await execFileAsync(ipPath, [
          '-6',
          'route',
          'replace',
          'default',
          'dev',
          binding.interfaceName,
          'table',
          tableStr,
        ]).catch(() => undefined);
      }
    }

    for (const s4 of binding.ipv4Sources) {
      await execFileAsync(ipPath, [
        '-4',
        'rule',
        'add',
        'pref',
        String(PBR_GATEWAY_PREF),
        'iif',
        iface,
        'from',
        s4,
        'lookup',
        tableStr,
      ]);
    }

    if (ipv6Active) {
      for (const s6 of binding.ipv6Sources) {
        await execFileAsync(ipPath, [
          '-6',
          'rule',
          'add',
          'pref',
          String(PBR_GATEWAY_PREF),
          'iif',
          iface,
          'from',
          s6,
          'lookup',
          tableStr,
        ]).catch(() => undefined);
      }
    }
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

  const hookIfaces = dedupe([iface, ...plan.gatewayInterfaces]);

  try {
    await applyTableRules(iptablesPath, hookIfaces, plan.ipv4Rules);
    await applyGatewayNatChain(iptablesPath, plan.gatewayInterfaces);

    if (db.serverSettings.ipv6Enabled) {
      const ip6tablesPath = resolveBinaryPath('ip6tables');
      if (ip6tablesPath) {
        await applyTableRules(ip6tablesPath, hookIfaces, plan.ipv6Rules);
        await applyGatewayNatChain(ip6tablesPath, plan.gatewayInterfaces);
      }
    }

    const ipPath = resolveBinaryPath('ip');
    if (ipPath) {
      await applyGatewayPolicyRouting(
        ipPath,
        iface,
        Boolean(db.serverSettings.ipv6Enabled),
        plan.gatewayBindings
      );
    }

    return { applied: true, runtimeAvailable: true, script: plan.script };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`Firewall-Regeln (${CHAIN_NAME}) konnten nicht angewendet werden:`, msg);
    return { applied: false, runtimeAvailable: true, script: plan.script, error: msg };
  }
}

