import { x25519 } from '@noble/curves/ed25519.js';
import type { ServerSecrets, ServerSettings, WireGuardClient } from '../types/wireguard';

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Generates a cryptographically valid WireGuard Curve25519 keypair (44-char base64).
 */
export function generateWireGuardKeypair(): { privateKey: string; publicKey: string } {
  const { secretKey, publicKey } = x25519.keygen();
  return {
    privateKey: bytesToBase64(secretKey),
    publicKey: bytesToBase64(publicKey),
  };
}

/**
 * Generates a 32-byte random WireGuard PresharedKey (44-char base64).
 */
export function generatePresharedKey(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

/**
 * Computes client IPv4 address from server CIDR (e.g. "10.8.0.0/24") and host offset.
 */
export function computeClientIpv4(ipv4Cidr: string, hostOffset: number): string {
  const baseIp = ipv4Cidr.split('/')[0]?.trim() || '10.8.0.0';
  const octets = baseIp.split('.').map((n) => parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return `10.8.0.${hostOffset}`;
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.${Math.min(254, Math.max(2, hostOffset))}`;
}

/**
 * Computes server gateway IPv4 CIDR (e.g. "10.8.0.1/24") from configured ipv4Cidr.
 */
export function computeServerIpv4(ipv4Cidr: string): string {
  const [baseIp, prefix] = ipv4Cidr.split('/');
  const octets = (baseIp || '10.8.0.0').trim().split('.').map((n) => parseInt(n, 10));
  const mask = prefix?.trim() || '24';
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n))) {
    return '10.8.0.1/24';
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.1/${mask}`;
}

/**
 * Computes client IPv6 ULA address from server IPv6 CIDR (e.g. "fd00:8::/64") and host offset.
 */
export function computeClientIpv6(ipv6Cidr: string, hostOffset: number): string {
  const base = ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
  const clean = base.endsWith('::') ? base : `${base.replace(/:+$/, '')}::`;
  return `${clean}${hostOffset.toString(16)}`;
}

export function parseIpv6ToBigInt(addr: string): bigint | null {
  const clean = addr.trim().toLowerCase();
  if (!clean || clean.includes('%')) return null;
  const doubleColonParts = clean.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = clean.split(':');
    if (groups.length !== 8) return null;
  }

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

export function formatBigIntToIpv6(val: bigint): string {
  const hextets: number[] = [];
  for (let i = 7; i >= 0; i--) {
    hextets.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return hextets.map((h) => h.toString(16)).join(':');
  }
  const left = hextets.slice(0, bestStart).map((h) => h.toString(16)).join(':');
  const right = hextets.slice(bestStart + bestLen).map((h) => h.toString(16)).join(':');
  return `${left}::${right}`;
}

export function parseIpv6CidrRange(cidr: string): {
  prefix: number;
  addr: bigint;
  network: bigint;
  end: bigint;
  canonical: string;
  isAligned: boolean;
} | null {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return null;
  const [addrStr, prefixStr] = parts;
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 0 || prefix > 128) return null;
  const addr = parseIpv6ToBigInt(addrStr);
  if (addr === null) return null;

  const hostBits = BigInt(128 - prefix);
  const hostMask = (1n << hostBits) - 1n;
  const network = addr & ~hostMask;
  const end = network | hostMask;
  return {
    prefix,
    addr,
    network,
    end,
    canonical: `${formatBigIntToIpv6(network)}/${prefix}`,
    isAligned: addr === network,
  };
}

export function isValidIpv6UlaCidr(cidr: string): boolean {
  const range = parseIpv6CidrRange(cidr);
  if (!range) return false;
  if (range.prefix < 8 || range.prefix > 128) return false;
  return (range.addr >> 120n) === 0xfdn;
}

export function parseIpv6SubnetList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function suggestNextIpv6Subnet(
  delegationPrefix: string,
  clients: Array<{ ipv6Address?: string; ipv6RoutedSubnets?: string }>,
  targetPrefixLength = 64,
  excludeCidrs: string[] = []
): string {
  const targetPrefix = Math.max(56, Math.min(64, Math.round(targetPrefixLength || 64)));
  const pool =
    parseIpv6CidrRange(delegationPrefix) || parseIpv6CidrRange('fd00:8:1::/48')!;
  const effectivePrefix = Math.max(targetPrefix, pool.prefix);

  const usedRanges: Array<{ start: bigint; end: bigint }> = [];
  for (const cidr of excludeCidrs) {
    const r = parseIpv6CidrRange(cidr);
    if (r) usedRanges.push({ start: r.network, end: r.end });
  }
  for (const client of clients) {
    if (client.ipv6Address) {
      const h = parseIpv6CidrRange(`${client.ipv6Address.trim()}/128`);
      if (h) usedRanges.push({ start: h.network, end: h.end });
    }
    for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
      const r = parseIpv6CidrRange(subnet);
      if (r) {
        usedRanges.push({ start: r.network, end: r.end });
      }
    }
  }

  const blockSize = 1n << BigInt(128 - effectivePrefix);
  const totalBlocks = 1n << BigInt(effectivePrefix - pool.prefix);
  const maxCheck = totalBlocks > 65535n ? 65535n : totalBlocks;

  const tryIndices: bigint[] = [];
  if (totalBlocks > 1n) {
    for (let i = 1n; i < maxCheck; i++) {
      tryIndices.push(i);
    }
    tryIndices.push(0n);
  } else {
    tryIndices.push(0n);
  }

  for (const idx of tryIndices) {
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1n;
    const overlaps = usedRanges.some((u) => start <= u.end && u.start <= end);
    if (!overlaps) {
      return `${formatBigIntToIpv6(start)}/${effectivePrefix}`;
    }
  }

  return '';
}

export function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = parseInt(part, 10);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

export function formatUint32ToIpv4(val: number): string {
  const u = val >>> 0;
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join('.');
}

export function parseIpv4CidrRange(cidr: string): {
  prefix: number;
  addr: number;
  network: number;
  end: number;
  canonical: string;
  isAligned: boolean;
} | null {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return null;
  const [addrStr, prefixStr] = parts;
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 0 || prefix > 32) return null;
  const addr = parseIpv4ToUint32(addrStr);
  if (addr === null) return null;

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (addr & mask) >>> 0;
  const hostMask = (~mask) >>> 0;
  const end = (network | hostMask) >>> 0;
  return {
    prefix,
    addr,
    network,
    end,
    canonical: `${formatUint32ToIpv4(network)}/${prefix}`,
    isAligned: addr === network,
  };
}

export function parseIpv4SubnetList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function ipv4UsableHostCount(prefix: number): number {
  if (prefix >= 31) return prefix === 32 ? 1 : 2;
  return Math.max(0, Math.pow(2, 32 - prefix) - 2);
}

export function suggestNextIpv4Subnet(
  delegationPrefix: string,
  clients: Array<{ ipv4RoutedSubnets?: string }>,
  targetPrefixLength = 24,
  excludeCidrs: string[] = []
): string {
  const pool =
    parseIpv4CidrRange(delegationPrefix) || parseIpv4CidrRange('10.100.0.0/16')!;
  const effectivePrefix = Math.max(
    pool.prefix,
    Math.min(30, Math.round(targetPrefixLength || 24))
  );

  const usedRanges: Array<{ start: number; end: number }> = [];
  for (const cidr of excludeCidrs) {
    const r = parseIpv4CidrRange(cidr);
    if (r) usedRanges.push({ start: r.network, end: r.end });
  }
  for (const client of clients) {
    for (const subnet of parseIpv4SubnetList(client.ipv4RoutedSubnets || '')) {
      const r = parseIpv4CidrRange(subnet);
      if (r) usedRanges.push({ start: r.network, end: r.end });
    }
  }

  const blockSize = Math.pow(2, 32 - effectivePrefix);
  const totalBlocks = Math.pow(2, effectivePrefix - pool.prefix);
  const maxCheck = Math.min(totalBlocks, 65536);

  const checkBlock = (idx: number): string | null => {
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1;
    const overlaps = usedRanges.some((u) => start <= u.end && u.start <= end);
    if (!overlaps) {
      return `${formatUint32ToIpv4(start)}/${effectivePrefix}`;
    }
    return null;
  };

  if (totalBlocks > 1) {
    for (let i = 1; i < maxCheck; i++) {
      const found = checkBlock(i);
      if (found) return found;
    }
    const zero = checkBlock(0);
    if (zero) return zero;
  } else {
    const zero = checkBlock(0);
    if (zero) return zero;
  }

  return '';
}

export interface SubnetCandidateClient {
  id?: string;
  name?: string;
  ipv4Address?: string;
  ipv4RoutedSubnets?: string;
  ipv6Address?: string;
  ipv6RoutedSubnets?: string;
}

export function listFreeIpv4Subnets(
  delegationPrefix: string,
  otherClients: SubnetCandidateClient[],
  targetPrefixLength = 24,
  excludeCidrs: string[] = [],
  query = '',
  limit = 60
): { items: string[]; hasMore: boolean } {
  const pool =
    parseIpv4CidrRange(delegationPrefix) || parseIpv4CidrRange('10.100.0.0/16')!;
  const effectivePrefix = Math.max(
    pool.prefix,
    Math.min(30, Math.round(targetPrefixLength || 24))
  );

  const usedRanges: Array<{ start: number; end: number }> = [];
  for (const cidr of excludeCidrs) {
    const r = parseIpv4CidrRange(cidr);
    if (r) usedRanges.push({ start: r.network, end: r.end });
  }
  for (const client of otherClients) {
    if (client.ipv4Address) {
      const h = parseIpv4CidrRange(`${client.ipv4Address.trim()}/32`);
      if (h) usedRanges.push({ start: h.network, end: h.end });
    }
    for (const subnet of parseIpv4SubnetList(client.ipv4RoutedSubnets || '')) {
      const r = parseIpv4CidrRange(subnet);
      if (r) usedRanges.push({ start: r.network, end: r.end });
    }
  }

  const blockSize = Math.pow(2, 32 - effectivePrefix);
  const totalBlocks = Math.pow(2, effectivePrefix - pool.prefix);
  const maxScan = Math.min(totalBlocks, 65536);
  const q = query.trim().toLowerCase();

  const items: string[] = [];
  const seen = new Set<string>();
  let hasMore = false;

  const tryIdx = (idx: number): boolean => {
    if (idx < 0 || idx >= totalBlocks) return false;
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1;
    if (usedRanges.some((u) => start <= u.end && u.start <= end)) return false;
    const canonical = `${formatUint32ToIpv4(start)}/${effectivePrefix}`;
    if (q && !canonical.toLowerCase().includes(q)) return false;
    if (seen.has(canonical)) return false;
    if (items.length >= limit) {
      hasMore = true;
      return true;
    }
    seen.add(canonical);
    items.push(canonical);
    return false;
  };

  // If user typed a specific IPv4 or CIDR inside a huge pool (e.g. /8), jump near it first
  if (q) {
    const ipCandidate = q.split('/')[0];
    const parsedIp = parseIpv4ToUint32(ipCandidate);
    if (parsedIp !== null && parsedIp >= pool.network && parsedIp <= pool.end) {
      const jumpIdx = Math.floor((parsedIp - pool.network) / blockSize);
      tryIdx(jumpIdx);
    }
  }

  if (totalBlocks > 1) {
    for (let i = 1; i < maxScan; i++) {
      if (tryIdx(i)) break;
    }
    if (!hasMore) tryIdx(0);
  } else {
    tryIdx(0);
  }

  return { items, hasMore };
}

export function validateFreeIpv4Candidate(
  rawCidr: string,
  otherClients: SubnetCandidateClient[],
  selectedCidrs: string[],
  tunnelIpv4Cidr?: string
): { valid: boolean; canonical?: string; conflict?: string } {
  const r = parseIpv4CidrRange(rawCidr);
  if (!r || r.prefix < 8 || r.prefix > 32 || !r.isAligned) {
    return { valid: false };
  }

  for (const sel of selectedCidrs) {
    const s = parseIpv4CidrRange(sel);
    if (s && r.network <= s.end && s.network <= r.end) {
      return { valid: false, canonical: r.canonical, conflict: s.canonical };
    }
  }

  const tunnel = tunnelIpv4Cidr ? parseIpv4CidrRange(tunnelIpv4Cidr) : null;
  if (tunnel && r.network <= tunnel.end && tunnel.network <= r.end) {
    return { valid: false, canonical: r.canonical, conflict: tunnel.canonical };
  }

  for (const other of otherClients) {
    if (other.ipv4Address) {
      const h = parseIpv4CidrRange(`${other.ipv4Address.trim()}/32`);
      if (h && r.network <= h.end && h.network <= r.end) {
        return {
          valid: false,
          canonical: r.canonical,
          conflict: `${other.name || 'Client'} (${h.canonical})`,
        };
      }
    }
    for (const oc of parseIpv4SubnetList(other.ipv4RoutedSubnets || '')) {
      const o = parseIpv4CidrRange(oc);
      if (o && r.network <= o.end && o.network <= r.end) {
        return {
          valid: false,
          canonical: r.canonical,
          conflict: `${other.name || 'Client'} (${o.canonical})`,
        };
      }
    }
  }

  return { valid: true, canonical: r.canonical };
}

export function listFreeIpv6Subnets(
  delegationPrefix: string,
  otherClients: SubnetCandidateClient[],
  targetPrefixLength = 64,
  excludeCidrs: string[] = [],
  query = '',
  limit = 60
): { items: string[]; hasMore: boolean } {
  const targetPrefix = Math.max(56, Math.min(64, Math.round(targetPrefixLength || 64)));
  const pool =
    parseIpv6CidrRange(delegationPrefix) || parseIpv6CidrRange('fd00:8:1::/48')!;
  const effectivePrefix = Math.max(targetPrefix, pool.prefix);

  const usedRanges: Array<{ start: bigint; end: bigint }> = [];
  for (const cidr of excludeCidrs) {
    const r = parseIpv6CidrRange(cidr);
    if (r) usedRanges.push({ start: r.network, end: r.end });
  }
  for (const client of otherClients) {
    if (client.ipv6Address) {
      const h = parseIpv6CidrRange(`${client.ipv6Address.trim()}/128`);
      if (h) usedRanges.push({ start: h.network, end: h.end });
    }
    for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
      const r = parseIpv6CidrRange(subnet);
      if (r) usedRanges.push({ start: r.network, end: r.end });
    }
  }

  const blockSize = 1n << BigInt(128 - effectivePrefix);
  const totalBlocks = 1n << BigInt(effectivePrefix - pool.prefix);
  const maxScan = totalBlocks > 16384n ? 16384n : totalBlocks;
  const q = query.trim().toLowerCase();

  const items: string[] = [];
  const seen = new Set<string>();
  let hasMore = false;

  const tryIdx = (idx: bigint): boolean => {
    if (idx < 0n || idx >= totalBlocks) return false;
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1n;
    if (usedRanges.some((u) => start <= u.end && u.start <= end)) return false;
    const canonical = `${formatBigIntToIpv6(start)}/${effectivePrefix}`;
    if (q && !canonical.toLowerCase().includes(q)) return false;
    if (seen.has(canonical)) return false;
    if (items.length >= limit) {
      hasMore = true;
      return true;
    }
    seen.add(canonical);
    items.push(canonical);
    return false;
  };

  if (q) {
    const addrPart = q.split('/')[0];
    const parsedAddr = parseIpv6ToBigInt(addrPart);
    if (parsedAddr !== null && parsedAddr >= pool.network && parsedAddr <= pool.end) {
      const jumpIdx = (parsedAddr - pool.network) / blockSize;
      tryIdx(jumpIdx);
    }
  }

  if (totalBlocks > 1n) {
    for (let i = 1n; i < maxScan; i++) {
      if (tryIdx(i)) break;
    }
    if (!hasMore) tryIdx(0n);
  } else {
    tryIdx(0n);
  }

  return { items, hasMore };
}

export function validateFreeIpv6Candidate(
  rawCidr: string,
  otherClients: SubnetCandidateClient[],
  selectedCidrs: string[],
  tunnelIpv6Cidr?: string
): { valid: boolean; canonical?: string; conflict?: string } {
  const r = parseIpv6CidrRange(rawCidr);
  if (!r || (r.addr >> 120n) !== 0xfdn || r.prefix < 56 || r.prefix > 64 || !r.isAligned) {
    return { valid: false };
  }

  for (const sel of selectedCidrs) {
    const s = parseIpv6CidrRange(sel);
    if (s && r.network <= s.end && s.network <= r.end) {
      return { valid: false, canonical: r.canonical, conflict: s.canonical };
    }
  }

  const tunnel = tunnelIpv6Cidr ? parseIpv6CidrRange(tunnelIpv6Cidr) : null;
  if (tunnel && r.network <= tunnel.end && tunnel.network <= r.end) {
    return { valid: false, canonical: r.canonical, conflict: tunnel.canonical };
  }

  for (const other of otherClients) {
    if (other.ipv6Address) {
      const h = parseIpv6CidrRange(`${other.ipv6Address.trim()}/128`);
      if (h && r.network <= h.end && h.network <= r.end) {
        return {
          valid: false,
          canonical: r.canonical,
          conflict: `${other.name || 'Client'} (${h.canonical})`,
        };
      }
    }
    for (const oc of parseIpv6SubnetList(other.ipv6RoutedSubnets || '')) {
      const o = parseIpv6CidrRange(oc);
      if (o && r.network <= o.end && o.network <= r.end) {
        return {
          valid: false,
          canonical: r.canonical,
          conflict: `${other.name || 'Client'} (${o.canonical})`,
        };
      }
    }
  }

  return { valid: true, canonical: r.canonical };
}

export function buildNatHooks(params: {
  ipv4Cidr: string;
  ipv4DelegationPrefix?: string;
  ipv6Enabled: boolean;
  ipv6Cidr: string;
  ipv6DelegationPrefix: string;
  ipv6Nat66Enabled: boolean;
  wanInterface: string;
}): { postUp: string; postDown: string } {
  const wan = (params.wanInterface || 'eth0').trim() || 'eth0';
  const ipv4 = (params.ipv4Cidr || '10.8.0.0/24').trim();
  const ipv4Deleg = (params.ipv4DelegationPrefix || '').trim();
  const ipv6 = (params.ipv6Cidr || 'fd00:8::/64').trim();
  const deleg = (params.ipv6DelegationPrefix || 'fd00:8:1::/48').trim();

  const upParts: string[] = [
    params.ipv6Enabled
      ? 'sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
      : 'sysctl -w net.ipv4.ip_forward=1',
    `iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT`,
    `iptables -t nat -A POSTROUTING -s ${ipv4} -o ${wan} -j MASQUERADE`,
  ];

  const downParts: string[] = [
    `iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT`,
    `iptables -t nat -D POSTROUTING -s ${ipv4} -o ${wan} -j MASQUERADE`,
  ];

  if (ipv4Deleg && ipv4Deleg.toLowerCase() !== ipv4.toLowerCase()) {
    upParts.push(`iptables -t nat -A POSTROUTING -s ${ipv4Deleg} -o ${wan} -j MASQUERADE`);
    downParts.push(`iptables -t nat -D POSTROUTING -s ${ipv4Deleg} -o ${wan} -j MASQUERADE`);
  }

  if (params.ipv6Enabled && params.ipv6Nat66Enabled) {
    upParts.push(`ip6tables -A FORWARD -i %i -j ACCEPT; ip6tables -A FORWARD -o %i -j ACCEPT`);
    upParts.push(`ip6tables -t nat -A POSTROUTING -s ${ipv6} -o ${wan} -j MASQUERADE`);
    downParts.push(`ip6tables -D FORWARD -i %i -j ACCEPT; ip6tables -D FORWARD -o %i -j ACCEPT`);
    downParts.push(`ip6tables -t nat -D POSTROUTING -s ${ipv6} -o ${wan} -j MASQUERADE`);

    if (deleg && deleg.toLowerCase() !== ipv6.toLowerCase()) {
      upParts.push(`ip6tables -t nat -A POSTROUTING -s ${deleg} -o ${wan} -j MASQUERADE`);
      downParts.push(`ip6tables -t nat -D POSTROUTING -s ${deleg} -o ${wan} -j MASQUERADE`);
    }
  }

  return {
    postUp: upParts.join('; '),
    postDown: downParts.join('; '),
  };
}

/**
 * Builds the WireGuard client .conf file content (used for download and QR code).
 */
export function buildClientConfig(
  client: WireGuardClient,
  server: ServerSettings,
  options?: { profile?: 'standard' | 'fritzbox' }
): string {
  const isFritzBox = options?.profile === 'fritzbox';
  const addresses = [`${client.ipv4Address}/32`];
  if (server.ipv6Enabled && client.ipv6Address) {
    addresses.push(`${client.ipv6Address}/128`);
  }

  const routedIpv4 = parseIpv4SubnetList(client.ipv4RoutedSubnets || '');
  const routedIpv6 = parseIpv6SubnetList(client.ipv6RoutedSubnets || '');
  const lines: string[] = [
    `# WireGate Client: ${client.name}`,
    `# Besitzer: ${client.ownerEmail}`,
  ];
  if (isFritzBox) {
    lines.push('# Profil: FRITZ!Box (ohne Address und DNS)');
  }
  if (routedIpv4.length > 0) {
    lines.push(`# Delegierte IPv4-Subnetze (Server-seitig geroutet): ${routedIpv4.join(', ')}`);
  }
  if (routedIpv6.length > 0) {
    lines.push(`# Delegierte IPv6-Subnetze (Server-seitig geroutet + NAT66): ${routedIpv6.join(', ')}`);
  }

  lines.push('[Interface]');
  lines.push(`PrivateKey = ${client.privateKey || '<CLIENT_PRIVATE_KEY_NOT_IMPORTED>'}`);
  if (!isFritzBox) {
    lines.push(`Address = ${addresses.join(', ')}`);
    if (client.dns.trim()) {
      lines.push(`DNS = ${client.dns.trim()}`);
    }
  }
  if (server.mtu > 0) {
    lines.push(`MTU = ${server.mtu}`);
  }

  lines.push('');
  lines.push('[Peer]');
  lines.push(`PublicKey = ${server.serverPublicKey}`);
  if (client.presharedKey) {
    lines.push(`PresharedKey = ${client.presharedKey}`);
  }
  lines.push(`AllowedIPs = ${client.allowedIPs.trim()}`);
  lines.push(`Endpoint = ${server.endpoint.trim()}:${server.listenPort}`);
  if (client.persistentKeepalive > 0) {
    lines.push(`PersistentKeepalive = ${client.persistentKeepalive}`);
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Builds the full WireGuard server wg0.conf file content for Admins (including NAT44/NAT66 & routed client IPv4/IPv6 subnets).
 */
export function buildServerConfig(
  server: ServerSettings,
  secrets: ServerSecrets | null,
  clients: WireGuardClient[]
): string {
  const iface = (server.interfaceName || 'wg0').replace(/[^a-zA-Z0-9_-]/g, '') || 'wg0';
  const addresses = [computeServerIpv4(server.ipv4Cidr)];
  if (server.ipv6Enabled && server.ipv6Cidr) {
    const base6 = server.ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
    const mask6 = server.ipv6Cidr.split('/')[1]?.trim() || '64';
    const clean6 = base6.endsWith('::') ? `${base6}1` : `${base6.replace(/:+$/, '')}::1`;
    addresses.push(`${clean6}/${mask6}`);
  }

  const lines: string[] = [
    `# WireGate Server Configuration (${iface})`,
    server.ipv6Enabled && server.ipv6Nat66Enabled
      ? `# IPv6 ULA (${server.ipv6Cidr}) + NAT66 -> WAN (${server.wanInterface || 'eth0'})`
      : '# IPv4 Tunneling',
    '[Interface]',
    `PrivateKey = ${secrets?.serverPrivateKey || '<SERVER_PRIVATE_KEY>'}`,
    `Address = ${addresses.join(', ')}`,
    `ListenPort = ${server.listenPort}`,
  ];

  if (server.mtu > 0) {
    lines.push(`MTU = ${server.mtu}`);
  }
  if (secrets?.postUp?.trim()) {
    lines.push(`PostUp = ${secrets.postUp.trim()}`);
  }
  if (!secrets?.postUp?.includes('-firewall.sh')) {
    lines.push(`PostUp = [ -x /etc/wireguard/${iface}-firewall.sh ] && /etc/wireguard/${iface}-firewall.sh || true`);
  }
  if (secrets?.postDown?.trim()) {
    lines.push(`PostDown = ${secrets.postDown.trim()}`);
  }

  const activeClients = clients.filter((c) => c.enabled);
  for (const client of activeClients) {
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

export function triggerFileDownload(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function sanitizeFilename(name: string): string {
  const clean = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return clean || 'wireguard-client';
}

export function generateSafeDocId(prefix = 'id'): string {
  const rand = crypto.getRandomValues(new Uint8Array(8));
  const hex = Array.from(rand, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${Date.now().toString(36)}_${hex}`;
}

export function formatLocalizedDate(
  dateInput: string | Date | { toDate?: () => Date } | null | undefined,
  locale = 'de-DE'
): string {
  if (!dateInput) return '—';
  let date: Date;
  if (typeof dateInput === 'string') {
    date = new Date(dateInput);
  } else if (typeof (dateInput as { toDate?: () => Date }).toDate === 'function') {
    date = (dateInput as { toDate: () => Date }).toDate();
  } else {
    date = dateInput as Date;
  }
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) return '—';
  try {
    return new Intl.DateTimeFormat(locale, {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  } catch {
    return new Intl.DateTimeFormat('en-US', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  }
}

export function formatGermanDate(
  dateInput: string | Date | { toDate?: () => Date } | null | undefined
): string {
  return formatLocalizedDate(dateInput, 'de-DE');
}
