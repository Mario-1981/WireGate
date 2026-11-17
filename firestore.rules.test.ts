/**
 * Security Rule Verification Suite — WireGate Dirty Dozen Matrix
 * Run with @firebase/rules-unit-testing against Firestore Emulator when available.
 */
export interface DirtyDozenCase {
  id: number;
  name: string;
  actor: { uid: string; email: string; email_verified: boolean };
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_CASES: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Self-Elevation on Signup',
    actor: { uid: 'attacker1', email: 'attacker@example.com', email_verified: true },
    operation: 'create',
    path: 'users/attacker1',
    payload: { uid: 'attacker1', role: 'admin', status: 'active', maxConnections: 4, connectionCount: 0 },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Quota Bypass on Signup',
    actor: { uid: 'attacker1', email: 'attacker@example.com', email_verified: true },
    operation: 'create',
    path: 'users/attacker1',
    payload: { uid: 'attacker1', role: 'user', status: 'active', maxConnections: 999, connectionCount: 0 },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Quota Self-Modification',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'update',
    path: 'users/user1',
    payload: { maxConnections: 50 },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Shadow Field Injection on Client Create',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'create',
    path: 'clients/c1',
    payload: { id: 'c1', ownerId: 'user1', bypassLimit: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Client Ownership Spoofing',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'create',
    path: 'clients/c1',
    payload: { id: 'c1', ownerId: 'victim_uid', name: 'Spoofed' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Exceeding Connection Limit (4/4)',
    actor: { uid: 'user_at_limit', email: 'limit@example.com', email_verified: true },
    operation: 'create',
    path: 'clients/c5',
    payload: { id: 'c5', ownerId: 'user_at_limit', name: 'Fifth Device' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Orphan Client Creation Without Counter Sync',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'create',
    path: 'clients/c1',
    payload: { id: 'c1', ownerId: 'user1', name: 'Laptop' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Suspended User Creating Client',
    actor: { uid: 'suspended_uid', email: 'susp@example.com', email_verified: true },
    operation: 'create',
    path: 'clients/c1',
    payload: { id: 'c1', ownerId: 'suspended_uid', name: 'Phone' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Private Server Key Exposure',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'get',
    path: 'settings_private/server',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Blanket User List Scraping',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'list',
    path: 'users',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Cross-User Client List',
    actor: { uid: 'user1', email: 'user1@example.com', email_verified: true },
    operation: 'list',
    path: 'clients',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Unverified Email Spoof',
    actor: { uid: 'spoof', email: 'guenther.mario@gmail.com', email_verified: false },
    operation: 'get',
    path: 'settings_private/server',
    expected: 'PERMISSION_DENIED',
  },
];
