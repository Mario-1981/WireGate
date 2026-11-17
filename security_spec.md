# Security Specification — WireGate

## 1. Data Invariants
1. **Strict RBAC Isolation**: Only authenticated, email-verified users who are either the bootstrapped admin (`guenther.mario@gmail.com`) or listed in `/admins/{uid}` have `isAdmin()` privileges.
2. **No Self-Assigned Admin or Quota Bypass**: Regular users creating their `/users/{uid}` profile on first SSO login must have `role == 'user'`, `status == 'active'`, `connectionCount == 0`, and `maxConnections` matching either `/settings/server.defaultConnectionLimit` or a valid unclaimed `/invites/{inviteId}` addressed to their verified email.
3. **Atomic Connection Limit Enforcement**: Creating a `/clients/{clientId}` as a non-admin user requires a batched write that atomically increments `/users/{uid}.connectionCount` by 1 (`getAfter`) while verifying `userBefore.connectionCount < userBefore.maxConnections` and `userBefore.status == 'active'`.
4. **Private Key & Secret Isolation**: WireGuard `serverPrivateKey`, `postUp`, `postDown`, and `ssoClientSecret` reside strictly in `/settings_private/server`, readable and writable only by admins.
5. **PII & Client Ownership Isolation**: Non-admin users can only `get` their own `/users/{uid}` document and can only `get`/`list`/`update`/`delete` `/clients/{clientId}` where `ownerId == request.auth.uid`.
6. **Temporal & ID Integrity**: Every document ID must match `^[a-zA-Z0-9_\-]+$` (length <= 128), `createdAt` is immutable and verified against `request.time` on create, and `updatedAt` equals `request.time` on create and update.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Self-Elevation on Signup**: User creates `/users/attacker` with `role: "admin"`. -> `PERMISSION_DENIED`
2. **Quota Bypass on Signup**: User creates `/users/attacker` with `maxConnections: 999`. -> `PERMISSION_DENIED`
3. **Quota Self-Modification**: Existing user updates `/users/victim` setting `maxConnections: 50` or `role: "admin"`. -> `PERMISSION_DENIED`
4. **Shadow Field Injection on Client Create**: User creates `/clients/c1` with extra field `isVerified: true` or `bypassLimit: true`. -> `PERMISSION_DENIED`
5. **Client Ownership Spoofing**: User creates `/clients/c1` with `ownerId: "other-uid"`. -> `PERMISSION_DENIED`
6. **Exceeding Connection Limit (Default 4)**: User with `connectionCount == 4` and `maxConnections == 4` attempts to create a 5th `/clients/c5` with or without updating `connectionCount`. -> `PERMISSION_DENIED`
7. **Orphan Client Creation Without Counter Sync**: User with `connectionCount == 0` creates `/clients/c1` without atomically incrementing `/users/{uid}.connectionCount`. -> `PERMISSION_DENIED`
8. **Suspended User Creating Client**: User with `status: "suspended"` attempts to create `/clients/c1`. -> `PERMISSION_DENIED`
9. **Private Server Key Exposure**: Non-admin user attempts `get` on `/settings_private/server`. -> `PERMISSION_DENIED`
10. **Blanket User List Scraping**: Non-admin user attempts `list` on `/users`. -> `PERMISSION_DENIED`
11. **Cross-User Client List**: Non-admin user attempts `list` on `/clients` without `where('ownerId', '==', uid)`. -> `PERMISSION_DENIED`
12. **Unverified Email Spoof**: User with `email: "guenther.mario@gmail.com"` and `email_verified: false` attempts admin read/write. -> `PERMISSION_DENIED`
