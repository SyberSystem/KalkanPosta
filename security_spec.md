# KalkanPosta Security Specification

## 1. Data Invariants
1. Every document lives under `/users/{userId}/...` where `userId == request.auth.uid` and `request.auth.token.email_verified == true`.
2. Every document contains `ownerId == request.auth.uid`, immutable on update.
3. No shadow/ghost fields are accepted on create (`hasAll` + `hasOnly`) or update (`affectedKeys().hasOnly(...)`).
4. Timestamps (`createdAt`, `updatedAt`) strictly enforce `request.time`; `createdAt` is immutable.
5. `scanLogs` are strictly append-only (no update allowed).
6. All string fields enforce explicit `.size()` maximums matching `firebase-blueprint.json`, and all IDs match `^[a-zA-Z0-9_\-]+$`.
7. Arrays (`reasons`, `attachmentNames`, `findings`) are strictly bounded (`<= 15`) and type-checked on the first element when non-empty.
8. Risk scores are bounded `[0, 100]`, file sizes `[0, 25000000]`, counts `[0, 5000]`.

## 2. The "Dirty Dozen" Attack Payloads (All MUST fail with PERMISSION_DENIED)
1. Cross-user read: User A reads `/users/userB/securityConfig/default`.
2. Identity spoofing on create: User A writes `/users/userA/threats/msg1` with `ownerId: "userB"`.
3. Unverified email write: User with `email_verified: false` attempts to write `securityConfig/default`.
4. Shadow field injection on create: Adding `isAdmin: true` to `SecurityConfig`.
5. Shadow field injection on update: Adding `bypassLock: true` to `ThreatRecord` update.
6. Client-spoofed timestamp: Writing `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time`.
7. Mutating `ownerId`: Updating `ThreatRecord.ownerId` to another UID.
8. Mutating immutable `scanLogs`: Attempting `update` on `/users/{uid}/scanLogs/{id}`.
9. Value poisoning (string overflow): Sending `summary` with 5000 chars (> 1200/2000).
10. ID poisoning: Creating document with ID `"../evil$id!"` or length > 128.
11. Unbounded array poisoning: Sending `reasons` array with 50 items (> 12).
12. Blanket cross-tenant list: Unauthenticated or different UID listing `/users/userB/threats`.
