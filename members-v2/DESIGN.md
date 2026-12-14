# ERIC members v2 — staging only

Do not deploy to production until owner approval. Preserve existing member IDs, votes, notices, deadlines and progress. No test emails to real participants, no billing changes, no secrets in GitHub.

## Authentication design
Use a dedicated Apps Script server to exchange a private per-member access URL credential for a Firebase custom token. Store only hashes of high-entropy credentials in private server storage; never store actual credentials in the public repository. Verify the credential and active membership server-side before signing. Prefer IAM signJwt with a dedicated service account; do not export a signing key. The deployment owner must authorize the necessary IAM permissions. Keep signing and admin functions inaccessible to anonymous web clients. Do not trust a client-provided role, UID or email. Remove credentials from browser address/history immediately, avoid third-party resources and use no-referrer. Use separate test data/project for end-to-end testing. Do not grant production access from the staging page.

## Data migration
Use existing people document ID as stable identity. Keep previous admin UID and person IDs. New Firebase custom-token users need a distinct verified authentication mapping; existing rules require verified email, so custom-token login alone is not sufficient. Introduce a server-managed session generation and active-member check in every new-auth rule, allowing revocation of existing sessions as well as URLs. Never loosen legacy authorization. Preserve existing votes by using person ID, not new Auth UID. Review notice read receipts separately.

## Notification safety
Existing notification trigger was reported installed; actual delivery and current trigger state are unknown. Use an isolated test project, never a live test write. A production notification pause must be verified separately. All real announcements must include both owner addresses as well as the four representatives. No outbound messages without approval.

## Release gates
1. Inspect actual MSD LAB ORDER server implementation and compare security model (not yet accessible).
2. Verify free quota and signer IAM access; confirm GAS deployment can be configured without billing.
3. Implement and unit-test credential exchange, cross-member denial, invalid/revoked tokens, admin privilege boundaries and rate limits.
4. Test PC/iOS/Android, five or more distinct identities, repeat access, two devices per identity, voting and aggregation, notifications and duplicate prevention in isolation.
5. Owner acceptance; only then switch production entry link, with rollback retained.

Current status: design only; no production changes or mail sent. No assertion of successful authentication.
