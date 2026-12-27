# Web tester access

The Web Testers section in Zippi Admin manages the email PIN allowlist for `test.heyzippi.com`. It uses the existing admin session and posts changes to the server. Giving someone access does not send an invitation email. They can open the staging site and request a PIN using the email you approved.

## Server configuration

Set these values on the existing `zippi-partner-staging` Render service. Keep the token in the server's secret environment.

| Variable | Value |
| --- | --- |
| `ZIPPI_WEB_TESTERS_CF_ACCOUNT_ID` | Cloudflare account that owns the staging Access application |
| `ZIPPI_WEB_TESTERS_CF_APP_ID` | ID of the self-hosted Access application covering all paths at `test.heyzippi.com` |
| `ZIPPI_WEB_TESTERS_CF_POLICY_ID` | ID of its reusable email allow policy, attached only to that application |
| `ZIPPI_WEB_TESTERS_CF_API_TOKEN` | Account-scoped token with **Access: Apps and Policies Write**. Access authentication log read permission is optional for last login. |

Tester status comes from the Cloudflare email policy. PostgreSQL stores names and keeps revoked profiles available for reinstatement. Revoking a tester removes their email first, then revokes application tokens for Zippi staging. Other active Zippi testers may need a new PIN. If token revocation fails, the dashboard offers a retry.

The list shows the last successful Zippi staging login available in Cloudflare's retained log history. Its absence can also mean the token lacks log access.

Apply migration `016_web_testers.sql` through the normal Render startup command. If the dashboard feature is rolled back after migration, deploy the migration-only baseline so the applied migration remains in the ledger.
