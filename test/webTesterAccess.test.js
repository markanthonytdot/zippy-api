const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const { Pool } = require("pg");
const { createAdminDashboardRouter, createAdminSessionToken } = require("../lib/adminDashboard");
const { createCloudflareWebAccess, createWebTesterService } = require("../lib/webTesterAccess");

const accountId = "a".repeat(32);
const appId = "fixture-staging-app";
const policyId = "fixture-email-policy";
const owner = "owner@example.test";
const tester = "tester+web@example.test";

function cloudflareFixture() {
  const calls = [];
  let logoutVersion = 0;
  let rejectRevoke = false;
  const app = {
    id: appId,
    type: "self_hosted",
    domain: "test.heyzippi.com",
    destinations: [{ type: "public", uri: "test.heyzippi.com" }],
  };
  let policy = {
    id: policyId,
    app_count: 1,
    name: "Zippi staging tester access",
    decision: "allow",
    include: [{ email: { email: owner } }],
    require: [],
    exclude: [],
  };
  const ok = result => Response.json({ success: true, result });
  const cloudflare = createCloudflareWebAccess({
    env: {
      ZIPPI_WEB_TESTERS_CF_ACCOUNT_ID: accountId,
      ZIPPI_WEB_TESTERS_CF_APP_ID: appId,
      ZIPPI_WEB_TESTERS_CF_POLICY_ID: policyId,
      ZIPPI_WEB_TESTERS_CF_API_TOKEN: "fixture-only",
    },
    fetchImpl: async (url, { method, body }) => {
      const current = new URL(url);
      const route = current.pathname.replace(`/client/v4/accounts/${accountId}/access`, "");
      assert.equal(current.origin, "https://api.cloudflare.com");
      calls.push(`${method} ${route}`);
      if (route === `/apps/${appId}` && method === "GET") return ok(app);
      if (route === `/apps/${appId}/policies` && method === "GET") return ok([{ id: policy.id }]);
      if (route === `/policies/${policyId}` && method === "GET") return ok(policy);
      if (route === `/policies/${policyId}` && method === "PUT") {
        policy = { ...policy, ...JSON.parse(body) };
        return ok(policy);
      }
      if (route === `/apps/${appId}/revoke_tokens` && method === "POST") {
        if (rejectRevoke) return Response.json({ success: false }, { status: 503 });
        logoutVersion++;
        return ok({});
      }
      if (route === "/logs/access_requests" && method === "GET") {
        assert.equal(current.searchParams.get("app_uid"), appId);
        return ok([
          { app_uid: appId, action: "login", allowed: true, user_email: owner, created_at: "2026-10-18T12:00:00Z" },
          { app_uid: "unrelated-app", action: "login", allowed: true, user_email: owner, created_at: "2026-10-18T13:00:00Z" },
          { app_uid: appId, action: "login", allowed: false, user_email: tester, created_at: "2026-10-18T13:00:00Z" },
        ]);
      }
      assert.fail(`Unexpected Cloudflare request ${method} ${route}`);
    },
  });
  return {
    cloudflare, calls, app,
    viewPolicy: () => policy,
    setRevokeFailure: enabled => { rejectRevoke = enabled; },
    async signIn(email) {
      const { emails } = await cloudflare.checkedPolicy();
      return emails.has(email) ? { logoutVersion } : null;
    },
    sessionValid: session => session?.logoutVersion === logoutVersion,
  };
}

test("Cloudflare policy edits stay on the Zippi app, and an empty allowlist denies everyone", async () => {
  const { cloudflare, calls, app, viewPolicy } = cloudflareFixture();
  const initial = await cloudflare.checkedPolicy();
  assert.deepEqual([...initial.emails], [owner]);
  await cloudflare.updateEmails(initial, new Set([owner, tester]));
  assert.deepEqual([...((await cloudflare.checkedPolicy()).emails)], [owner, tester]);
  const logins = await cloudflare.lastLogins();
  assert.equal(logins.get(owner), Date.parse("2026-10-18T12:00:00Z"));
  assert.equal(logins.has(tester), false);

  await cloudflare.updateEmails(await cloudflare.checkedPolicy(), new Set());
  assert.deepEqual(viewPolicy().include, [{ everyone: {} }]);
  assert.equal(viewPolicy().decision, "deny");
  assert.equal((await cloudflare.checkedPolicy()).emails.size, 0);

  app.destinations.push({ type: "public", uri: "other.example.test" });
  await assert.rejects(cloudflare.checkedPolicy(), { code: "web_tester_policy_mismatch" });
  assert.equal(calls.filter(call => call.startsWith("PUT")).length, 2);
});

test("a policy shared by any other application fails closed", async () => {
  const { cloudflare, viewPolicy, calls } = cloudflareFixture();
  viewPolicy().app_count = 2;
  await assert.rejects(cloudflare.checkedPolicy(), { code: "web_tester_policy_mismatch" });
  assert.ok(calls.every(call => call.startsWith("GET")));
});

const databaseUrl = process.env.WEB_TESTERS_TEST_DATABASE_URL;

test("admin Web Testers grant, revoke, retry and reinstate with Postgres and an isolated Cloudflare fixture", { skip: !databaseUrl }, async t => {
  const url = new URL(databaseUrl);
  assert.equal(url.hostname, "127.0.0.1", "Use an isolated loopback Postgres instance");
  const pool = new Pool({ connectionString: databaseUrl });
  t.after(() => pool.end());
  const migration = fs.readFileSync(path.join(__dirname, "../migrations/016_web_testers.sql"), "utf8");
  await pool.query(migration);
  const { cloudflare, calls, signIn, sessionValid, setRevokeFailure } = cloudflareFixture();
  const service = createWebTesterService({ dbPool: pool, cloudflare });
  const app = express();
  app.use(express.json());
  const sessionSecret = "fixture-admin-secret";
  app.use("/admin", createAdminDashboardRouter({
    webTesterService: service,
    partnerAccessService: {},
    sessionSecret,
  }));
  const server = await new Promise((resolve, reject) => {
    const candidate = app.listen(0, "127.0.0.1", () => resolve(candidate));
    candidate.once("error", reject);
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const cookie = `__Secure-zippi_admin_session=${createAdminSessionToken(sessionSecret)}`;
  const client = (pathname = "", body) => fetch(base + "/admin/api/web-testers" + pathname, {
    headers: { Cookie: cookie, Origin: base, "Content-Type": "application/json" },
    ...(body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }),
  });

  assert.equal((await fetch(base + "/admin/web-testers", { redirect: "manual" })).status, 302);
  assert.equal((await fetch(base + "/admin/api/web-testers")).status, 401);
  const wrongOrigin = await fetch(base + "/admin/api/web-testers", {
    method: "POST",
    headers: { Cookie: cookie, Origin: "https://elsewhere.example.test", "Content-Type": "application/json" },
    body: JSON.stringify({ name: "Unapproved", email: tester }),
  });
  assert.equal(wrongOrigin.status, 403);
  assert.deepEqual(calls, []);
  assert.match(await (await fetch(base + "/admin/web-testers", { headers: { Cookie: cookie } })).text(), /<h1>Web Testers<\/h1>/);
  assert.match(await (await fetch(base + "/admin/partner-access", { headers: { Cookie: cookie } })).text(), /Invite to Zippi/);

  assert.equal(await signIn(tester), null);
  assert.equal((await client("", { name: "Avery Tester", email: tester.toUpperCase() })).status, 200);
  const cookieBeforeRevocation = await signIn(tester);
  assert.ok(cookieBeforeRevocation);
  assert.equal(sessionValid(cookieBeforeRevocation), true);
  const listBefore = await (await client()).json();
  assert.deepEqual(listBefore.testers.find(row => row.email === tester), {
    email: tester, name: "Avery Tester", status: "active", sessionRevocationPending: false, lastLoginAt: null,
  });

  setRevokeFailure(true);
  const incomplete = await client("/revoke", { email: tester });
  assert.equal(incomplete.status, 503);
  assert.equal((await incomplete.json()).error, "web_tester_session_revocation_pending");
  assert.equal(await signIn(tester), null);
  assert.equal((await (await client()).json()).testers.find(row => row.email === tester).sessionRevocationPending, true);

  setRevokeFailure(false);
  assert.equal((await client("/revoke", { email: tester })).status, 200);
  assert.equal(sessionValid(cookieBeforeRevocation), false);
  assert.equal(await signIn(tester), null);
  assert.ok(await signIn(owner));
  assert.equal((await client("/reinstate", { email: tester })).status, 200);
  assert.ok(await signIn(tester));
  assert.equal(sessionValid(cookieBeforeRevocation), false);
  const listAfter = await (await client()).json();
  assert.equal(listAfter.testers.find(row => row.email === tester).status, "active");
  assert.equal(listAfter.testers.find(row => row.email === tester).name, "Avery Tester");
  assert.equal(listAfter.testers.find(row => row.email === tester).sessionRevocationPending, false);
});
