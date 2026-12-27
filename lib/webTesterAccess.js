const { normalizeEmail, PartnerAccessError } = require("./partnerAccess");

const HOSTNAME = "test.heyzippi.com";
const ACCOUNT_ID = /^[a-f0-9]{32}$/i;
const RESOURCE_ID = /^[a-z0-9-]{1,64}$/i;

class WebTesterError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function policyMismatch() {
  return new WebTesterError(503, "web_tester_policy_mismatch");
}

function policyEmails(policy) {
  if (!Array.isArray(policy?.include) || policy.exclude?.length || policy.require?.length
      || policy.approval_required || policy.isolation_required || policy.purpose_justification_required) {
    throw policyMismatch();
  }
  const [rule] = policy.include;
  if (policy.decision === "deny" && policy.include.length === 1 && rule
      && Object.keys(rule).length === 1 && rule.everyone && !Object.keys(rule.everyone).length) {
    return new Set();
  }
  if (policy.decision !== "allow" || !policy.include.length) throw policyMismatch();

  const emails = new Set();
  for (const entry of policy.include) {
    const email = entry?.email?.email;
    if (typeof email !== "string" || Object.keys(entry).length !== 1) throw policyMismatch();
    try {
      emails.add(normalizeEmail(email));
    } catch {
      throw policyMismatch();
    }
  }
  return emails;
}

function testerEmail(value) {
  if (typeof value !== "string") throw new PartnerAccessError(400, "invalid_email");
  return normalizeEmail(value);
}

function isStagingApp(app, appId) {
  const destinations = [
    app?.domain,
    ...(app?.self_hosted_domains || []),
    ...(app?.destinations || []).map(item => item.type === "public" ? item.uri : "invalid")
  ].filter(Boolean);
  return app?.id === appId && app.type === "self_hosted" && destinations.length > 0
    && destinations.every(value => [HOSTNAME, HOSTNAME + "/"].includes(value));
}

function createCloudflareWebAccess({ env = process.env, fetchImpl = fetch } = {}) {
  const token = env.ZIPPI_WEB_TESTERS_CF_API_TOKEN?.trim();
  const accountId = env.ZIPPI_WEB_TESTERS_CF_ACCOUNT_ID?.trim();
  const appId = env.ZIPPI_WEB_TESTERS_CF_APP_ID?.trim();
  const policyId = env.ZIPPI_WEB_TESTERS_CF_POLICY_ID?.trim();
  if (!token || !ACCOUNT_ID.test(accountId || "") || !RESOURCE_ID.test(appId || "")
      || !RESOURCE_ID.test(policyId || "")) return null;

  const apiBase = `https://api.cloudflare.com/client/v4/accounts/${accountId}/access`;
  const appPath = `/apps/${appId}`;
  const policyPath = `/policies/${policyId}`;

  async function request(path, { method = "GET", body } = {}) {
    let response;
    let payload;
    try {
      response = await fetchImpl(apiBase + path, {
        method,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(8000),
      });
      payload = await response.json();
    } catch {
      throw new WebTesterError(503, "web_tester_cloudflare_unavailable");
    }
    if (!response.ok || payload?.success !== true) {
      throw new WebTesterError(503, "web_tester_cloudflare_unavailable");
    }
    return payload.result;
  }

  async function checkedPolicy() {
    const [app, attached, policy] = await Promise.all([
      request(appPath),
      request(appPath + "/policies"),
      request(policyPath),
    ]);
    if (!isStagingApp(app, appId) || !Array.isArray(attached) || attached.length !== 1
        || attached[0]?.id !== policyId || policy?.id !== policyId || policy.app_count !== 1) {
      throw policyMismatch();
    }
    return { policy, emails: policyEmails(policy) };
  }

  async function updateEmails({ policy }, emails) {
    const include = [...emails].sort().map(email => ({ email: { email } }));
    await request(policyPath, {
      method: "PUT",
      body: {
        name: policy.name,
        decision: include.length ? "allow" : "deny",
        include: include.length ? include : [{ everyone: {} }],
        exclude: [],
        require: [],
        ...(policy.session_duration ? { session_duration: policy.session_duration } : {}),
      },
    });

    const updated = await checkedPolicy();
    if (updated.emails.size !== emails.size || [...emails].some(email => !updated.emails.has(email))) {
      throw new WebTesterError(503, "web_tester_change_unconfirmed");
    }
  }

  async function lastLogins() {
    const params = new URLSearchParams({ app_uid: appId, limit: "100" });
    const logs = await request(`/logs/access_requests?${params}`);
    const latest = new Map();
    for (const row of Array.isArray(logs) ? logs : []) {
      if (row.app_uid !== appId || row.action !== "login" || row.allowed !== true
          || typeof row.user_email !== "string") continue;
      const email = row.user_email.toLowerCase();
      const timestamp = Date.parse(row.created_at);
      if (Number.isFinite(timestamp) && timestamp > (latest.get(email) ?? -Infinity)) {
        latest.set(email, timestamp);
      }
    }
    return latest;
  }

  // Cloudflare exposes immediate app-wide revocation. This path cannot revoke
  // the tester's sessions for any other Access application.
  async function revokeSessions() {
    await request(appPath + "/revoke_tokens", { method: "POST" });
  }

  return { checkedPolicy, updateEmails, lastLogins, revokeSessions };
}

const LOCK_EXPRESSION = "hashtext('zippi-web-testers')";

function createWebTesterService({ dbPool, cloudflare = createCloudflareWebAccess() } = {}) {
  function requireReady() {
    if (!dbPool || !cloudflare) throw new WebTesterError(503, "web_testers_not_configured");
  }

  async function list() {
    requireReady();
    const [{ emails }, { rows }] = await Promise.all([
      cloudflare.checkedPolicy(),
      dbPool.query("select email, name, session_revocation_pending from web_testers"),
    ]);
    const profiles = new Map(rows.map(row => [row.email, row]));
    const logins = await cloudflare.lastLogins().catch(() => new Map());
    return {
      ok: true,
      testers: [...new Set([...emails, ...profiles.keys()])].sort().map(email => {
        const record = profiles.get(email);
        return {
          email,
          name: record?.name ?? null,
          status: emails.has(email) ? "active" : "revoked",
          sessionRevocationPending: record?.session_revocation_pending ?? false,
          lastLoginAt: logins.has(email) ? new Date(logins.get(email)).toISOString() : null,
        };
      }),
    };
  }

  async function withMutation(work) {
    requireReady();
    const client = await dbPool.connect();
    let locked = false;
    let discard = false;
    try {
      const lock = await client.query(`select pg_try_advisory_lock(${LOCK_EXPRESSION}) as locked`);
      locked = lock.rows[0]?.locked === true;
      if (!locked) throw new WebTesterError(409, "web_tester_change_in_progress");
      return await work(client);
    } finally {
      if (locked) {
        try {
          await client.query(`select pg_advisory_unlock(${LOCK_EXPRESSION})`);
        } catch {
          discard = true;
        }
      }
      client.release(discard);
    }
  }

  async function activate(email, name, reinstate) {
    return withMutation(async client => {
      const current = await cloudflare.checkedPolicy();
      if (reinstate) {
        const existing = await client.query("select 1 from web_testers where email = $1", [email]);
        if (!existing.rowCount) throw new WebTesterError(404, "web_tester_not_found");
      } else {
        await client.query(
          "insert into web_testers (email, name) values ($1, $2) on conflict (email) do update set name = excluded.name",
          [email, name]
        );
      }

      if (!current.emails.has(email)) {
        await cloudflare.updateEmails(current, new Set([...current.emails, email]));
      }
      await client.query("update web_testers set session_revocation_pending = false where email = $1", [email]);
      return { ok: true };
    });
  }

  function grant({ email, name } = {}) {
    const normalized = testerEmail(email);
    const displayName = typeof name === "string" ? name.trim() : "";
    if (!displayName || displayName.length > 120 || /[\u0000-\u001f\u007f]/.test(displayName)) {
      throw new WebTesterError(400, "invalid_web_tester_name");
    }
    return activate(normalized, displayName, false);
  }

  function reinstate(email) {
    return activate(testerEmail(email), null, true);
  }

  async function revoke(rawEmail) {
    const email = testerEmail(rawEmail);
    return withMutation(async client => {
      const current = await cloudflare.checkedPolicy();
      const record = await client.query("select session_revocation_pending from web_testers where email = $1", [email]);
      const active = current.emails.has(email);
      if (!active && !record.rowCount) throw new WebTesterError(404, "web_tester_not_found");
      if (!active && !record.rows[0].session_revocation_pending) return { ok: true };

      await client.query(
        "insert into web_testers (email, session_revocation_pending) values ($1, true) on conflict (email) do update set session_revocation_pending = true",
        [email]
      );
      if (active) {
        const permitted = new Set(current.emails);
        permitted.delete(email);
        await cloudflare.updateEmails(current, permitted);
      }

      try {
        await cloudflare.revokeSessions();
      } catch {
        throw new WebTesterError(503, "web_tester_session_revocation_pending");
      }
      await client.query("update web_testers set session_revocation_pending = false where email = $1", [email]);
      return { ok: true };
    });
  }

  return { list, grant, revoke, reinstate };
}

module.exports = { createCloudflareWebAccess, createWebTesterService, WebTesterError };
