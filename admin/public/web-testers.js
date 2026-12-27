(() => {
  const form = document.getElementById("web-tester-form");
  const submit = document.getElementById("web-tester-grant");
  const refresh = document.getElementById("web-tester-refresh");
  const list = document.getElementById("web-tester-list");
  const message = document.getElementById("web-tester-message");
  const dialog = document.getElementById("web-tester-revoke-dialog");
  const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  const endpoint = "/admin/api/web-testers";
  const errors = {
    admin_auth_required: "Your admin session ended. Sign in to Zippi Admin again.",
    invalid_email: "Enter a valid email address.",
    invalid_web_tester_name: "Enter a name of up to 120 characters.",
    web_testers_not_configured: "Web tester access needs a server connection to Cloudflare Access.",
    web_tester_policy_mismatch: "The staging Access policy changed. Review its Cloudflare configuration before making changes.",
    web_tester_change_in_progress: "Another access change is in progress. Try again shortly.",
    web_tester_change_unconfirmed: "Cloudflare could not confirm the change. Refresh to check the current status.",
    web_tester_not_found: "This tester was not found. Refresh the list.",
    web_tester_session_revocation_pending: "Access removal was requested. Retry revocation to confirm that existing sessions have ended.",
    web_tester_cloudflare_unavailable: "Cloudflare Access could not complete the request.",
  };
  let ready = false;
  let busy = false;
  let pendingRevocation = null;

  function showMessage(text) {
    message.textContent = text;
    message.hidden = !text;
  }

  function node(tag, text, className) {
    const element = document.createElement(tag);
    if (text) element.textContent = text;
    if (className) element.className = className;
    return element;
  }

  function updateControls() {
    submit.disabled = busy || !ready;
    refresh.disabled = busy;
    for (const button of list.querySelectorAll("button")) button.disabled = busy;
  }

  async function request(path = "", data) {
    const response = await fetch(endpoint + path, data === undefined ? {} : {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.ok) throw new Error(result.error || "web_testers_unavailable");
    return result;
  }

  function emptyRow(text) {
    const row = node("tr");
    const cell = node("td", text);
    cell.colSpan = 4;
    row.append(cell);
    return row;
  }

  function render(testers) {
    const rows = testers.map(tester => {
      const row = node("tr");
      const person = node("td");
      if (tester.name) person.append(node("strong", tester.name), node("small", tester.email));
      else person.textContent = tester.email;
      const isActive = tester.status === "active";
      const status = node("td", isActive ? "Active" : "Revoked");
      if (tester.sessionRevocationPending) status.append(node("small", "Session revocation pending"));
      const lastLogin = node("td", tester.lastLoginAt ? dateFormat.format(new Date(tester.lastLoginAt)) : "—");
      const actions = node("td");
      const buttons = node("div", "", "partner-row-actions");
      if (isActive || tester.sessionRevocationPending) {
        const revoke = node("button", tester.sessionRevocationPending ? "Retry revoke" : "Revoke", "text-button partner-destructive");
        revoke.type = "button";
        revoke.addEventListener("click", () => {
          pendingRevocation = tester.email;
          document.getElementById("web-tester-revoke-copy").textContent = `Remove ${tester.email} and sign out current Zippi web sessions. Active testers can sign back in with a PIN.`;
          dialog.showModal();
        });
        buttons.append(revoke);
      }
      if (!isActive) {
        const reinstate = node("button", "Reinstate", "text-button");
        reinstate.type = "button";
        reinstate.addEventListener("click", () => change("/reinstate", { email: tester.email }, "Web access reinstated."));
        buttons.append(reinstate);
      }
      actions.append(buttons);
      row.append(person, status, lastLogin, actions);
      return row;
    });
    list.replaceChildren(...(rows.length ? rows : [emptyRow("No web testers yet.")]));
  }

  async function load() {
    const { testers } = await request();
    ready = true;
    render(testers);
  }

  async function run(work) {
    if (busy) return;
    busy = true;
    updateControls();
    showMessage("");
    try {
      await work();
    } catch (error) {
      showMessage(errors[error.message] || "Web tester access is temporarily unavailable.");
    } finally {
      busy = false;
      updateControls();
    }
  }

  function change(path, data, success, afterSave) {
    return run(async () => {
      try {
        await request(path, data);
      } catch (error) {
        await load().catch(() => {});
        throw error;
      }
      afterSave?.();
      try {
        await load();
        showMessage(success);
      } catch {
        showMessage(`${success} Refresh to reload the list.`);
      }
    });
  }

  form.addEventListener("submit", event => {
    event.preventDefault();
    const { name, email } = Object.fromEntries(new FormData(form));
    change("", { name, email }, "Web access granted.", () => form.reset());
  });
  refresh.addEventListener("click", () => run(load));
  document.getElementById("web-tester-revoke-cancel").addEventListener("click", () => dialog.close());
  document.getElementById("web-tester-revoke-form").addEventListener("submit", event => {
    event.preventDefault();
    dialog.close();
    if (pendingRevocation) change("/revoke", { email: pendingRevocation }, "Web access revoked.");
    pendingRevocation = null;
  });

  run(async () => {
    try {
      await load();
    } catch (error) {
      list.replaceChildren(emptyRow("The web tester list is unavailable."));
      throw error;
    }
  });
})();
