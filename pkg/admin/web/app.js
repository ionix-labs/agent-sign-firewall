(function () {
  const tokenInput = document.getElementById("tokenInput");
  const connectBtn = document.getElementById("connectBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const toggleFreezeBtn = document.getElementById("toggleFreezeBtn");
  const errorBanner = document.getElementById("errorBanner");

  let globalFrozenState = false;

  const saved = sessionStorage.getItem("asf_admin_token");
  if (saved) {
    tokenInput.value = saved;
    refreshAll();
  }

  connectBtn.addEventListener("click", () => {
    sessionStorage.setItem("asf_admin_token", tokenInput.value.trim());
    refreshAll();
  });

  refreshBtn.addEventListener("click", refreshAll);

  toggleFreezeBtn.addEventListener("click", async () => {
    try {
      await apiPost("/api/v1/killswitch", {
        agentId: "",
        frozen: !globalFrozenState,
        reason: "toggled via Web Console"
      });
      await refreshAll();
    } catch (e) {
      showError(e.message);
    }
  });

  function showError(msg) {
    if (!msg) {
      errorBanner.classList.add("hidden");
      errorBanner.textContent = "";
      return;
    }
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  async function apiGet(path) {
    const tok = sessionStorage.getItem("asf_admin_token") || "";
    const r = await fetch(path, {
      headers: { "Authorization": "Bearer " + tok }
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
    return data;
  }

  async function apiPost(path, body) {
    const tok = sessionStorage.getItem("asf_admin_token") || "";
    const r = await fetch(path, {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + tok,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(body || {})
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
    return data;
  }

  function setBadge(el, text, cls) {
    el.textContent = text;
    el.className = "badge " + cls;
  }

  async function refreshAll() {
    try {
      showError("");
      const st = await apiGet("/api/v1/status");
      document.getElementById("signerAddr").textContent = st.signerAddress;

      if (st.eip7702Clean) {
        setBadge(document.getElementById("eip7702Badge"), "CLEAN (NO 0xef0100)", "ok");
      } else {
        setBadge(document.getElementById("eip7702Badge"), "DELEGATED ALERT: " + st.eip7702Delegate, "alert");
      }

      if (st.auditIntact) {
        setBadge(document.getElementById("auditBadge"), "INTACT (" + st.auditTotalEntries + " entries)", "ok");
      } else {
        setBadge(document.getElementById("auditBadge"), "TAMPERED AT SEQ " + st.auditTamperedSeq, "alert");
      }

      globalFrozenState = !!st.globalFrozen;
      if (globalFrozenState) {
        setBadge(document.getElementById("killBadge"), "FROZEN (ALL BLOCKED)", "alert");
      } else {
        setBadge(document.getElementById("killBadge"), "ACTIVE", "ok");
      }

      document.getElementById("cntAllow").textContent = (st.stats && st.stats.ALLOW) || 0;
      document.getElementById("cntDeny").textContent = (st.stats && st.stats.DENY) || 0;
      document.getElementById("cntEsc").textContent = (st.stats && st.stats.ESCALATE) || 0;
      document.getElementById("cntAudit").textContent = st.auditTotalEntries || 0;

      renderBudgets(st.usage24h || []);

      const appr = await apiGet("/api/v1/approvals?status=PENDING");
      renderApprovals(appr.items || []);

      const aud = await apiGet("/api/v1/audit?limit=30");
      renderAudit(aud.entries || []);
    } catch (e) {
      showError(e.message);
    }
  }

  function renderBudgets(items) {
    const box = document.getElementById("budgetsList");
    box.textContent = "";
    if (!items.length) {
      box.textContent = "No assets configured.";
      return;
    }
    items.forEach(u => {
      const card = document.createElement("div");
      card.className = "budget-card";
      const title = document.createElement("strong");
      title.textContent = u.symbol + " (" + u.assetKey + ")";
      const p = document.createElement("div");
      p.className = "mono";
      p.textContent = "24h Shared Vault: " + u.globalUsed24h + " / " + u.globalLimit24h;
      card.appendChild(title);
      card.appendChild(p);
      box.appendChild(card);
    });
  }

  function renderApprovals(items) {
    const box = document.getElementById("approvalsList");
    box.textContent = "";
    if (!items.length) {
      box.textContent = "No pending human approvals.";
      return;
    }
    items.forEach(it => {
      const row = document.createElement("div");
      row.className = "appr-item";
      const info = document.createElement("div");
      const h = document.createElement("div");
      h.innerHTML = "";
      h.textContent = "[" + it.agentId + "] " + it.humanSummary;
      const sub = document.createElement("div");
      sub.className = "mono";
      sub.textContent = "id=" + it.id + " | digest=" + (it.requestDigest || "").slice(0, 18) + "...";
      info.appendChild(h);
      info.appendChild(sub);

      const acts = document.createElement("div");
      acts.className = "appr-actions";
      const btnA = document.createElement("button");
      btnA.className = "btn-approve";
      btnA.textContent = "Approve & Sign";
      btnA.onclick = async () => {
        try {
          await apiPost("/api/v1/approvals/approve", { id: it.id });
          await refreshAll();
        } catch (e) { showError(e.message); }
      };
      const btnR = document.createElement("button");
      btnR.className = "btn-danger";
      btnR.textContent = "Reject";
      btnR.onclick = async () => {
        try {
          await apiPost("/api/v1/approvals/reject", { id: it.id, reason: "rejected in Web Console" });
          await refreshAll();
        } catch (e) { showError(e.message); }
      };
      acts.appendChild(btnA);
      acts.appendChild(btnR);
      row.appendChild(info);
      row.appendChild(acts);
      box.appendChild(row);
    });
  }

  function renderAudit(entries) {
    const tbody = document.getElementById("auditTableBody");
    tbody.textContent = "";
    entries.forEach(e => {
      const tr = document.createElement("tr");
      [e.seq, e.decision, e.agentId, e.action, e.ruleCode, e.summary, (e.entryMac || "").slice(0, 14)].forEach(val => {
        const td = document.createElement("td");
        td.textContent = String(val || "");
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }
})();
