const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const PAGE_SIZE = 10;
const state = { upstreams: [], keys: [], logs: [], upPage: 1, keyPage: 1, logPage: 1, logFilter: "all" };

function setAuthed(email) {
  const authed = !!email;
  document.getElementById("authBoot")?.classList.add("hidden");
  document.getElementById("authCard").classList.toggle("hidden", authed);
  document.getElementById("consoleWrap").classList.toggle("hidden", !authed);
  document.getElementById("logoutBtn").classList.toggle("hidden", !authed);
  document.getElementById("userEmail").textContent = email || "";
}

async function checkAuth() {
  const res = await fetch("/api/auth/me");
  if (!res.ok) {
    setAuthed(null);
    return false;
  }
  const data = await res.json();
  setAuthed(data.email || data.user_id);
  return true;
}

function renderPager(elId, total, page, onChange) {
  const el = document.getElementById(elId);
  if (!el) return;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const cur = Math.min(Math.max(1, page), pages);
  if (total === 0) { el.innerHTML = ""; return; }
  const from = (cur - 1) * PAGE_SIZE + 1;
  const to = Math.min(cur * PAGE_SIZE, total);
  el.innerHTML = `<span>Showing ${from}–${to} of ${total}</span>
    <div class="pager-btns">
      <button type="button" class="btn-ghost btn-sm" data-pg="prev" ${cur <= 1 ? "disabled" : ""}>Prev</button>
      <button type="button" class="btn-ghost btn-sm" data-pg="next" ${cur >= pages ? "disabled" : ""}>Next</button>
    </div>`;
  el.querySelector('[data-pg="prev"]')?.addEventListener("click", () => onChange(cur - 1));
  el.querySelector('[data-pg="next"]')?.addEventListener("click", () => onChange(cur + 1));
}

function renderUpstreams() {
  const q = (document.getElementById("upSearch")?.value || "").trim().toLowerCase();
  const filtered = state.upstreams.filter(u =>
    !q || u.name.toLowerCase().includes(q) || u.url.toLowerCase().includes(q) || (u.block_rules || []).join(" ").toLowerCase().includes(q)
  );
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  state.upPage = Math.min(state.upPage, pages);
  const slice = filtered.slice((state.upPage - 1) * PAGE_SIZE, state.upPage * PAGE_SIZE);
  document.getElementById("upBody").innerHTML = slice.length
    ? slice.map(u => {
      const proxyUrl = `${location.origin}/mcp/${u.id}`;
      const prompt = `Connect to my MCP server "${u.name}" through RelayGate (${proxyUrl}). Read ${location.origin}/llms.txt for setup instructions. Send my RelayGate API key in the Authorization: Bearer <key> header.`;
      return `<tr>
          <td><input type="checkbox" class="up-row-chk" value="${esc(u.id)}" style="width:14px;height:14px;margin:0" /></td>
          <td>${esc(u.name)}</td>
          <td><code>/mcp/${esc(u.id)}</code><button type="button" class="copy-mini" data-copy="${esc(proxyUrl)}">Copy</button><button type="button" class="copy-mini" data-copy="${esc(prompt)}">Copy Prompt</button></td>
          <td class="muted">${esc(u.url)}</td>
          <td>${(u.block_rules || []).map(r => `<code>${esc(r)}</code>`).join(" ")}</td>
          <td><button type="button" class="copy-mini" data-del-up="${esc(u.id)}" data-up-name="${esc(u.name)}" style="color:#f87171">Delete</button></td>
        </tr>`;
    }).join("")
    : `<tr><td colspan="6" class="muted">No matching upstreams.</td></tr>`;
  renderPager("upPager", filtered.length, state.upPage, (p) => { state.upPage = p; renderUpstreams(); });
  const upSelAll = document.getElementById("upSelectAll");
  if (upSelAll) upSelAll.checked = false;
  if (typeof updateUpBulkBtn === "function") updateUpBulkBtn();
}

function renderKeys() {
  const q = (document.getElementById("keySearch")?.value || "").trim().toLowerCase();
  const showRevoked = !!document.getElementById("showRevokedKeys")?.checked;
  const filtered = state.keys.filter(k =>
    (showRevoked || !k.revoked) &&
    (!q || k.name.toLowerCase().includes(q) || (k.prefix || "").toLowerCase().includes(q) || (k.upstream_id || "").toLowerCase().includes(q))
  );
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  state.keyPage = Math.min(state.keyPage, pages);
  const slice = filtered.slice((state.keyPage - 1) * PAGE_SIZE, state.keyPage * PAGE_SIZE);
  document.getElementById("keyBody").innerHTML = slice.length
    ? slice.map(k => `<tr>
        <td>${esc(k.name)}</td>
        <td><code>${esc(k.prefix)}</code></td>
        <td><code>${esc(k.upstream_id || "any")}</code></td>
        <td>${esc(k.rate_per_min)}</td>
        <td>${k.revoked ? '<span class="d-denied">Revoked</span>' : '<span class="d-allowed">Active</span>'}</td>
        <td>${k.revoked ? "" : `<button class="btn-danger" data-revoke="${esc(k.id)}">Revoke</button>`}</td>
      </tr>`).join("")
    : `<tr><td colspan="6" class="muted">No matching API keys.</td></tr>`;
  renderPager("keyPager", filtered.length, state.keyPage, (p) => { state.keyPage = p; renderKeys(); });
}

function renderLogs() {
  const q = (document.getElementById("logSearch")?.value || "").trim().toLowerCase();
  const f = state.logFilter;
  const filtered = state.logs.filter(l => {
    if (f !== "all" && (l.decision || "").toLowerCase() !== f) return false;
    if (!q) return true;
    return [l.upstream_id, l.key_prefix, l.method, l.tool_name, l.decision].join(" ").toLowerCase().includes(q);
  });
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  state.logPage = Math.min(state.logPage, pages);
  const slice = filtered.slice((state.logPage - 1) * PAGE_SIZE, state.logPage * PAGE_SIZE);
  document.getElementById("logBody").innerHTML = slice.length
    ? slice.map(l => `<tr>
        <td class="muted">${esc((l.timestamp || "").replace("T", " ").replace("Z", ""))}</td>
        <td><code>${esc(l.upstream_id)}</code></td>
        <td><code>${esc(l.key_prefix)}</code></td>
        <td>${esc(l.method)}</td>
        <td>${esc(l.tool_name || "—")}</td>
        <td class="d-${esc(l.decision)}">${esc(l.decision)}</td>
        <td>${esc(l.status)}</td>
        <td>${esc(l.latency_ms)}</td>
      </tr>`).join("")
    : `<tr><td colspan="8" class="muted">No matching audit events.</td></tr>`;
  renderPager("logPager", filtered.length, state.logPage, (p) => { state.logPage = p; renderLogs(); });
}

async function loadState() {
  const res = await fetch("/api/state");
  if (res.status === 401) { setAuthed(null); return; }
  const data = await res.json();
  state.upstreams = data.upstreams || [];
  state.keys = data.keys || [];
  state.logs = data.logs || [];

  document.getElementById("statUps").textContent = state.upstreams.length;
  document.getElementById("statKeys").textContent = state.keys.filter(k => !k.revoked).length;
  document.getElementById("statLogs").textContent = state.logs.length;

  const sel = document.getElementById("keyUp");
  sel.innerHTML = state.upstreams.length
    ? state.upstreams.map(u => `<option value="${esc(u.id)}">${esc(u.name)} (${esc(u.id)})</option>`).join("")
    : `<option value="">Any upstream</option>`;

  renderUpstreams();
  renderKeys();
  renderLogs();
}

document.addEventListener("DOMContentLoaded", async () => {
  if (location.hash.includes("access_token=")) {
    const bootTxt = document.getElementById("authBootText");
    if (bootTxt) bootTxt.textContent = "Signing you in…";
    const params = new URLSearchParams(location.hash.slice(1));
    const tok = params.get("access_token");
    if (tok) {
      await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ access_token: tok }),
      });
      history.replaceState(null, "", location.pathname);
    }
  }
  if (await checkAuth()) loadState();

  document.getElementById("authForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("authMsg");
    msg.textContent = "Signing in…";
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: document.getElementById("authEmail").value,
        password: document.getElementById("authPass").value,
      }),
    });
    const out = await res.json();
    if (!res.ok) { msg.textContent = out.error || "Sign in failed"; return; }
    msg.textContent = "";
    setAuthed(out.email || out.user_id);
    loadState();
  });

  document.getElementById("signupBtn").addEventListener("click", async () => {
    const msg = document.getElementById("authMsg");
    msg.textContent = "Creating account…";
    const res = await fetch("/api/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: document.getElementById("authEmail").value,
        password: document.getElementById("authPass").value,
      }),
    });
    const out = await res.json();
    if (!res.ok) { msg.textContent = out.error_description || out.msg || out.error || "Sign up failed"; return; }
    if (out.authenticated) { msg.textContent = ""; setAuthed(out.email || out.user_id); loadState(); }
    else { msg.textContent = out.message || "Check your email to confirm your account."; }
  });

  document.getElementById("logoutBtn").addEventListener("click", () => {
    setAuthed(null);
    fetch("/api/auth/logout", { method: "POST" }).catch(() => { });
  });

  document.getElementById("refreshBtn").addEventListener("click", loadState);

  const keyModal = document.getElementById("keyModal");
  const closeKeyModalBtn = document.getElementById("closeKeyModalBtn");
  const copyNewKeyBtn = document.getElementById("copyNewKeyBtn");
  document.getElementById("toggleKeyFormBtn").addEventListener("click", () => {
    document.getElementById("newKeyBox").classList.add("hidden");
    document.getElementById("newKeyVal").textContent = "";
    document.getElementById("keyForm").classList.remove("hidden");
    if (keyModal) keyModal.classList.remove("hidden");
  });
  if (closeKeyModalBtn && keyModal) {
    closeKeyModalBtn.addEventListener("click", () => keyModal.classList.add("hidden"));
  }
  if (keyModal) {
    keyModal.addEventListener("click", (e) => {
      if (e.target === keyModal) keyModal.classList.add("hidden");
    });
  }
  if (copyNewKeyBtn) {
    copyNewKeyBtn.addEventListener("click", async () => {
      const val = document.getElementById("newKeyVal").textContent || "";
      if (!val) return;
      await navigator.clipboard.writeText(val);
      copyNewKeyBtn.textContent = "Copied!";
      setTimeout(() => { copyNewKeyBtn.textContent = "Copy API Key"; }, 1200);
    });
  }

  document.getElementById("upSearch").addEventListener("input", () => { state.upPage = 1; renderUpstreams(); });
  function updateUpBulkBtn() {
    const btn = document.getElementById("upBulkDeleteBtn");
    if (!btn) return;
    const count = document.querySelectorAll(".up-row-chk:checked").length;
    if (count > 0) {
      btn.textContent = `Delete Selected (${count})`;
      btn.classList.remove("hidden");
    } else {
      btn.classList.add("hidden");
    }
  }
  window.updateUpBulkBtn = updateUpBulkBtn;
  const upSelectAllEl = document.getElementById("upSelectAll");
  if (upSelectAllEl) {
    upSelectAllEl.addEventListener("change", () => {
      document.querySelectorAll(".up-row-chk").forEach(c => { c.checked = upSelectAllEl.checked; });
      updateUpBulkBtn();
    });
  }
  const upBulkDeleteBtn = document.getElementById("upBulkDeleteBtn");
  if (upBulkDeleteBtn) {
    upBulkDeleteBtn.addEventListener("click", async () => {
      const ids = Array.from(document.querySelectorAll(".up-row-chk:checked")).map(c => c.value);
      if (!ids.length) return;
      await fetch("/api/upstreams/bulk-delete", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ids }) });
      await loadState();
      if (typeof loadHubModal === "function") await loadHubModal();
      if (typeof showToast === "function") showToast(`Deleted ${ids.length} upstream(s)`);
    });
  }
  document.addEventListener("change", (e) => {
    if (e.target.classList && e.target.classList.contains("up-row-chk")) updateUpBulkBtn();
  });
  document.addEventListener("click", async (e) => {
    const delBtn = e.target.closest("[data-del-up]");
    if (!delBtn) return;
    const id = delBtn.dataset.delUp;
    const name = delBtn.dataset.upName || "upstream";
    await fetch(`/api/upstreams/${encodeURIComponent(id)}`, { method: "DELETE" });
    await loadState();
    if (typeof loadHubModal === "function") await loadHubModal();
    if (typeof showToast === "function") showToast(`Deleted upstream "${name}"`);
  });
  document.getElementById("keySearch").addEventListener("input", () => { state.keyPage = 1; renderKeys(); });
  const showRevokedEl = document.getElementById("showRevokedKeys");
  if (showRevokedEl) showRevokedEl.addEventListener("change", () => { state.keyPage = 1; renderKeys(); });
  document.getElementById("logSearch").addEventListener("input", () => { state.logPage = 1; renderLogs(); });

  document.getElementById("logFilters").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-lfilter]");
    if (!btn) return;
    document.querySelectorAll(".f-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    state.logFilter = btn.dataset.lfilter;
    state.logPage = 1;
    renderLogs();
  });

  document.querySelectorAll(".c-tab[data-ctab]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".c-tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".c-pane").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("cpane-" + btn.dataset.ctab)?.classList.add("active");
    });
  });

  document.getElementById("upBody").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    navigator.clipboard.writeText(btn.dataset.copy);
    const old = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = old; }, 1200);
  });

  const upModal = document.getElementById("upModal");
  const openUpBtn = document.getElementById("toggleUpFormBtn");
  const closeUpBtn = document.getElementById("closeUpModalBtn");
  if (openUpBtn && upModal) {
    openUpBtn.addEventListener("click", () => upModal.classList.remove("hidden"));
  }
  if (closeUpBtn && upModal) {
    closeUpBtn.addEventListener("click", () => upModal.classList.add("hidden"));
  }
  if (upModal) {
    upModal.addEventListener("click", (e) => {
      if (e.target === upModal) upModal.classList.add("hidden");
    });
  }

  function showToast(msg) {
    let el = document.getElementById("rgToast");
    if (!el) {
      el = document.createElement("div");
      el.id = "rgToast";
      el.className = "rg-toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove("show"), 3200);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  let allHubs = [];
  let hubPage = 1;
  const HUB_PAGE_SIZE = 10;

  function renderHubTable(hubs) {
    const tbody = document.getElementById("hubTableBody");
    const pager = document.getElementById("hubPager");
    if (!tbody) return;
    if (Array.isArray(hubs)) allHubs = hubs;
    const q = ((document.getElementById("hubSearch") || {}).value || "").trim().toLowerCase();
    const filtered = allHubs.filter(h =>
      !q || (h.name || "").toLowerCase().includes(q) || (h.id || "").toLowerCase().includes(q)
    );
    const totalPages = Math.max(1, Math.ceil(filtered.length / HUB_PAGE_SIZE));
    if (hubPage > totalPages) hubPage = totalPages;
    const start = (hubPage - 1) * HUB_PAGE_SIZE;
    const pageItems = filtered.slice(start, start + HUB_PAGE_SIZE);

    const showAllRow = !q || "all upstreams hub".includes(q) || "/mcp/hub".includes(q);
    const allRow = (showAllRow && hubPage === 1) ? `<tr>
      <td></td>
      <td><strong>All Upstreams Hub</strong></td>
      <td class="muted">${(state.upstreams || []).length} servers</td>
      <td><code>/mcp/hub</code></td>
      <td style="white-space:nowrap">
        <button type="button" class="copy-mini" data-copy-hub="${esc(location.origin + "/mcp/hub")}">Copy URL</button>
        <button type="button" class="copy-mini" data-copy-hub-prompt="${esc(location.origin + "/mcp/hub")}" data-hub-name="All Upstreams Hub">Copy Prompt</button>
      </td>
    </tr>` : "";
    const rows = pageItems.map(h => {
      const u = `${location.origin}/mcp/hub/${h.id}`;
      return `<tr>
        <td><input type="checkbox" class="hub-row-chk" value="${esc(h.id)}" style="width:14px;height:14px;margin:0" /></td>
        <td><strong>${esc(h.name)}</strong></td>
        <td class="muted">${(h.upstream_ids || []).length} servers</td>
        <td><code>/mcp/hub/${esc(h.id)}</code></td>
        <td style="white-space:nowrap">
          <button type="button" class="copy-mini" data-copy-hub="${esc(u)}">Copy URL</button>
          <button type="button" class="copy-mini" data-copy-hub-prompt="${esc(u)}" data-hub-name="${esc(h.name)}">Copy Prompt</button>
          <button type="button" class="copy-mini" data-del-hub="${esc(h.id)}" data-hub-name="${esc(h.name)}" style="color:#f87171">Delete</button>
        </td>
      </tr>`;
    }).join("");
    tbody.innerHTML = (allRow + rows) || `<tr><td colspan="5" class="muted">No matching hubs.</td></tr>`;
    updateHubBulkBtn();
    const selAll = document.getElementById("hubSelectAll");
    if (selAll) selAll.checked = false;

    if (pager) {
      if (filtered.length <= HUB_PAGE_SIZE) {
        pager.innerHTML = `<span class="muted">Showing ${filtered.length} named hub(s)</span>`;
      } else {
        pager.innerHTML = `<span class="muted">Showing ${start + 1}–${Math.min(start + HUB_PAGE_SIZE, filtered.length)} of ${filtered.length}</span>` +
          `<div style="display:flex;gap:6px">` +
          `<button type="button" class="btn-ghost btn-sm" id="hubPrevBtn" ${hubPage <= 1 ? "disabled" : ""}>Prev</button>` +
          `<button type="button" class="btn-ghost btn-sm" id="hubNextBtn" ${hubPage >= totalPages ? "disabled" : ""}>Next</button>` +
          `</div>`;
        const prev = document.getElementById("hubPrevBtn");
        const next = document.getElementById("hubNextBtn");
        if (prev) prev.onclick = () => { if (hubPage > 1) { hubPage--; renderHubTable(); } };
        if (next) next.onclick = () => { if (hubPage < totalPages) { hubPage++; renderHubTable(); } };
      }
    }
  }
  const hubSearchEl = document.getElementById("hubSearch");
  if (hubSearchEl) {
    hubSearchEl.addEventListener("input", () => { hubPage = 1; renderHubTable(); });
  }
  function updateHubBulkBtn() {
    const btn = document.getElementById("hubBulkDeleteBtn");
    if (!btn) return;
    const count = document.querySelectorAll(".hub-row-chk:checked").length;
    if (count > 0) {
      btn.textContent = `Delete Selected (${count})`;
      btn.classList.remove("hidden");
    } else {
      btn.classList.add("hidden");
    }
  }
  const hubSelectAllEl = document.getElementById("hubSelectAll");
  if (hubSelectAllEl) {
    hubSelectAllEl.addEventListener("change", () => {
      document.querySelectorAll(".hub-row-chk").forEach(c => { c.checked = hubSelectAllEl.checked; });
      updateHubBulkBtn();
    });
  }
  const hubBulkDeleteBtn = document.getElementById("hubBulkDeleteBtn");
  if (hubBulkDeleteBtn) {
    hubBulkDeleteBtn.addEventListener("click", async () => {
      const ids = Array.from(document.querySelectorAll(".hub-row-chk:checked")).map(c => c.value);
      if (!ids.length) return;
      await api("/api/hubs/bulk-delete", { method: "POST", body: JSON.stringify({ ids }) });
      showToast(`Deleted ${ids.length} hub(s)`);
      await loadHubModal();
    });
  }
  document.addEventListener("change", (e) => {
    if (e.target.classList && e.target.classList.contains("hub-row-chk")) updateHubBulkBtn();
  });
  document.addEventListener("click", async (e) => {
    const delBtn = e.target.closest("[data-del-hub]");
    if (!delBtn) return;
    const id = delBtn.dataset.delHub;
    const name = delBtn.dataset.hubName || "hub";
    await api(`/api/hubs/${encodeURIComponent(id)}`, { method: "DELETE" });
    showToast(`Deleted hub "${name}"`);
    await loadHubModal();
  });

  async function loadHubModal() {
    const checksEl = document.getElementById("hubUpChecks");
    const listEl = document.getElementById("hubList");
    const ups = state.upstreams || [];
    if (checksEl) {
      checksEl.innerHTML = ups.map(u => `<label class="hub-check-item"><input type="checkbox" value="${esc(u.id)}" /><span>${esc(u.name)}</span></label>`).join("") || `<span class="muted">No upstreams yet</span>`;
    }
    try {
      const r = await api("/api/hubs");
      const hubs = r.hubs || [];
      renderHubTable(hubs);
      if (listEl) {
        listEl.innerHTML = hubs.map(h => {
          const u = `${location.origin}/mcp/hub/${h.id}`;
          return `<div class="hub-item"><span><b>${esc(h.name)}</b> <span class="muted">(${(h.upstream_ids || []).length})</span></span><span style="display:flex;gap:6px"><button type="button" class="copy-mini" data-copy-hub="${esc(u)}">Copy URL</button><button type="button" class="copy-mini" data-copy-hub-prompt="${esc(u)}" data-hub-name="${esc(h.name)}">Copy Prompt</button></span></div>`;
        }).join("");
      }
    } catch (_) {
      renderHubTable([]);
      if (listEl) listEl.innerHTML = "";
    }
  }

  document.addEventListener("click", (e) => {
    const urlBtn = e.target.closest("[data-copy-hub]");
    if (urlBtn) {
      navigator.clipboard.writeText(urlBtn.dataset.copyHub);
      const old = urlBtn.textContent; urlBtn.textContent = "Copied!";
      setTimeout(() => urlBtn.textContent = old, 1200);
      return;
    }
    const pBtn = e.target.closest("[data-copy-hub-prompt]");
    if (pBtn) {
      const u = pBtn.dataset.copyHubPrompt;
      const n = pBtn.dataset.hubName || "RelayGate Hub";
      const prompt = `Connect to my RelayGate MCP Hub "${n}" at ${u} using Bearer auth. Ask me for my RelayGate API key (tg_live_...) first, then configure my MCP client to use this endpoint.`;
      navigator.clipboard.writeText(prompt);
      const old = pBtn.textContent; pBtn.textContent = "Copied!";
      setTimeout(() => pBtn.textContent = old, 1200);
    }
  });
  const openHubTabBtn = document.getElementById("openHubTabBtn");
  if (openHubTabBtn) {
    openHubTabBtn.addEventListener("click", () => {
      const m = document.getElementById("hubModal");
      if (m) { m.classList.remove("hidden"); loadHubModal(); }
    });
  }
  const hubsTabBtn = document.querySelector('.c-tab[data-ctab="hubs"]');
  if (hubsTabBtn) hubsTabBtn.addEventListener("click", () => loadHubModal());

  const hubModal = document.getElementById("hubModal");
  const openHubModalBtn = document.getElementById("openHubModalBtn");
  const closeHubModalBtn = document.getElementById("closeHubModalBtn");
  const hubUrlCode = document.getElementById("hubUrlCode");
  if (hubUrlCode) hubUrlCode.textContent = `${location.origin}/mcp/hub`;
  if (openHubModalBtn && hubModal) {
    openHubModalBtn.addEventListener("click", () => {
      hubModal.classList.remove("hidden");
      loadHubModal();
    });
  }
  function parseBulkURLs(raw) {
    const tokens = raw.split(/[\r\n,;\s]+/).map(s => s.replace(/^["']+|["']+$/g, "").trim()).filter(Boolean);
    const seen = new Set();
    const valid = [];
    let dupes = 0;
    for (const t of tokens) {
      if (!/^https?:\/\/\S+$/i.test(t)) continue;
      if (seen.has(t)) { dupes++; continue; }
      seen.add(t);
      valid.push(t);
    }
    return { valid, dupes };
  }
  const hubBulkForm = document.getElementById("hubBulkForm");
  if (hubBulkForm) {
    const urlsInp = document.getElementById("hubBulkUrlsInp");
    const msgEl = document.getElementById("hubBulkMsg");
    if (urlsInp && msgEl) {
      urlsInp.addEventListener("input", () => {
        const { valid, dupes } = parseBulkURLs(urlsInp.value);
        if (!urlsInp.value.trim()) { msgEl.textContent = ""; return; }
        msgEl.textContent = `${valid.length} valid URL(s) detected` + (dupes ? ` (${dupes} duplicate skipped)` : "");
      });
    }
    hubBulkForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const { valid: urls } = parseBulkURLs(document.getElementById("hubBulkUrlsInp").value);
      const hubName = document.getElementById("hubBulkNameInp").value.trim();
      const rawBlock = (document.getElementById("hubBulkBlockInp")?.value || "").trim();
      const blockRules = rawBlock.split(",").map(s => s.trim()).filter(Boolean);
      if (!urls.length) { msgEl.textContent = "No valid http(s) URLs found."; return; }
      msgEl.textContent = "Importing...";
      try {
        const r = await api("/api/upstreams/bulk", { method: "POST", body: JSON.stringify({ urls, hub_name: hubName, block_rules: blockRules }) });
        const cCount = (r.created || []).length;
        const rCount = (r.reused || []).length;
        const hTxt = r.hub ? ` + created hub "${r.hub.name}"` : "";
        msgEl.textContent = `Done: ${cCount} added, ${rCount} reused${hTxt}.`;
        document.getElementById("hubBulkUrlsInp").value = "";
        document.getElementById("hubBulkNameInp").value = "";
        await loadState();
        await loadHubModal();
        showToast(`Done: ${cCount} added, ${rCount} reused${hTxt}`);
        if (r.hub) {
          const m = document.getElementById("hubModal");
          if (m) m.classList.add("hidden");
          const tab = document.querySelector('.c-tab[data-ctab="hubs"]');
          if (tab) tab.click();
        }
      } catch (err) {
        msgEl.textContent = err.message || "Bulk import failed.";
      }
    });
  }
  const hubCreateForm = document.getElementById("hubCreateForm");
  if (hubCreateForm) {
    hubCreateForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = document.getElementById("hubNameInp").value.trim();
      const ids = Array.from(document.querySelectorAll("#hubUpChecks input:checked")).map(i => i.value);
      if (!name || !ids.length) return;
      await api("/api/hubs", { method: "POST", body: JSON.stringify({ name, upstream_ids: ids }) });
      document.getElementById("hubNameInp").value = "";
      await loadHubModal();
      showToast(`Hub "${name}" created!`);
      const m = document.getElementById("hubModal");
      if (m) m.classList.add("hidden");
      const tab = document.querySelector('.c-tab[data-ctab="hubs"]');
      if (tab) tab.click();
    });
  }
  const hubListEl = document.getElementById("hubList");
  if (hubListEl) {
    hubListEl.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-copy-hub]");
      if (!btn) return;
      navigator.clipboard.writeText(btn.dataset.copyHub);
      const old = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = old; }, 1200);
    });
  }
  if (closeHubModalBtn && hubModal) {
    closeHubModalBtn.addEventListener("click", () => hubModal.classList.add("hidden"));
  }
  if (hubModal) {
    hubModal.addEventListener("click", (e) => {
      if (e.target === hubModal) hubModal.classList.add("hidden");
    });
  }

  const copyCreateBtn = document.getElementById("copyCreatePromptBtn");
  if (copyCreateBtn) {
    copyCreateBtn.addEventListener("click", () => {
      const prompt = `Create a new RelayGate proxy endpoint for my MCP server. Read ${location.origin}/llms.txt for the API contract. First ask me for: (1) proxy name, (2) my MCP server URL, (3) my RelayGate API key (tg_live_...), and (4) any extra block_rules, allow_rules, or scoped arg_rules (e.g. "allow delete_file path=/tmp/*", default block_rules: delete_*, drop_*, exec_*). Then POST ${location.origin}/api/upstreams and return the generated proxy URL.`;
      navigator.clipboard.writeText(prompt);
      const old = copyCreateBtn.textContent;
      copyCreateBtn.textContent = "Copied!";
      setTimeout(() => { copyCreateBtn.textContent = old; }, 1200);
    });
  }

  const copyHubUrlBtn = document.getElementById("copyHubUrlBtn");
  if (copyHubUrlBtn) {
    copyHubUrlBtn.addEventListener("click", () => {
      navigator.clipboard.writeText(`${location.origin}/mcp/hub`);
      const old = copyHubUrlBtn.textContent;
      copyHubUrlBtn.textContent = "Copied!";
      setTimeout(() => { copyHubUrlBtn.textContent = old; }, 1200);
    });
  }

  const copyHubPromptBtn = document.getElementById("copyHubPromptBtn");
  if (copyHubPromptBtn) {
    copyHubPromptBtn.addEventListener("click", () => {
      const prompt = `Connect to all my MCP servers through the single RelayGate Unified Hub endpoint (${location.origin}/mcp/hub). Read ${location.origin}/llms.txt for setup instructions. Send my RelayGate API key in Authorization: Bearer <tg_live_key>. Call tools/list to discover all prefixed tools (<upstream>__<tool>).`;
      navigator.clipboard.writeText(prompt);
      const old = copyHubPromptBtn.textContent;
      copyHubPromptBtn.textContent = "Copied!";
      setTimeout(() => { copyHubPromptBtn.textContent = old; }, 1200);
    });
  }

  const rbAddBtn = document.getElementById("rbAddBtn");
  if (rbAddBtn) {
    rbAddBtn.addEventListener("click", () => {
      const action = (document.getElementById("rbAction")?.value || "allow").trim();
      const tool = (document.getElementById("rbTool")?.value || "").trim();
      const arg = (document.getElementById("rbArg")?.value || "").trim();
      const val = (document.getElementById("rbVal")?.value || "").trim();
      if (!tool || !arg || !val) {
        if (typeof showToast === "function") showToast("Fill tool, argument, and value first");
        return;
      }
      const line = `${action} ${tool} ${arg}=${val}`;
      const ta = document.getElementById("upArgRules");
      if (ta) {
        ta.value = ta.value.trim() ? `${ta.value.trim()}\n${line}` : line;
      }
      document.getElementById("rbTool").value = "";
      document.getElementById("rbArg").value = "";
      document.getElementById("rbVal").value = "";
      if (typeof showToast === "function") showToast(`Added: ${line}`);
    });
  }

  document.getElementById("upForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const block = document.getElementById("upBlock").value.split(",").map(s => s.trim()).filter(Boolean);
    const allow = document.getElementById("upAllow").value.split(",").map(s => s.trim()).filter(Boolean);
    const argRules = (document.getElementById("upArgRules")?.value || "").split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    await fetch("/api/upstreams", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: document.getElementById("upName").value,
        url: document.getElementById("upUrl").value,
        block_rules: block,
        allow_rules: allow,
        arg_rules: argRules,
      }),
    });
    e.target.reset();
    document.getElementById("upBlock").value = "delete_*, drop_*, exec_*";
    if (upModal) upModal.classList.add("hidden");
    loadState();
  });

  document.getElementById("keyForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await fetch("/api/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: document.getElementById("keyName").value,
        upstream_id: document.getElementById("keyUp").value,
        rate_per_min: Number(document.getElementById("keyRate").value || 60),
      }),
    });
    const out = await res.json();
    if (out.api_key) {
      document.getElementById("newKeyVal").textContent = out.api_key;
      document.getElementById("newKeyBox").classList.remove("hidden");
    }
    e.target.reset();
    document.getElementById("keyRate").value = "60";
    document.getElementById("keyForm").classList.add("hidden");
    if (typeof showToast === "function") showToast("API key generated!");
    loadState();
  });

  document.getElementById("keyBody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-revoke]");
    if (!btn) return;
    await fetch(`/api/keys/${encodeURIComponent(btn.dataset.revoke)}/revoke`, { method: "POST" });
    loadState();
  });
});
