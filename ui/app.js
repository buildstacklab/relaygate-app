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
          <td>${esc(u.name)}</td>
          <td><code>/mcp/${esc(u.id)}</code><button type="button" class="copy-mini" data-copy="${esc(proxyUrl)}">Copy</button><button type="button" class="copy-mini" data-copy="${esc(prompt)}">Copy Prompt</button></td>
          <td class="muted">${esc(u.url)}</td>
          <td>${(u.block_rules || []).map(r => `<code>${esc(r)}</code>`).join(" ")}</td>
        </tr>`;
      }).join("")
    : `<tr><td colspan="4" class="muted">No matching upstreams.</td></tr>`;
  renderPager("upPager", filtered.length, state.upPage, (p) => { state.upPage = p; renderUpstreams(); });
}

function renderKeys() {
  const q = (document.getElementById("keySearch")?.value || "").trim().toLowerCase();
  const filtered = state.keys.filter(k =>
    !q || k.name.toLowerCase().includes(q) || (k.prefix || "").toLowerCase().includes(q) || (k.upstream_id || "").toLowerCase().includes(q)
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
    fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
  });

  document.getElementById("refreshBtn").addEventListener("click", loadState);

  document.getElementById("toggleKeyFormBtn").addEventListener("click", () => {
    document.getElementById("keyForm").classList.toggle("hidden");
  });

  document.getElementById("upSearch").addEventListener("input", () => { state.upPage = 1; renderUpstreams(); });
  document.getElementById("keySearch").addEventListener("input", () => { state.keyPage = 1; renderKeys(); });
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

  async function loadHubModal() {
    const checksEl = document.getElementById("hubUpChecks");
    const listEl = document.getElementById("hubList");
    if (!checksEl || !listEl) return;
    const ups = (stateCache && stateCache.upstreams) || [];
    checksEl.innerHTML = ups.map(u => `<label class="hub-check-item"><input type="checkbox" value="${esc(u.id)}" /><span>${esc(u.name)}</span></label>`).join("") || `<span class="muted">No upstreams yet</span>`;
    try {
      const r = await api("/api/hubs");
      const hubs = r.hubs || [];
      listEl.innerHTML = hubs.map(h => {
        const u = `${location.origin}/mcp/hub/${h.id}`;
        return `<div class="hub-item"><span><b>${esc(h.name)}</b> <span class="muted">(${(h.upstream_ids || []).length})</span></span><button type="button" class="copy-mini" data-copy-hub="${esc(u)}">Copy URL</button></div>`;
      }).join("");
    } catch (_) {
      listEl.innerHTML = "";
    }
  }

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
      const prompt = `Create a new RelayGate proxy endpoint for my MCP server. Read ${location.origin}/llms.txt for the API contract. First ask me for: (1) proxy name, (2) my MCP server URL, (3) my RelayGate API key, and (4) any extra block/allow rules (default block_rules: delete_*, drop_*, exec_*). Then POST ${location.origin}/api/upstreams and return the generated proxy URL.`;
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
      const prompt = `Connect to all my MCP servers through the single RelayGate Unified Hub endpoint (${location.origin}/mcp/hub). Read ${location.origin}/llms.txt for setup instructions. Send my RelayGate API key in Authorization: Bearer <rg_live_key>. Call tools/list to discover all prefixed tools (<upstream>__<tool>).`;
      navigator.clipboard.writeText(prompt);
      const old = copyHubPromptBtn.textContent;
      copyHubPromptBtn.textContent = "Copied!";
      setTimeout(() => { copyHubPromptBtn.textContent = old; }, 1200);
    });
  }

  document.getElementById("upForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const block = document.getElementById("upBlock").value.split(",").map(s => s.trim()).filter(Boolean);
    const allow = document.getElementById("upAllow").value.split(",").map(s => s.trim()).filter(Boolean);
    await fetch("/api/upstreams", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: document.getElementById("upName").value,
        url: document.getElementById("upUrl").value,
        block_rules: block,
        allow_rules: allow,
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
    loadState();
  });

  document.getElementById("keyBody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-revoke]");
    if (!btn) return;
    await fetch(`/api/keys/${encodeURIComponent(btn.dataset.revoke)}/revoke`, { method: "POST" });
    loadState();
  });
});
