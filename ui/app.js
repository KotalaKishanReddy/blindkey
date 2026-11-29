const invoke = window.__TAURI__.core.invoke;

let currentStatus = null;

function showToast(msg, isErr = false) {
  const el = document.getElementById("toast");
  el.textContent = (isErr ? "[ERR] " : "[OK] ") + msg;
  el.style.color = isErr ? "#ff4d6d" : "#00ff99";
  el.style.borderColor = isErr ? "#ff4d6d" : "#00ff99";
  el.style.display = "block";
  setTimeout(() => { el.style.display = "none"; }, 4500);
}

async function refreshAll() {
  try {
    currentStatus = await invoke("vault_status");
    const lcdStatus = document.getElementById("lcd-status");
    const lcdOc = document.getElementById("lcd-opencode");
    const lcdPath = document.getElementById("lcd-path");
    const led = document.getElementById("header-led");
    const btnLock = document.getElementById("btn-lock");
    const authPanel = document.getElementById("auth-panel");
    const mainPanel = document.getElementById("main-panel");

    lcdPath.textContent = currentStatus.vault_path;
    lcdOc.textContent = currentStatus.opencode_installed ? "Connected" : "Install";
    lcdOc.style.color = currentStatus.opencode_installed ? "#0f9d58" : "#d97706";

    if (!currentStatus.initialized) {
      lcdStatus.textContent = "SETUP";
      led.className = "dot led-amber";
      btnLock.style.display = "none";
      authPanel.style.display = "flex";
      mainPanel.style.display = "none";
      document.getElementById("auth-title").textContent = "Create Vault";
      document.getElementById("auth-hint").textContent =
        "Choose a master password to encrypt your API keys.";
      document.getElementById("btn-auth-submit").textContent = "Create Vault";
    } else if (!currentStatus.unlocked) {
      lcdStatus.textContent = "LOCKED";
      led.className = "dot led-amber";
      btnLock.style.display = "none";
      authPanel.style.display = "flex";
      mainPanel.style.display = "none";
      document.getElementById("auth-title").textContent = "Unlock Vault";
      document.getElementById("auth-hint").textContent =
        "Enter your master password to decrypt your keys.";
      document.getElementById("btn-auth-submit").textContent = "Unlock";
    } else {
      lcdStatus.textContent = "UNLOCKED";
      led.className = "dot led-cyan";
      btnLock.style.display = "inline-block";
      authPanel.style.display = "none";
      mainPanel.style.display = "block";
      await loadServicesAndAudit();
    }
  } catch (e) {
    showToast(String(e), true);
  }
}

async function loadServicesAndAudit() {
  const services = await invoke("list_services");
  document.getElementById("lcd-count").textContent = String(services.length);

  const tbody = document.getElementById("services-tbody");
  if (!services.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="muted">No API keys saved yet.</td></tr>';
  } else {
    tbody.innerHTML = services.map((s) => `
      <tr>
        <td><strong>${escapeHtml(s.name)}</strong></td>
        <td>${escapeHtml(s.allowed_hosts.join(", "))}</td>
        <td>${escapeHtml(s.allowed_methods.join(","))}</td>
        <td><button class="btn btn-del" data-del="${escapeHtml(s.name)}">Remove</button></td>
      </tr>
    `).join("");

    tbody.querySelectorAll("[data-del]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const name = btn.getAttribute("data-del");
        await invoke("delete_service", { name });
        showToast("Deleted service: " + name);
        await loadServicesAndAudit();
      });
    });
  }

  const audit = await invoke("get_audit_log");
  const atbody = document.getElementById("audit-tbody");
  if (!audit.length) {
    atbody.innerHTML = '<tr><td colspan="4" class="muted">No API calls recorded yet.</td></tr>';
  } else {
    atbody.innerHTML = audit.slice().reverse().slice(0, 30).map((a) => `
      <tr>
        <td>${escapeHtml(a.timestamp.slice(11, 19))}</td>
        <td>${escapeHtml(a.service)}</td>
        <td>${escapeHtml(a.method)} ${escapeHtml(a.url)}</td>
        <td>${a.allowed ? (a.status ?? "OK") : "DENIED"}</td>
      </tr>
    `).join("");
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

document.getElementById("svc-mode").addEventListener("change", (e) => {
  const v = e.target.value;
  const wrap = document.getElementById("header-param-wrap");
  const lbl = document.getElementById("header-param-label");
  if (v === "header") {
    wrap.style.display = "block";
    lbl.textContent = "HEADER NAME";
  } else if (v === "query") {
    wrap.style.display = "block";
    lbl.textContent = "QUERY PARAM";
  } else {
    wrap.style.display = "none";
  }
});

document.getElementById("btn-auth-submit").addEventListener("click", async () => {
  const password = document.getElementById("master-pw").value;
  const remember = document.getElementById("remember-session").checked;
  if (!password) {
    showToast("Password cannot be empty", true);
    return;
  }
  try {
    if (!currentStatus.initialized) {
      await invoke("vault_init", { password, remember });
      showToast("Vault created and unlocked!");
    } else {
      await invoke("vault_unlock", { password, remember });
      showToast("Vault unlocked!");
    }
    document.getElementById("master-pw").value = "";
    await refreshAll();
  } catch (e) {
    showToast(String(e), true);
  }
});

document.getElementById("btn-lock").addEventListener("click", async () => {
  await invoke("vault_lock");
  showToast("Vault locked!");
  await refreshAll();
});

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    const target = tab.getAttribute("data-tab");
    document.getElementById("tab-keys").style.display = target === "keys" ? "grid" : "none";
    document.getElementById("tab-audit").style.display = target === "audit" ? "block" : "none";
  });
});

document.getElementById("btn-opencode").addEventListener("click", async () => {
  try {
    const msg = await invoke("install_opencode");
    showToast(msg);
    await refreshAll();
  } catch (e) {
    showToast(String(e), true);
  }
});

document.getElementById("btn-save-svc").addEventListener("click", async () => {
  const name = document.getElementById("svc-name").value.trim();
  const description = document.getElementById("svc-desc").value.trim();
  const api_key = document.getElementById("svc-key").value;
  const injection_mode = document.getElementById("svc-mode").value;
  const header_or_param = document.getElementById("svc-param").value.trim();
  const allowed_hosts = document.getElementById("svc-hosts").value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const allowed_methods = Array.from(document.querySelectorAll(".svc-method:checked"))
    .map((el) => el.value);

  if (!name || !api_key || !allowed_hosts.length || !allowed_methods.length) {
    showToast("Service name, API key, at least 1 host, and 1 method are required", true);
    return;
  }

  try {
    await invoke("save_service", {
      input: {
        name,
        description: description || `${name} API`,
        api_key,
        injection_mode,
        header_or_param,
        allowed_hosts,
        allowed_methods,
        enabled: true,
      },
    });
    document.getElementById("svc-key").value = "";
    showToast(`Saved encrypted key for '${name}'!`);
    await loadServicesAndAudit();
  } catch (e) {
    showToast(String(e), true);
  }
});

refreshAll();
