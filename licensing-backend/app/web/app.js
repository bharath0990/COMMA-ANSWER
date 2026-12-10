/* Comma Answer Administrator Dashboard (zero localStorage secret storage, same-origin HttpOnly cookies + CSRF) */
(function () {
  "use strict";

  var state = {
    admin: null,
    csrfToken: "",
    activeSection: "overview",
    users: [],
    licenses: [],
    devices: []
  };

  function el(id) {
    return document.getElementById(id);
  }

  function readCookie(name) {
    var parts = document.cookie ? document.cookie.split(";") : [];
    for (var i = 0; i < parts.length; i++) {
      var item = parts[i].trim();
      if (item.indexOf(name + "=") === 0) {
        return decodeURIComponent(item.substring(name.length + 1));
      }
    }
    return "";
  }

  function getCsrfToken() {
    return state.csrfToken || readCookie("ca_admin_csrf");
  }

  async function api(method, path, body) {
    var headers = {};
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (method !== "GET" && method !== "HEAD") {
      var csrf = getCsrfToken();
      if (csrf) {
        headers["X-CSRF-Token"] = csrf;
      }
    }
    var resp = await fetch(path, {
      method: method,
      credentials: "same-origin",
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    var data = null;
    try {
      data = await resp.json();
    } catch (e) {
      data = null;
    }
    if (!resp.ok) {
      var msg = "Request failed (" + resp.status + ").";
      if (data && data.detail) {
        msg = typeof data.detail === "string" ? data.detail : (data.detail.message || msg);
      }
      var err = new Error(msg);
      err.status = resp.status;
      err.code = data && data.detail && data.detail.code ? data.detail.code : "";
      throw err;
    }
    return data;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function textCell(text, className) {
    var td = document.createElement("td");
    td.textContent = text || "—";
    if (className) {
      td.className = className;
    }
    return td;
  }

  function badgeNode(text, kind) {
    var span = document.createElement("span");
    span.textContent = text;
    span.className = "badge" + (kind ? " badge-" + kind : "");
    return span;
  }

  function statusKind(val) {
    if (val === "active" || val === true || val === "Enabled" || val === "Verified") return "ok";
    if (val === "suspended" || val === "verify_only" || val === "dpapi_cng") return "warn";
    if (val === "revoked" || val === false || val === "Disabled") return "danger";
    return "";
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    return iso.replace("T", " ").replace(/\.\d+/, "").replace("Z", " UTC").replace("+00:00", " UTC");
  }

  function showBanner(msg, isError) {
    var b = el("global-banner");
    b.textContent = msg;
    b.className = "alert " + (isError ? "alert-error" : "alert-ok");
  }

  function hideBanner() {
    el("global-banner").className = "alert hidden";
  }

  function showAuthError(msg) {
    var box = el("auth-error");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function clearAuthError() {
    el("auth-error").classList.add("hidden");
  }

  function isSuperAdmin() {
    return state.admin && state.admin.role === "super_admin";
  }

  function showAuthShell(mode) {
    el("app-shell").classList.add("hidden");
    el("auth-shell").classList.remove("hidden");
    el("login-form").classList.add("hidden");
    el("mfa-verify-form").classList.add("hidden");
    el("mfa-enroll-panel").classList.add("hidden");
    if (mode === "login") el("login-form").classList.remove("hidden");
    if (mode === "mfa_verify") el("mfa-verify-form").classList.remove("hidden");
    if (mode === "mfa_enroll") el("mfa-enroll-panel").classList.remove("hidden");
  }

  function showAppShell() {
    el("auth-shell").classList.add("hidden");
    el("app-shell").classList.remove("hidden");
    el("current-admin-email").textContent = state.admin.email;
    var roleBadge = el("current-admin-role");
    roleBadge.textContent = state.admin.role;
    roleBadge.className = "badge " + (isSuperAdmin() ? "badge-ok" : "badge-warn");

    var superNodes = document.querySelectorAll(".super-only");
    for (var i = 0; i < superNodes.length; i++) {
      if (isSuperAdmin()) {
        superNodes[i].classList.remove("hidden");
      } else {
        superNodes[i].classList.add("hidden");
      }
    }
    switchSection(state.activeSection || "overview");
  }

  async function bootstrapSession() {
    try {
      var me = await api("GET", "/v1/admin/auth/me");
      state.admin = me;
      state.csrfToken = readCookie("ca_admin_csrf");
      if (me.mfa_enabled && !me.mfa_verified) {
        showAuthShell("mfa_verify");
      } else if (!me.mfa_enabled && me.role === "super_admin") {
        showAuthShell("mfa_enroll");
      } else {
        showAppShell();
      }
    } catch (e) {
      showAuthShell("login");
    }
  }

  function switchSection(section) {
    state.activeSection = section;
    hideBanner();
    var titles = {
      overview: "Overview",
      users: "Users",
      licenses: "License Management",
      devices: "Device Management",
      logs: "Security Logs",
      settings: "Admin Settings"
    };
    el("page-title").textContent = titles[section] || "Dashboard";

    var items = document.querySelectorAll(".nav-item");
    for (var i = 0; i < items.length; i++) {
      items[i].classList.toggle("active", items[i].getAttribute("data-section") === section);
    }

    var sections = document.querySelectorAll(".section");
    for (var j = 0; j < sections.length; j++) {
      sections[j].classList.add("hidden");
    }
    el("section-" + section).classList.remove("hidden");
    loadActiveSection();
  }

  async function loadActiveSection() {
    try {
      if (state.activeSection === "overview") await loadOverview();
      else if (state.activeSection === "users") await loadUsers();
      else if (state.activeSection === "licenses") await loadLicenses();
      else if (state.activeSection === "devices") await loadDevices();
      else if (state.activeSection === "logs") await loadLogs();
      else if (state.activeSection === "settings") await loadSettings();
    } catch (err) {
      if (err.status === 401) {
        state.admin = null;
        showAuthShell("login");
        showAuthError("Session expired. Please sign in again.");
      } else {
        showBanner(err.message, true);
      }
    }
  }

  async function loadOverview() {
    var data = await api("GET", "/v1/admin/overview");
    el("kpi-users").textContent = String(data.total_users);
    el("kpi-active").textContent = String(data.active_licenses);
    el("kpi-expired").textContent = String(data.expired_licenses);
    el("kpi-revoked").textContent = String(data.revoked_licenses);
    el("kpi-devices").textContent = String(data.registered_devices);

    var tbody = el("overview-events-body");
    clearNode(tbody);
    for (var i = 0; i < data.recent_events.length; i++) {
      var ev = data.recent_events[i];
      var tr = document.createElement("tr");
      tr.appendChild(textCell(fmtTime(ev.created_at), "mono"));
      var evTd = document.createElement("td");
      evTd.appendChild(badgeNode(ev.event_type, ev.event_type.indexOf("denied") >= 0 || ev.event_type.indexOf("failed") >= 0 || ev.event_type.indexOf("revoked") >= 0 ? "danger" : ""));
      tr.appendChild(evTd);
      tr.appendChild(textCell(ev.actor_type + ":" + ev.actor_id, "mono"));
      tr.appendChild(textCell(JSON.stringify(ev.details || {}), "mono"));
      tbody.appendChild(tr);
    }
  }

  async function loadUsers() {
    var users = await api("GET", "/v1/admin/users?limit=200");
    state.users = users;
    var tbody = el("users-table-body");
    clearNode(tbody);

    for (var i = 0; i < users.length; i++) {
      (function (u) {
        var tr = document.createElement("tr");
        tr.appendChild(textCell(u.email));
        tr.appendChild(textCell(u.full_name));
        var stTd = document.createElement("td");
        stTd.appendChild(badgeNode(u.status, statusKind(u.status)));
        tr.appendChild(stTd);
        tr.appendChild(textCell(String(u.license_count || 0), "mono"));
        tr.appendChild(textCell(fmtTime(u.created_at), "mono"));

        var actTd = document.createElement("td");
        var row = document.createElement("div");
        row.className = "row-gap";

        var viewLicBtn = document.createElement("button");
        viewLicBtn.className = "btn btn-secondary btn-sm";
        viewLicBtn.textContent = "Licenses";
        viewLicBtn.onclick = function () {
          switchSection("licenses");
        };
        row.appendChild(viewLicBtn);

        if (isSuperAdmin()) {
          var editBtn = document.createElement("button");
          editBtn.className = "btn btn-secondary btn-sm";
          editBtn.textContent = "Edit";
          editBtn.onclick = function () { openEditUserModal(u); };
          row.appendChild(editBtn);

          var toggleBtn = document.createElement("button");
          toggleBtn.className = u.status === "active" ? "btn btn-danger btn-sm" : "btn btn-secondary btn-sm";
          toggleBtn.textContent = u.status === "active" ? "Block" : "Reactivate";
          toggleBtn.onclick = async function () {
            try {
              var ep = u.status === "active" ? "/suspend" : "/activate";
              await api("POST", "/v1/admin/users/" + u.id + ep, {});
              showBanner("Updated user status for " + u.email, false);
              await loadUsers();
            } catch (e) {
              showBanner(e.message, true);
            }
          };
          row.appendChild(toggleBtn);
        }
        actTd.appendChild(row);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      })(users[i]);
    }
  }

  async function loadLicenses() {
    var statusFilter = el("license-status-filter").value;
    var query = statusFilter ? "?status=" + encodeURIComponent(statusFilter) + "&limit=200" : "?limit=200";
    var results = await Promise.all([
      api("GET", "/v1/admin/licenses" + query),
      api("GET", "/v1/admin/users?limit=200")
    ]);
    var licenses = results[0];
    state.users = results[1];
    state.licenses = licenses;

    var userById = {};
    for (var uIdx = 0; uIdx < state.users.length; uIdx++) {
      userById[state.users[uIdx].id] = state.users[uIdx].email;
    }

    var tbody = el("licenses-table-body");
    clearNode(tbody);

    for (var i = 0; i < licenses.length; i++) {
      (function (lic) {
        var tr = document.createElement("tr");
        tr.appendChild(textCell(lic.masked_key, "mono"));
        tr.appendChild(textCell(userById[lic.user_id] || lic.user_id));
        var stTd = document.createElement("td");
        stTd.appendChild(badgeNode(lic.status, statusKind(lic.status)));
        tr.appendChild(stTd);
        tr.appendChild(textCell(lic.expires_at ? fmtTime(lic.expires_at) : "Never", "mono"));
        tr.appendChild(textCell(String(lic.reset_count) + (lic.max_device_resets !== null ? "/" + lic.max_device_resets : ""), "mono"));

        var devTd = document.createElement("td");
        if (lic.active_device) {
          devTd.appendChild(badgeNode(lic.active_device.key_thumbprint.substring(0, 12) + "…", "ok"));
        } else if (lic.device_reset_required) {
          devTd.appendChild(badgeNode("Reset Required", "warn"));
        } else {
          devTd.appendChild(badgeNode("Unbound", ""));
        }
        tr.appendChild(devTd);

        var actTd = document.createElement("td");
        var row = document.createElement("div");
        row.className = "row-gap";

        if (isSuperAdmin() && lic.status !== "revoked") {
          if (lic.status === "active") {
            var suspBtn = document.createElement("button");
            suspBtn.className = "btn btn-secondary btn-sm";
            suspBtn.textContent = "Suspend";
            suspBtn.onclick = function () { openReasonModal("Suspend License", "/v1/admin/licenses/" + lic.id + "/suspend", loadLicenses); };
            row.appendChild(suspBtn);
          } else if (lic.status === "suspended") {
            var reactBtn = document.createElement("button");
            reactBtn.className = "btn btn-secondary btn-sm";
            reactBtn.textContent = "Reactivate";
            reactBtn.onclick = function () { openReasonModal("Reactivate License", "/v1/admin/licenses/" + lic.id + "/reactivate", loadLicenses); };
            row.appendChild(reactBtn);
          }

          if (lic.status === "active" && (lic.active_device || lic.device_reset_required)) {
            var resetBtn = document.createElement("button");
            resetBtn.className = "btn btn-secondary btn-sm";
            resetBtn.textContent = "Reset Device";
            resetBtn.onclick = function () { openResetDeviceModal(lic.id, lic.masked_key); };
            row.appendChild(resetBtn);
          }

          var revBtn = document.createElement("button");
          revBtn.className = "btn btn-danger btn-sm";
          revBtn.textContent = "Revoke";
          revBtn.onclick = function () { openReasonModal("Revoke License (Permanent)", "/v1/admin/licenses/" + lic.id + "/revoke", loadLicenses); };
          row.appendChild(revBtn);
        }

        actTd.appendChild(row);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      })(licenses[i]);
    }
  }

  async function loadDevices() {
    var devices = await api("GET", "/v1/admin/devices?limit=200");
    state.devices = devices;
    var tbody = el("devices-table-body");
    clearNode(tbody);

    for (var i = 0; i < devices.length; i++) {
      (function (d) {
        var tr = document.createElement("tr");
        tr.appendChild(textCell(d.key_thumbprint.substring(0, 20) + "…", "mono"));
        var kindTd = document.createElement("td");
        kindTd.appendChild(badgeNode(d.key_storage_kind, d.key_storage_kind === "tpm_ksp" ? "ok" : "warn"));
        tr.appendChild(kindTd);

        var stTd = document.createElement("td");
        stTd.appendChild(badgeNode(d.is_active ? "Active" : "Deactivated", d.is_active ? "ok" : "danger"));
        tr.appendChild(stTd);

        tr.appendChild(textCell(fmtTime(d.registered_at), "mono"));
        tr.appendChild(textCell(fmtTime(d.last_verified_at), "mono"));
        tr.appendChild(textCell(d.license_id, "mono"));

        var actTd = document.createElement("td");
        if (isSuperAdmin() && d.is_active) {
          var resetBtn = document.createElement("button");
          resetBtn.className = "btn btn-danger btn-sm";
          resetBtn.textContent = "Reset Device";
          resetBtn.onclick = function () { openResetDeviceModal(d.license_id, d.key_thumbprint.substring(0, 12) + "…"); };
          actTd.appendChild(resetBtn);
        } else {
          actTd.textContent = d.deactivation_reason || "—";
          actTd.className = "muted";
        }
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      })(devices[i]);
    }
  }

  async function loadLogs() {
    var evType = el("logs-event-filter").value;
    var query = evType ? "?event_type=" + encodeURIComponent(evType) + "&limit=100" : "?limit=100";
    var logs = await api("GET", "/v1/admin/events" + query);
    var tbody = el("logs-table-body");
    clearNode(tbody);

    for (var i = 0; i < logs.length; i++) {
      var ev = logs[i];
      var tr = document.createElement("tr");
      tr.appendChild(textCell(fmtTime(ev.created_at), "mono"));
      var evTd = document.createElement("td");
      evTd.appendChild(badgeNode(ev.event_type, ev.event_type.indexOf("denied") >= 0 || ev.event_type.indexOf("failed") >= 0 || ev.event_type.indexOf("revoked") >= 0 ? "danger" : ""));
      tr.appendChild(evTd);
      tr.appendChild(textCell(ev.actor_type + ":" + ev.actor_id, "mono"));
      tr.appendChild(textCell((ev.license_id || "—") + (ev.device_id ? " / " + ev.device_id : ""), "mono"));
      tr.appendChild(textCell(ev.ip_hash ? ev.ip_hash.substring(0, 12) + "…" : "—", "mono"));
      tr.appendChild(textCell(JSON.stringify(ev.details || {}), "mono"));
      tbody.appendChild(tr);
    }
  }

  async function loadSettings() {
    var meta = el("account-meta");
    clearNode(meta);
    var pairs = [
      ["Email", state.admin.email],
      ["Role", state.admin.role],
      ["MFA Status", state.admin.mfa_enabled ? "Enabled (TOTP)" : "Not Enrolled"],
      ["Password Updated", fmtTime(state.admin.password_changed_at)]
    ];
    for (var p = 0; p < pairs.length; p++) {
      var line = document.createElement("div");
      line.textContent = pairs[p][0] + ": " + pairs[p][1];
      meta.appendChild(line);
    }

    var sessions = await api("GET", "/v1/admin/auth/sessions");
    var sBody = el("sessions-table-body");
    clearNode(sBody);
    for (var i = 0; i < sessions.length; i++) {
      (function (s) {
        var tr = document.createElement("tr");
        tr.appendChild(textCell(s.id, "mono"));
        tr.appendChild(textCell(s.mfa_verified ? "Verified" : "Pending"));
        tr.appendChild(textCell(fmtTime(s.last_seen_at), "mono"));
        tr.appendChild(textCell(fmtTime(s.expires_at), "mono"));
        var stTd = document.createElement("td");
        stTd.appendChild(badgeNode(s.revoked_at ? "Revoked" : "Active", s.revoked_at ? "danger" : "ok"));
        tr.appendChild(stTd);

        var actTd = document.createElement("td");
        if (!s.revoked_at) {
          var revBtn = document.createElement("button");
          revBtn.className = "btn btn-danger btn-sm";
          revBtn.textContent = "Revoke";
          revBtn.onclick = async function () {
            await api("POST", "/v1/admin/auth/sessions/" + s.id + "/revoke", {});
            showBanner("Session revoked.", false);
            await loadSettings();
          };
          actTd.appendChild(revBtn);
        }
        tr.appendChild(actTd);
        sBody.appendChild(tr);
      })(sessions[i]);
    }

    if (isSuperAdmin()) {
      var admins = await api("GET", "/v1/admin/admins");
      var aBody = el("admins-table-body");
      clearNode(aBody);
      for (var j = 0; j < admins.length; j++) {
        (function (a) {
          var tr = document.createElement("tr");
          tr.appendChild(textCell(a.email));
          tr.appendChild(textCell(a.role, "mono"));
          tr.appendChild(textCell(a.mfa_enabled ? "Enabled" : "Disabled"));
          var stTd = document.createElement("td");
          stTd.appendChild(badgeNode(a.is_active ? "Active" : "Disabled", a.is_active ? "ok" : "danger"));
          tr.appendChild(stTd);
          tr.appendChild(textCell(fmtTime(a.last_login_at), "mono"));

          var actTd = document.createElement("td");
          var row = document.createElement("div");
          row.className = "row-gap";
          if (a.id !== state.admin.id) {
            var toggle = document.createElement("button");
            toggle.className = a.is_active ? "btn btn-danger btn-sm" : "btn btn-secondary btn-sm";
            toggle.textContent = a.is_active ? "Disable" : "Enable";
            toggle.onclick = async function () {
              await api("POST", "/v1/admin/admins/" + a.id + (a.is_active ? "/disable" : "/enable"), {});
              showBanner("Updated admin " + a.email, false);
              await loadSettings();
            };
            row.appendChild(toggle);
          }
          actTd.appendChild(row);
          tr.appendChild(actTd);
          aBody.appendChild(tr);
        })(admins[j]);
      }
    }

    var policy = await api("GET", "/v1/admin/security-settings");
    var pGrid = el("security-policy-grid");
    clearNode(pGrid);
    var entries = [
      ["Environment", policy.app_env],
      ["Product ID", policy.product_identifier],
      ["Offline Grace", policy.offline_grace_hours + " hours"],
      ["Refresh Interval", Math.round(policy.lease_refresh_interval_seconds / 3600) + " hours"],
      ["Admin Password KDF", policy.admin_password_kdf],
      ["Activation Key MAC", policy.activation_key_mac],
      ["Device Auth", policy.device_auth_algorithm],
      ["Lease Signing", policy.lease_signing_algorithm + " (" + policy.signing_kid + ")"],
      ["Session TTL / Idle", policy.admin_session_ttl_minutes + "m / " + policy.admin_session_idle_minutes + "m"],
      ["Lockout Policy", policy.admin_max_failed_logins + " tries / " + policy.admin_lockout_minutes + "m"],
      ["Gemini Mode", policy.gemini_mode]
    ];
    for (var k = 0; k < entries.length; k++) {
      var card = document.createElement("div");
      card.className = "policy-item";
      var pk = document.createElement("div");
      pk.className = "policy-k";
      pk.textContent = entries[k][0];
      var pv = document.createElement("div");
      pv.className = "policy-v";
      pv.textContent = entries[k][1];
      card.appendChild(pk);
      card.appendChild(pv);
      pGrid.appendChild(card);
    }
  }

  /* Modals */
  function openModal(title, builder) {
    el("modal-title").textContent = title;
    el("modal-error").classList.add("hidden");
    var body = el("modal-body");
    clearNode(body);
    builder(body);
    el("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    el("modal-backdrop").classList.add("hidden");
  }

  function showModalError(msg) {
    var box = el("modal-error");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function addField(parent, labelText, inputNode) {
    var wrap = document.createElement("div");
    wrap.className = "field";
    var lbl = document.createElement("label");
    lbl.textContent = labelText;
    wrap.appendChild(lbl);
    wrap.appendChild(inputNode);
    parent.appendChild(wrap);
  }

  function openCreateUserModal() {
    openModal("Create User", function (body) {
      var emailIn = document.createElement("input");
      emailIn.type = "email";
      emailIn.required = true;
      var nameIn = document.createElement("input");
      nameIn.type = "text";
      var notesIn = document.createElement("textarea");
      notesIn.rows = 2;

      addField(body, "User Email", emailIn);
      addField(body, "Full Name", nameIn);
      addField(body, "Notes", notesIn);

      var btn = document.createElement("button");
      btn.className = "btn btn-primary";
      btn.textContent = "Create User";
      btn.onclick = async function () {
        try {
          await api("POST", "/v1/admin/users", {
            email: emailIn.value,
            full_name: nameIn.value,
            notes: notesIn.value
          });
          closeModal();
          showBanner("User created.", false);
          await loadUsers();
        } catch (e) {
          showModalError(e.message);
        }
      };
      body.appendChild(btn);
    });
  }

  function openEditUserModal(user) {
    openModal("Edit User: " + user.email, function (body) {
      var nameIn = document.createElement("input");
      nameIn.type = "text";
      nameIn.value = user.full_name || "";
      var notesIn = document.createElement("textarea");
      notesIn.rows = 3;
      notesIn.value = user.notes || "";

      addField(body, "Full Name", nameIn);
      addField(body, "Notes", notesIn);

      var btn = document.createElement("button");
      btn.className = "btn btn-primary";
      btn.textContent = "Save Changes";
      btn.onclick = async function () {
        try {
          await api("PATCH", "/v1/admin/users/" + user.id, {
            full_name: nameIn.value,
            notes: notesIn.value
          });
          closeModal();
          showBanner("User updated.", false);
          await loadUsers();
        } catch (e) {
          showModalError(e.message);
        }
      };
      body.appendChild(btn);
    });
  }

  function openGenerateLicenseModal() {
    openModal("Generate Activation Key", function (body) {
      if (!state.users.length) {
        var msg = document.createElement("p");
        msg.className = "muted";
        msg.textContent = "Create a user first before generating a license.";
        body.appendChild(msg);
        return;
      }
      var sel = document.createElement("select");
      for (var i = 0; i < state.users.length; i++) {
        var opt = document.createElement("option");
        opt.value = state.users[i].id;
        opt.textContent = state.users[i].email + (state.users[i].full_name ? " (" + state.users[i].full_name + ")" : "");
        sel.appendChild(opt);
      }
      var expIn = document.createElement("input");
      expIn.type = "datetime-local";
      var resetsIn = document.createElement("input");
      resetsIn.type = "number";
      resetsIn.min = "0";
      resetsIn.placeholder = "Unlimited if blank";

      addField(body, "Assign to User", sel);
      addField(body, "Expiration (optional UTC/local)", expIn);
      addField(body, "Max Device Resets (optional)", resetsIn);

      var btn = document.createElement("button");
      btn.className = "btn btn-primary";
      btn.textContent = "Generate Activation Key";
      btn.onclick = async function () {
        try {
          var payload = { user_id: sel.value, offline_grace_hours: 48 };
          if (expIn.value) payload.expires_at = new Date(expIn.value).toISOString();
          if (resetsIn.value !== "") payload.max_device_resets = parseInt(resetsIn.value, 10);

          var issued = await api("POST", "/v1/admin/licenses", payload);
          openModal("Activation Key Issued (Shown Once)", function (keyBody) {
            var warn = document.createElement("p");
            warn.className = "alert alert-error";
            warn.textContent = "Copy this activation key now. The server does not store plaintext keys and it can never be retrieved again.";
            var keyBox = document.createElement("code");
            keyBox.id = "issued-activation-key";
            keyBox.className = "mono-box";
            keyBox.textContent = issued.activation_key;

            var copyBtn = document.createElement("button");
            copyBtn.className = "btn btn-primary";
            copyBtn.textContent = "Copy Key";
            copyBtn.onclick = function () {
              if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(issued.activation_key);
              }
              copyBtn.textContent = "Copied";
            };
            keyBody.appendChild(warn);
            keyBody.appendChild(keyBox);
            keyBody.appendChild(copyBtn);
          });
          await loadLicenses();
        } catch (e) {
          showModalError(e.message);
        }
      };
      body.appendChild(btn);
    });
  }

  function openReasonModal(title, endpoint, reloadFn) {
    openModal(title, function (body) {
      var reasonIn = document.createElement("input");
      reasonIn.type = "text";
      reasonIn.placeholder = "Enter audit reason (min 3 characters)";
      addField(body, "Reason", reasonIn);

      var btn = document.createElement("button");
      btn.className = "btn btn-danger";
      btn.textContent = "Confirm";
      btn.onclick = async function () {
        try {
          await api("POST", endpoint, { reason: reasonIn.value });
          closeModal();
          showBanner(title + " completed.", false);
          await reloadFn();
        } catch (e) {
          showModalError(e.message);
        }
      };
      body.appendChild(btn);
    });
  }

  function openResetDeviceModal(licenseId, label) {
    openModal("Reset Bound Device (" + label + ")", function (body) {
      var reasonIn = document.createElement("input");
      reasonIn.type = "text";
      reasonIn.placeholder = "e.g., Hardware replacement verified";
      var totpIn = document.createElement("input");
      totpIn.type = "text";
      totpIn.inputMode = "numeric";
      totpIn.placeholder = "6-digit TOTP MFA code";

      var confirmRow = document.createElement("label");
      confirmRow.className = "checkbox-row";
      var confirmChk = document.createElement("input");
      confirmChk.type = "checkbox";
      var confirmTxt = document.createElement("span");
      confirmTxt.textContent = "I confirm revoking the current device binding and allowing one new device activation.";
      confirmRow.appendChild(confirmChk);
      confirmRow.appendChild(confirmTxt);

      addField(body, "Reason for Reset (Required)", reasonIn);
      addField(body, "Step-Up MFA Code (Required)", totpIn);
      body.appendChild(confirmRow);

      var btn = document.createElement("button");
      btn.className = "btn btn-danger";
      btn.textContent = "Reset Device";
      btn.onclick = async function () {
        if (!confirmChk.checked) {
          showModalError("Please check the confirmation box.");
          return;
        }
        if (!totpIn.value.trim()) {
          showModalError("Enter your current 6-digit MFA code.");
          return;
        }
        try {
          await api("POST", "/v1/admin/licenses/" + licenseId + "/reset-device", {
            reason: reasonIn.value,
            totp_code: totpIn.value.trim()
          });
          closeModal();
          showBanner("Device binding reset successfully.", false);
          await loadActiveSection();
        } catch (e) {
          showModalError(e.message);
        }
      };
      body.appendChild(btn);
    });
  }

  function openCreateAdminModal() {
    openModal("Add Administrator", function (body) {
      var emailIn = document.createElement("input");
      emailIn.type = "email";
      var passIn = document.createElement("input");
      passIn.type = "password";
      var roleSel = document.createElement("select");
      roleSel.innerHTML = "";
      var optSup = document.createElement("option");
      optSup.value = "support_admin";
      optSup.textContent = "support_admin (Read-only)";
      var optSuper = document.createElement("option");
      optSuper.value = "super_admin";
      optSuper.textContent = "super_admin (Full Control)";
      roleSel.appendChild(optSup);
      roleSel.appendChild(optSuper);

      addField(body, "Administrator Email", emailIn);
      addField(body, "Initial Password (12+ chars, strong)", passIn);
      addField(body, "Role", roleSel);

      var btn = document.createElement("button");
      btn.className = "btn btn-primary";
      btn.textContent = "Create Administrator";
      btn.onclick = async function () {
        try {
          await api("POST", "/v1/admin/admins", {
            email: emailIn.value,
            password: passIn.value,
            role: roleSel.value
          });
          closeModal();
          showBanner("Administrator created.", false);
          await loadSettings();
        } catch (e) {
          showModalError(e.message);
        }
      };
      body.appendChild(btn);
    });
  }

  /* Event Bindings */
  el("login-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    clearAuthError();
    try {
      var res = await api("POST", "/v1/admin/auth/login", {
        email: el("login-email").value,
        password: el("login-password").value
      });
      el("login-password").value = "";
      state.csrfToken = res.csrf_token;
      state.admin = res.admin;
      if (res.mfa_required) {
        showAuthShell("mfa_verify");
      } else if (res.mfa_enrollment_required && res.admin.role === "super_admin") {
        showAuthShell("mfa_enroll");
      } else {
        showAppShell();
      }
    } catch (err) {
      showAuthError(err.message);
    }
  });

  el("mfa-verify-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    clearAuthError();
    try {
      var res = await api("POST", "/v1/admin/auth/mfa/verify", {
        code: el("mfa-verify-code").value
      });
      el("mfa-verify-code").value = "";
      state.csrfToken = res.csrf_token;
      state.admin.mfa_verified = true;
      showAppShell();
    } catch (err) {
      showAuthError(err.message);
    }
  });

  el("btn-start-enroll").addEventListener("click", async function () {
    clearAuthError();
    try {
      var res = await api("POST", "/v1/admin/auth/mfa/enroll", {});
      el("enroll-secret").textContent = res.secret;
      el("enroll-uri").textContent = res.provisioning_uri;
      el("mfa-confirm-form").classList.remove("hidden");
    } catch (err) {
      showAuthError(err.message);
    }
  });

  el("mfa-confirm-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    clearAuthError();
    try {
      var res = await api("POST", "/v1/admin/auth/mfa/confirm", {
        totp_code: el("mfa-confirm-code").value
      });
      el("mfa-confirm-code").value = "";
      state.admin.mfa_enabled = true;
      state.admin.mfa_verified = true;
      showAppShell();
      showBanner("MFA enabled. Save your recovery codes: " + res.recovery_codes.join(", "), false);
    } catch (err) {
      showAuthError(err.message);
    }
  });

  el("btn-cancel-mfa").addEventListener("click", async function () {
    try { await api("POST", "/v1/admin/auth/logout", {}); } catch (e) {}
    state.admin = null;
    state.csrfToken = "";
    showAuthShell("login");
  });

  el("btn-logout").addEventListener("click", async function () {
    try { await api("POST", "/v1/admin/auth/logout", {}); } catch (e) {}
    state.admin = null;
    state.csrfToken = "";
    showAuthShell("login");
  });

  var navBtns = document.querySelectorAll(".nav-item");
  for (var i = 0; i < navBtns.length; i++) {
    navBtns[i].addEventListener("click", function () {
      switchSection(this.getAttribute("data-section"));
    });
  }

  el("btn-refresh-view").addEventListener("click", loadActiveSection);
  el("license-status-filter").addEventListener("change", loadLicenses);
  el("logs-event-filter").addEventListener("change", loadLogs);
  el("btn-open-create-user").addEventListener("click", openCreateUserModal);
  el("btn-open-generate-license").addEventListener("click", openGenerateLicenseModal);
  el("btn-open-create-admin").addEventListener("click", openCreateAdminModal);
  el("btn-modal-close").addEventListener("click", closeModal);

  el("change-password-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    try {
      var res = await api("POST", "/v1/admin/auth/change-password", {
        current_password: el("cp-current").value,
        new_password: el("cp-new").value
      });
      el("cp-current").value = "";
      el("cp-new").value = "";
      state.csrfToken = res.csrf_token;
      showBanner("Password updated and other sessions revoked.", false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  el("regen-codes-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    try {
      var res = await api("POST", "/v1/admin/auth/mfa/recovery-codes/regenerate", {
        current_password: el("regen-password").value
      });
      el("regen-password").value = "";
      var box = el("recovery-codes-box");
      box.textContent = res.recovery_codes.join("  ");
      box.classList.remove("hidden");
      showBanner("New single-use recovery codes generated.", false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  bootstrapSession();
})();
