// Automatic HttpOnly cookie credentials + X-CSRF-Token header for same-origin /api/ requests
(function installCsrfFetchShim() {
  if (typeof window === "undefined" || typeof window.fetch !== "function" || window.__surajCsrfPatched) return;
  window.__surajCsrfPatched = true;
  const origFetch = window.fetch.bind(window);
  function readCsrfCookie() {
    const m = document.cookie.match(/(?:^|;\s*)suraj_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : "";
  }
  window.fetch = function (input, init = {}) {
    const urlStr = typeof input === "string" ? input : (input && input.url) || "";
    if (urlStr.startsWith("/api/")) {
      const method = String((init && init.method) || "GET").toUpperCase();
      const opts = Object.assign({ credentials: "same-origin" }, init);
      if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        const csrf = readCsrfCookie();
        if (csrf) {
          const hdrs = new Headers(opts.headers || {});
          if (!hdrs.has("X-CSRF-Token")) hdrs.set("X-CSRF-Token", csrf);
          opts.headers = hdrs;
        }
      }
      return origFetch(input, opts);
    }
    return origFetch(input, init);
  };
})();

const TOKEN_KEY = "suraj_admin_token";
    const loginSection = document.getElementById("loginSection");
    const adminFormWrap = document.getElementById("adminFormWrap");
    const adminSuccessMsg = document.getElementById("adminSuccessMsg");
    const dashboardSection = document.getElementById("dashboardSection");
    const logoutBtn = document.getElementById("logoutBtn");
    const loginForm = document.getElementById("loginForm");
    const loginAlert = document.getElementById("loginAlert");
    const loginSubmitBtn = document.getElementById("loginSubmitBtn");
    const passInput = document.getElementById("adminPassword");
    const togglePassBtn = document.getElementById("togglePassBtn");

    let adminCaptchaId = "";
    async function loadAdminCaptcha() {
      try {
        const r = await fetch("/api/captcha");
        const d = await r.json();
        adminCaptchaId = d.id;
        document.getElementById("adminCaptchaQ").textContent = d.question;
        document.getElementById("adminCaptchaAnswer").value = "";
      } catch (_) {}
    }
    document.getElementById("refreshAdminCap").addEventListener("click", loadAdminCaptcha);
    loadAdminCaptcha();

    togglePassBtn.addEventListener("click", () => {
      passInput.type = passInput.type === "password" ? "text" : "password";
    });

    function getToken() { try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch (_) { return ""; } }
    function setToken(t) { try { sessionStorage.setItem(TOKEN_KEY, t); } catch (_) {} }
    function clearToken() { try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) {} }

    function showLogin(msg = "") {
      loginSection.style.display = "flex";
      dashboardSection.style.display = "none";
      logoutBtn.style.display = "none";
      if (msg) {
        loginAlert.textContent = msg;
        loginAlert.className = "login-alert error";
      }
    }

    function showDashboard() {
      loginSection.style.display = "none";
      dashboardSection.style.display = "block";
      logoutBtn.style.display = "inline-block";
      fetch("/api/admin/session", { credentials: "same-origin", headers: { Authorization: `Bearer ${getToken()}` } })
        .then((r) => r.ok ? r.json() : null)
        .then((s) => {
          const isOwner = s && s.role === "owner";
          ["toggleRateListBtn", "toggleShopProductsBtn", "toggleNoticesBtn"].forEach((bid) => {
            const b = document.getElementById(bid);
            if (b) b.style.display = isOwner ? "inline-block" : "none";
          });
        })
        .catch(() => {});
      loadInquiries();
      loadAuditLogs();
      if (typeof loadAdminReportsAndComplaints === "function") loadAdminReportsAndComplaints();
    }

    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      loginAlert.className = "login-alert";
      loginSubmitBtn.disabled = true;

      try {
        const res = await fetch("/api/admin/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            password: passInput.value,
            totpCode: (document.getElementById("adminTotpCode")?.value || "").trim(),
            captchaId: adminCaptchaId,
            captchaAnswer: document.getElementById("adminCaptchaAnswer").value
          })
        });
        const data = await res.json();

        if (!res.ok) {
          loadAdminCaptcha();
          loginAlert.textContent = data.error || "लॉगिन विफल रहा।";
          loginAlert.className = "login-alert error";
          if (data.locked) {
            loginSubmitBtn.disabled = true;
            passInput.disabled = true;
          } else {
            loginSubmitBtn.disabled = false;
          }
          return;
        }

        setToken(data.token);
        passInput.value = "";
        loginSubmitBtn.disabled = false;
        adminFormWrap.style.display = "none";
        adminSuccessMsg.style.display = "flex";
        setTimeout(() => {
          adminSuccessMsg.style.display = "none";
          adminFormWrap.style.display = "flex";
          showDashboard();
        }, 900);
      } catch (err) {
        loginAlert.textContent = "Backend server चालू नहीं है। कृपया टर्मिनल में 'node server.js' चलाएँ।";
        loginAlert.className = "login-alert error";
        loginSubmitBtn.disabled = false;
      }
    });

    logoutBtn.addEventListener("click", async () => {
      const token = getToken();
      if (token) {
        await fetch("/api/admin/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` }
        }).catch(() => {});
      }
      clearToken();
      showLogin();
    });

    async function loadInquiries() {
      const tbody = document.getElementById("inquiryTableBody");
      const token = getToken();
      try {
        const res = await fetch("/api/inquiries", {
          headers: { Authorization: `Bearer ${token}` }
        });
        if (res.status === 401) {
          clearToken();
          showLogin("Session समाप्त हो गया है, कृपया दोबारा लॉगिन करें।");
          return;
        }
        const json = await res.json();
        const list = json.data || [];

        document.getElementById("statTotal").textContent = list.length;
        document.getElementById("statPending").textContent = list.filter(i => i.status !== "Completed").length;
        document.getElementById("statDone").textContent = list.filter(i => i.status === "Completed").length;

        if (!list.length) {
          tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#64748b;">अभी कोई Inquiry नहीं आई है।</td></tr>';
          return;
        }

        tbody.innerHTML = list.map(item => {
          const dt = new Date(item.createdAt).toLocaleString("en-IN");
          const isDone = item.status === "Completed";
          const nextStatus = isDone ? "Pending" : "Completed";
          const extraLines = [];
          if (item.productCategory) extraLines.push(`<b>Category:</b> ${escapeHtml(item.productCategory)}`);
          if (item.productName) extraLines.push(`<b>Product:</b> ${escapeHtml(item.productName)}${item.productId ? ` (${escapeHtml(item.productId)})` : ""}`);
          if (item.quantity) extraLines.push(`<b>Qty:</b> ${escapeHtml(String(item.quantity))}`);
          if (item.expectedPrice) extraLines.push(`<b>Price Box:</b> ${escapeHtml(item.expectedPrice)}`);
          if (item.address) extraLines.push(`<b>Address:</b> ${escapeHtml(item.address)}`);
          if (item.altPhone) extraLines.push(`<b>Alt Mobile:</b> ${escapeHtml(item.altPhone)}`);
          if (item.enquiryDate) extraLines.push(`<b>Date:</b> ${escapeHtml(item.enquiryDate)}`);
          const imgHtml = item.productImage ? `<div style="margin-top:4px;"><img src="${escapeHtml(item.productImage)}" alt="Product" style="width:42px;height:42px;border-radius:8px;object-fit:cover;border:1px solid #cbd5e1;" /></div>` : "";
          const msgHtml = `${escapeHtml(item.message || "-")}${extraLines.length ? `<div style="font-size:0.78rem;color:#334155;margin-top:4px;line-height:1.4;">${extraLines.join(" | ")}</div>` : ""}${imgHtml}`;
          return `<tr>
            <td><div style="font-size:0.74rem;font-weight:800;color:#0284c7;">#${escapeHtml(item.id)}</div>${escapeHtml(dt)}</td>
            <td><strong>${escapeHtml(item.name)}</strong></td>
            <td><a href="tel:${escapeHtml(item.phone)}">${escapeHtml(item.phone)}</a></td>
            <td>${escapeHtml(item.service)}</td>
            <td>${msgHtml}</td>
            <td>
              <span class="badge ${isDone ? "badge-done" : "badge-pending"}">${escapeHtml(item.status)}</span>
              <div style="margin-top:4px;">
                <select data-order-status-inq="${escapeHtml(item.id)}" style="padding:3px 6px;border-radius:6px;border:1px solid #cbd5e1;font-size:0.75rem;font-weight:700;background:#f8fafc;color:#071a4b;">
                  ${["New Enquiry", "Confirmed Order", "Processing", "Ready", "Delivered", "Cancelled"].map(st => `<option value="${st}" ${(item.orderStatus || "New Enquiry") === st ? "selected" : ""}>${st}</option>`).join("")}
                </select>
              </div>
            </td>
            <td>
              <button type="button" class="action-btn btn-done" data-quick-order-inq="${escapeHtml(item.id)}" data-quick-status="Confirmed Order" style="background:#16a34a;color:#fff;">✅ स्वीकार</button>
              <button type="button" class="action-btn btn-del" data-quick-order-inq="${escapeHtml(item.id)}" data-quick-status="Cancelled" style="background:#b45309;color:#fff;">❌ अस्वीकार</button>
              <button type="button" class="action-btn btn-done" data-toggle-inq="${escapeHtml(item.id)}" data-next-status="${nextStatus}">${isDone ? "Reopen" : "Mark Done"}</button>
              <button type="button" class="action-btn btn-del" data-del-inq="${escapeHtml(item.id)}">Delete</button>
            </td>
          </tr>`;
        }).join("");
      } catch (err) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#dc2626;">Backend server से कनेक्ट नहीं हो सका।</td></tr>';
      }
    }

    function escapeHtml(str) {
      return String(str).replace(/[&<>"']/g, s => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[s]));
    }

    async function toggleStatus(id, status) {
      try {
        const res = await fetch(`/api/inquiries/${encodeURIComponent(id)}`, {
          method: "PATCH",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${getToken()}`
          },
          body: JSON.stringify({ status })
        });
        if (res.status === 401) {
          clearToken();
          showLogin("Session समाप्त हो गया है, कृपया दोबारा लॉगिन करें।");
          return;
        }
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          alert(err.error || "Status अपडेट करने में त्रुटि हुई।");
          return;
        }
        await loadInquiries();
        loadAuditLogs();
      } catch (_) {
        alert("Server से कनेक्ट नहीं हो सका।");
      }
    }

    async function deleteInquiry(id) {
      try {
        const res = await fetch(`/api/inquiries/${encodeURIComponent(id)}`, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${getToken()}` }
        });
        if (res.status === 401) {
          clearToken();
          showLogin("Session समाप्त हो गया है, कृपया दोबारा लॉगिन करें।");
          return;
        }
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          alert(err.error || "Inquiry डिलीट करने में त्रुटि हुई।");
          return;
        }
        await loadInquiries();
        loadAuditLogs();
      } catch (_) {
        alert("Server से कनेक्ट नहीं हो सका।");
      }
    }

    
    document.getElementById("inquiryTableBody")?.addEventListener("click", async (e) => {
      const qBtn = e.target.closest("[data-quick-order-inq]");
      if (!qBtn) return;
      const id = qBtn.getAttribute("data-quick-order-inq");
      const orderStatus = qBtn.getAttribute("data-quick-status");
      if (!id || !orderStatus) return;
      try {
        const res = await fetch(`/api/inquiries/${encodeURIComponent(id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
          body: JSON.stringify({ orderStatus })
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          alert(err.error || "Order status अपडेट करने में त्रुटि हुई।");
          return;
        }
        await loadInquiries();
        loadAuditLogs();
      } catch (_) {
        alert("Server से कनेक्ट नहीं हो सका।");
      }
    });

    document.getElementById("inquiryTableBody")?.addEventListener("change", async (e) => {
      const sel = e.target.closest("[data-order-status-inq]");
      if (!sel) return;
      const id = sel.getAttribute("data-order-status-inq");
      const orderStatus = sel.value;
      if (!id || !orderStatus) return;
      sel.disabled = true;
      try {
        const res = await fetch(`/api/inquiries/${encodeURIComponent(id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
          body: JSON.stringify({ orderStatus })
        });
        if (res.status === 401) { clearToken(); showLogin("Session समाप्त हो गया है, कृपया दोबारा लॉगिन करें।"); return; }
        await loadInquiries();
        loadAuditLogs();
      } catch (_) {
        alert("Order status अपडेट करने में त्रुटि हुई।");
      } finally {
        sel.disabled = false;
      }
    });

    document.getElementById("inquiryTableBody")?.addEventListener("click", async (e) => {
      const toggleBtn = e.target.closest("[data-toggle-inq]");
      if (toggleBtn) {
        const id = toggleBtn.getAttribute("data-toggle-inq");
        const nextStatus = toggleBtn.getAttribute("data-next-status");
        if (id && nextStatus) {
          toggleBtn.disabled = true;
          await toggleStatus(id, nextStatus);
        }
        return;
      }
      const delBtn = e.target.closest("[data-del-inq]");
      if (delBtn) {
        const id = delBtn.getAttribute("data-del-inq");
        if (id && confirm("क्या आप यह Inquiry डिलीट करना चाहते हैं?")) {
          delBtn.disabled = true;
          await deleteInquiry(id);
        }
      }
    });

    if (getToken()) {
      showDashboard();
    } else {
      showLogin();
    }

    async function loadAuditLogs() {
      const tbody = document.getElementById("auditLogBody");
      if (!tbody) return;
      try {
        const res = await fetch("/api/admin/audit-logs", { headers: { Authorization: `Bearer ${getToken()}` } });
        const d = await res.json();
        if (!res.ok || !d.data) return;
        tbody.innerHTML = d.data.slice(0, 25).map((l) => `
          <tr style="border-bottom:1px solid #e2e8f0;">
            <td style="padding:7px;">${escapeHtml(new Date(l.createdAt).toLocaleString("en-IN"))}</td>
            <td style="padding:7px;font-weight:700;">${escapeHtml(l.action)}</td>
            <td style="padding:7px;">${escapeHtml(l.actor)}</td>
            <td style="padding:7px;">${escapeHtml(l.ip)}</td>
          </tr>
        `).join("") || '<tr><td colspan="4" style="padding:10px;text-align:center;">No logs yet</td></tr>';
      } catch (_) {}
    }

    const ADMIN_PANELS = [
      { btnId: "toggleInquiriesBtn", secId: "adminInquiriesSection", onOpen: () => loadInquiries() },
      { btnId: "toggleComplaintsBtn", secId: "adminComplaintsSection", onOpen: () => loadAdminReportsAndComplaints() },
      { btnId: "toggleDocsBtn", secId: "adminDocsSection", onOpen: () => loadAdminReportsAndComplaints() },
      { btnId: "toggleReceiptUploadBtn", secId: "adminReceiptUploadCard", onOpen: () => loadAdminReportsAndComplaints() },
      { btnId: "toggleShopProductsBtn", secId: "adminShopProductsSection", onOpen: () => loadAdminShopProducts() },
      { btnId: "toggleNoticesBtn", secId: "adminNoticesSection", onOpen: () => loadAdminNotices() },
      { btnId: "toggleRateListBtn", secId: "adminRateListSection", onOpen: () => loadAdminRateList() },
      { btnId: "toggleCustomersBtn", secId: "adminCustomersSection", onOpen: () => loadAdminCustomers() },
      { btnId: "refreshAuditBtn", secId: "auditLogCard", onOpen: () => loadAuditLogs() }
    ];
    function openAdminPanel(targetSecId, forceOpen = false) {
      ADMIN_PANELS.forEach((p) => {
        const sec = document.getElementById(p.secId);
        const btn = document.getElementById(p.btnId);
        if (!sec) return;
        const isTarget = p.secId === targetSecId;
        const currentlyOpen = sec.style.display !== "none";
        const nextOpen = isTarget ? (forceOpen ? true : !currentlyOpen) : false;
        sec.style.display = nextOpen ? "block" : "none";
        if (btn) {
          btn.style.background = nextOpen ? "#071a4b" : "#e2e8f0";
          btn.style.color = nextOpen ? "#facc15" : "#071a4b";
        }
        if (nextOpen) { sec.scrollIntoView({ behavior: "smooth", block: "nearest" }); if (p.onOpen) p.onOpen(); }
      });
    }
    ADMIN_PANELS.forEach((p) => {
      document.getElementById(p.btnId)?.addEventListener("click", () => openAdminPanel(p.secId));
    });
    document.getElementById("clearAuditLogsBtn")?.addEventListener("click", async () => {
      if (!confirm("क्या आप वाकई पुराना Audit Log साफ़ करना चाहते हैं?")) return;
      const res = await fetch("/api/admin/audit-logs", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${getToken()}` }
      });
      if (res.ok) loadAuditLogs();
    });

    document.getElementById("resetCustPassForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const out = document.getElementById("resetCustOut");
      const phone = document.getElementById("resetCustPhone").value.trim();
      out.textContent = "प्रोसेस हो रहा है...";
      try {
        const res = await fetch("/api/admin/customer/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
          body: JSON.stringify({ phone })
        });
        const d = await res.json();
        if (res.ok) {
          out.style.color = "#15803d";
          out.textContent = `✓ ${d.phone} का अस्थायी पासवर्ड: ${d.tempPassword}`;
          loadAuditLogs();
        } else {
          out.style.color = "#dc2626";
          out.textContent = d.error || "त्रुटि हुई";
        }
      } catch (_) { out.style.color = "#dc2626"; out.textContent = "Server error"; }
    });

    document.getElementById("changeAdmPassForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const out = document.getElementById("changeAdmOut");
      const currentPassword = document.getElementById("curAdmPass").value;
      const newPassword = document.getElementById("newAdmPass").value;
      try {
        const res = await fetch("/api/admin/change-password", {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
          body: JSON.stringify({ currentPassword, newPassword })
        });
        const d = await res.json();
        out.style.color = res.ok ? "#15803d" : "#dc2626";
        out.textContent = res.ok ? `✓ ${d.message}` : (d.error || "त्रुटि हुई");
        if (res.ok) e.target.reset();
        loadAuditLogs();
      } catch (_) { out.style.color = "#dc2626"; out.textContent = "Server error"; }
    });

    document.getElementById("downloadFullBackupBtn")?.addEventListener("click", async () => {
      const out = document.getElementById("backupStatusOut");
      out.textContent = "Backup तैयार हो रहा है...";
      try {
        const res = await fetch("/api/admin/backup/download", { headers: { Authorization: `Bearer ${getToken()}` } });
        if (!res.ok) { out.style.color = "#dc2626"; out.textContent = "Backup विफल"; return; }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `suraj-infotech-report-${new Date().toISOString().slice(0, 10)}.html`;
        a.click();
        URL.revokeObjectURL(url);
        out.style.color = "#15803d";
        out.textContent = "✓ पूरा Backup डाउनलोड हो गया!";
        loadAuditLogs();
      } catch (_) { out.style.color = "#dc2626"; out.textContent = "Download error"; }
    });

async function loadAdminReportsAndComplaints() {
  try {
    
    const dr = await fetch("/api/admin/documents", { headers: { Authorization: `Bearer ${getToken()}` } });
    const dbody = document.getElementById("adminDocsTableBody");
    if (dr.ok && dbody) {
      const dd = await dr.json();
      dbody.innerHTML = (dd.data || []).map(d => {
        const maxDl = Number(d.maxAdminDownloads || 5);
        const usedDl = Number(d.adminDownloadCount || 0);
        const remDl = Math.max(0, maxDl - usedDl);
        return `
        <tr style="border-bottom:1px solid #e2e8f0;">
          <td style="padding:7px;">${escapeHtml(new Date(d.createdAt).toLocaleString("en-IN"))}</td>
          <td style="padding:7px;font-weight:700;">${escapeHtml(d.phone)}</td>
          <td style="padding:7px;">📄 ${escapeHtml(d.originalName)}<br><small style="color:#0369a1;font-weight:600;">डाउनलोड: ${usedDl}/${maxDl} (बाकी: ${remDl})</small></td>
          <td style="padding:7px;">${Math.max(1, Math.round((d.sizeBytes || 0) / 1024))} KB</td>
          <td style="padding:7px;display:flex;gap:6px;flex-wrap:wrap;"><a href="/api/documents/${encodeURIComponent(d.id)}/download" data-admin-doc-dl="${escapeHtml(d.id)}" class="action-btn btn-done" style="text-decoration:none;display:inline-block;">⬇️ Download</a><button type="button" class="action-btn" data-slip-phone="${escapeHtml(d.phone)}" style="background:#0284c7;color:#fff;">📤 Slip भेजें</button></td>
        </tr>
      `;
      }).join("") || '<tr><td colspan="5" style="padding:10px;text-align:center;">अभी कोई दस्तावेज़ अपलोड नहीं हुआ है</td></tr>';
      dbody.querySelectorAll("[data-admin-doc-dl]").forEach(a => {
        a.addEventListener("click", () => {
          setTimeout(() => { loadAdminReportsAndComplaints(); loadAuditLogs(); }, 1200);
        });
      });
      dbody.querySelectorAll("[data-slip-phone]").forEach(btn => {
        btn.addEventListener("click", () => {
          const phInput = document.getElementById("receiptPhone");
          if (phInput) phInput.value = btn.getAttribute("data-slip-phone") || "";
          openAdminPanel("adminReceiptUploadCard", true);
          document.getElementById("adminReceiptUploadCard")?.scrollIntoView({ behavior: "smooth", block: "center" });
          document.getElementById("receiptTitle")?.focus();
        });
      });
    }

    const rlistRes = await fetch("/api/admin/receipts", { headers: { Authorization: `Bearer ${getToken()}` } });
    const rbody = document.getElementById("adminReceiptsTableBody");
    if (rlistRes.ok && rbody) {
      const rdata = await rlistRes.json();
      rbody.innerHTML = (rdata.data || []).map(r => {
        const expMs = r.expiresAt ? new Date(r.expiresAt).getTime() : (new Date(r.createdAt).getTime() + 30 * 86400000);
        const remDays = Math.max(0, Math.ceil((expMs - Date.now()) / 86400000));
        return `
        <tr style="border-bottom:1px solid #e2e8f0;">
          <td style="padding:7px;">${escapeHtml(new Date(r.createdAt).toLocaleString("en-IN"))}</td>
          <td style="padding:7px;font-weight:700;">${escapeHtml(r.phone)}</td>
          <td style="padding:7px;"><strong>${escapeHtml(r.title)}</strong><br><small style="color:#64748b;">${escapeHtml(r.originalName)}</small><br><small style="color:#b45309;font-weight:600;">⏳ ${remDays} दिन बाकी (30 दिन में Auto-Delete)</small></td>
          <td style="padding:7px;">${Math.max(1, Math.round((r.sizeBytes || 0) / 1024))} KB</td>
          <td style="padding:7px;display:flex;gap:6px;flex-wrap:wrap;">
            <a href="/api/documents/${encodeURIComponent(r.id)}/download" class="action-btn btn-done" style="text-decoration:none;display:inline-block;">⬇️ Download</a>
            <button type="button" class="action-btn btn-del" data-del-receipt="${escapeHtml(r.id)}">🗑️ Delete</button>
          </td>
        </tr>
      `;
      }).join("") || '<tr><td colspan="5" style="padding:10px;text-align:center;">अभी कोई रसीद नहीं भेजी गई है</td></tr>';
      rbody.querySelectorAll("[data-del-receipt]").forEach(btn => {
        btn.addEventListener("click", async () => {
          if (!confirm("क्या आप यह रसीद डिलीट करना चाहते हैं?")) return;
          const delR = await fetch(`/api/admin/receipts/${encodeURIComponent(btn.dataset.delReceipt)}`, {
            method: "DELETE",
            headers: { Authorization: `Bearer ${getToken()}` }
          });
          if (delR.ok) { loadAdminReportsAndComplaints(); loadAuditLogs(); }
        });
      });
    }

    const rr = await fetch("/api/admin/reports", { headers: { Authorization: `Bearer ${getToken()}` } });
    if (rr.ok) {
      const rd = await rr.json();
      const el = document.getElementById("statReports");
      if (el && rd.daily && rd.monthly) el.textContent = `${rd.daily.inquiries} / ${rd.monthly.inquiries}`;
    }
    const cr = await fetch("/api/admin/complaints", { headers: { Authorization: `Bearer ${getToken()}` } });
    const tbody = document.getElementById("complaintsTableBody");
    if (cr.ok && tbody) {
      const cd = await cr.json();
      tbody.innerHTML = (cd.data || []).map(c => `
        <tr style="border-bottom:1px solid #e2e8f0;">
          <td style="padding:7px;">${escapeHtml(c.name)} (${escapeHtml(c.phone)})</td>
          <td style="padding:7px;font-weight:700;">${escapeHtml(c.subject)}</td>
          <td style="padding:7px;">${escapeHtml(c.description)}</td>
          <td style="padding:7px;">${escapeHtml(c.status)}</td>
          <td style="padding:7px;"><button type="button" class="action-btn btn-done" data-resolve-cmp="${escapeHtml(c.id)}">✓ Resolve</button></td>
        </tr>
      `).join("") || '<tr><td colspan="5" style="padding:10px;text-align:center;">कोई शिकायत नहीं</td></tr>';
      tbody.querySelectorAll("[data-resolve-cmp]").forEach(btn => {
        btn.addEventListener("click", async () => {
          await fetch(`/api/admin/complaints/${encodeURIComponent(btn.dataset.resolveCmp)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
            body: JSON.stringify({ status: "Resolved" })
          });
          loadAdminReportsAndComplaints();
          loadAuditLogs();
        });
      });
    }
  } catch (_) {}
}

document.getElementById("downloadEncBackupBtn")?.addEventListener("click", async () => {
  const out = document.getElementById("backupStatusOut");
  const res = await fetch("/api/admin/backup/encrypted", { headers: { Authorization: `Bearer ${getToken()}` } });
  if (!res.ok) { out.style.color = "#dc2626"; out.textContent = "Encrypted Backup विफल"; return; }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `suraj-encrypted-backup-${new Date().toISOString().slice(0,10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  out.style.color = "#15803d";
  out.textContent = "✓ AES-256 Encrypted Backup डाउनलोड हो गया!";
  loadAuditLogs();
});

document.getElementById("restoreEncBtn")?.addEventListener("click", () => {
  document.getElementById("restoreEncInput")?.click();
});
document.getElementById("restoreEncInput")?.addEventListener("change", async (e) => {
  const out = document.getElementById("backupStatusOut");
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) {
    out.style.color = "#dc2626";
    out.textContent = "Backup फ़ाइल 25 MB से छोटी होनी चाहिए।";
    return;
  }
  try {
    const txt = await file.text();
    const res = await fetch("/api/admin/backup/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
      body: txt
    });
    const d = await res.json();
    out.style.color = res.ok ? "#15803d" : "#dc2626";
    out.textContent = res.ok ? `✓ ${d.message}` : (d.error || "Restore विफल");
    if (res.ok) { loadInquiries(); loadAdminReportsAndComplaints(); loadAuditLogs(); }
  } catch (_) {
    out.style.color = "#dc2626";
    out.textContent = "Backup Restore में Server error हुआ।";
  }
});

document.getElementById("setup2faBtn")?.addEventListener("click", async () => {
  const out = document.getElementById("backupStatusOut");
  const res = await fetch("/api/admin/2fa/setup", { headers: { Authorization: `Bearer ${getToken()}` } });
  const d = await res.json();
  if (res.ok) {
    out.style.color = "#071a4b";
    out.textContent = `2FA Secret (Google Authenticator में जोड़ें और .env में ADMIN_TOTP_SECRET= लिखें): ${d.secret}`;
  } else {
    out.style.color = "#dc2626";
    out.textContent = d.error || "2FA त्रुटि";
  }
});

document.getElementById("rotateVaultKeyBtn")?.addEventListener("click", async () => {
  const out = document.getElementById("backupStatusOut");
  if (!confirm("क्या आप वाकई सभी Vault दस्तावेज़ों को नई Encryption Key से री-एन्क्रिप्ट करना चाहते हैं? (.env में ENCRYPTION_SECRET_PREVIOUS सेट होना ज़रूरी है)")) return;
  out.style.color = "#071a4b";
  out.textContent = "Vault Key Rotation चल रहा है...";
  try {
    const res = await fetch("/api/admin/vault/rotate-key", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` }
    });
    const d = await res.json();
    out.style.color = res.ok ? "#15803d" : "#dc2626";
    out.textContent = res.ok ? `✓ ${d.message}` : (d.error || "Key Rotation विफल");
    if (res.ok) loadAuditLogs();
  } catch (_) {
    out.style.color = "#dc2626";
    out.textContent = "Key Rotation में Server error हुआ।";
  }
});

document.getElementById("adminReceiptForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("receiptUploadMsg");
  const phone = document.getElementById("receiptPhone").value.trim();
  const title = document.getElementById("receiptTitle").value.trim();
  const file = document.getElementById("receiptFile").files[0];
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    msg.style.color = "#dc2626";
    msg.textContent = "फ़ाइल 2 MB से छोटी होनी चाहिए।";
    return;
  }
  msg.style.color = "#071a4b";
  msg.textContent = "रसीद एन्क्रिप्ट होकर भेजी जा रही है...";
  const reader = new FileReader();
  reader.onload = async () => {
    try {
      const res = await fetch("/api/admin/receipts", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
        body: JSON.stringify({ phone, title, filename: file.name, base64Data: reader.result })
      });
      const d = await res.json();
      if (res.ok) {
        msg.style.color = "#15803d";
        msg.textContent = `✓ रसीद सफलतापूर्वक ${phone} को भेज दी गई!`;
        e.target.reset();
        loadAdminReportsAndComplaints();
        loadAuditLogs();
      } else {
        msg.style.color = "#dc2626";
        msg.textContent = d.error || "रसीद भेजने में त्रुटि हुई।";
      }
    } catch (_) {
      msg.style.color = "#dc2626";
      msg.textContent = "Server error";
    }
  };
  reader.readAsDataURL(file);
});

async function loadAdminCustomers() {
  const tbody = document.getElementById("adminCustomersTableBody");
  if (!tbody) return;
  const q = (document.getElementById("adminCustSearchInput")?.value || "").trim();
  try {
    const res = await fetch(`/api/admin/customers?q=${encodeURIComponent(q)}&limit=50`, {
      headers: { Authorization: `Bearer ${getToken()}` }
    });
    if (res.status === 401) { clearToken(); showLogin("Session समाप्त हो गया है।"); return; }
    const d = await res.json();
    const list = d.data || [];
    tbody.innerHTML = list.map(c => `
      <tr style="border-bottom:1px solid #e2e8f0;">
        <td style="padding:7px;font-weight:700;">${escapeHtml(c.name)}</td>
        <td style="padding:7px;"><a href="tel:${escapeHtml(c.phone)}">${escapeHtml(c.phone)}</a></td>
        <td style="padding:7px;">${escapeHtml(String(c.inquiryCount || 0))}</td>
        <td style="padding:7px;">${escapeHtml(String(c.docCount || 0))}</td>
        <td style="padding:7px;">${escapeHtml(new Date(c.createdAt).toLocaleString("en-IN"))}</td>
      </tr>
    `).join("") || '<tr><td colspan="5" style="padding:10px;text-align:center;">कोई ग्राहक नहीं मिला</td></tr>';
  } catch (_) {
    tbody.innerHTML = '<tr><td colspan="5" style="padding:10px;text-align:center;color:#dc2626;">लोड करने में त्रुटि</td></tr>';
  }
}
document.getElementById("adminCustSearchBtn")?.addEventListener("click", loadAdminCustomers);
document.getElementById("adminCustSearchInput")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") { e.preventDefault(); loadAdminCustomers(); }
});

// ==================== ADMIN SHOP PRODUCT PHOTO UPLOAD / REPLACE ====================
(function initShopProdSlots() {
  const sel = document.getElementById("shopProdSlot");
  if (!sel) return;
  for (let i = 0; i < 24; i++) {
    const opt = document.createElement("option");
    opt.value = String(i);
    opt.textContent = `🔄 मौजूदा कार्ड #${i + 1} की फोटो बदलें`;
    sel.appendChild(opt);
  }
})();

async function loadAdminShopProducts() {
  const tbody = document.getElementById("adminShopProductsBody");
  if (!tbody) return;
  try {
    const res = await fetch("/api/shop-products");
    const d = await res.json();
    const list = d.data || [];
    tbody.innerHTML = list.map((p) => `
      <tr style="border-bottom:1px solid #e2e8f0;">
        <td style="padding:7px;"><img src="/${escapeHtml(p.img)}" alt="${escapeHtml(p.name)}" style="width:48px;height:48px;object-fit:cover;border-radius:8px;border:1px solid #cbd5e1;" /></td>
        <td style="padding:7px;">${p.category === "accCatalogGrid" ? "📱 Mobile Accessories" : "💌 Wedding Cards"}</td>
        <td style="padding:7px;">${typeof p.replaceIndex === "number" ? `कार्ड #${p.replaceIndex + 1} बदला गया` : "➕ नया प्रोडक्ट"}</td>
        <td style="padding:7px;font-weight:700;">${escapeHtml(p.name)}</td>
        <td style="padding:7px;"><button type="button" class="action-btn btn-del" data-del-shop-prod="${escapeHtml(p.id)}">Delete / Reset</button></td>
      </tr>
    `).join("") || '<tr><td colspan="5" style="padding:10px;text-align:center;">अभी कोई रियल प्रोडक्ट फोटो अपलोड नहीं हुई है।</td></tr>';
  } catch (_) {
    tbody.innerHTML = '<tr><td colspan="5" style="padding:10px;text-align:center;color:#dc2626;">लोड करने में त्रुटि</td></tr>';
  }
}

document.getElementById("adminShopProductsBody")?.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-del-shop-prod]");
  if (!btn) return;
  if (!confirm("क्या आप इस अपलोड की गई प्रोडक्ट फोटो को हटाना चाहते हैं?")) return;
  const id = btn.getAttribute("data-del-shop-prod");
  const res = await fetch(`/api/admin/shop-products/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${getToken()}` }
  });
  if (res.ok) { loadAdminShopProducts(); loadAuditLogs(); }
});

document.getElementById("adminShopProductForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("shopProdMsg");
  const category = document.getElementById("shopProdCat").value;
  const replaceIndex = document.getElementById("shopProdSlot").value;
  const name = document.getElementById("shopProdName").value.trim();
  const file = document.getElementById("shopProdFile").files[0];
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    msg.style.color = "#dc2626";
    msg.textContent = "फोटो 2 MB से छोटी होनी चाहिए।";
    return;
  }
  msg.style.color = "#071a4b";
  msg.textContent = "फोटो अपलोड हो रही है...";
  const reader = new FileReader();
  reader.onload = async () => {
    try {
      const res = await fetch("/api/admin/shop-products", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
        body: JSON.stringify({ category, replaceIndex, name, filename: file.name, base64Data: reader.result })
      });
      const d = await res.json();
      if (res.ok) {
        msg.style.color = "#15803d";
        msg.textContent = "✓ प्रोडक्ट फोटो सफलतापूर्वक वेबसाइट पर लग गई है!";
        e.target.reset();
        loadAdminShopProducts();
        loadAuditLogs();
      } else {
        msg.style.color = "#dc2626";
        msg.textContent = d.error || "अपलोड में त्रुटि हुई।";
      }
    } catch (_) {
      msg.style.color = "#dc2626";
      msg.textContent = "Server error";
    }
  };
  reader.readAsDataURL(file);
});


    // ==================== ADMIN RATE LIST EDITOR ====================
    let adminRateItemsCache = [];
    let adminRateCatsCache = [];

    function setAdminRateMsg(msg, isErr = false) {
      const el = document.getElementById("adminRateMsg");
      if (!el) return;
      el.style.color = isErr ? "#dc2626" : "#15803d";
      el.textContent = msg;
    }

    async function loadAdminRateList() {
      const tbody = document.getElementById("adminRateTableBody");
      if (!tbody) return;
      try {
        const res = await fetch("/api/rates");
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Rate list लोड नहीं हो सकी।");
        adminRateItemsCache = data.items || [];
        adminRateCatsCache = data.categories || [];

        const catFilter = document.getElementById("adminRateCategoryFilter");
        const newCatSel = document.getElementById("newRateCategorySelect");
        if (catFilter) {
          const prev = catFilter.value || "all";
          catFilter.innerHTML = "";
          const optAll = document.createElement("option");
          optAll.value = "all";
          optAll.textContent = "सभी 10 श्रेणियाँ";
          catFilter.appendChild(optAll);
          adminRateCatsCache.forEach((c) => {
            const o = document.createElement("option");
            o.value = String(c.categoryId);
            o.textContent = c.categoryTitle;
            catFilter.appendChild(o);
          });
          catFilter.value = prev;
        }
        if (newCatSel) {
          newCatSel.innerHTML = "";
          adminRateCatsCache.forEach((c) => {
            const o = document.createElement("option");
            o.value = String(c.categoryId);
            o.textContent = c.categoryTitle;
            newCatSel.appendChild(o);
          });
        }
        renderAdminRateRows();
      } catch (err) {
        tbody.innerHTML = "";
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.style.cssText = "padding:12px;color:#dc2626;text-align:center;";
        td.textContent = err.message || "Error loading rates";
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
    }

    function renderAdminRateRows() {
      const tbody = document.getElementById("adminRateTableBody");
      if (!tbody) return;
      const catVal = document.getElementById("adminRateCategoryFilter")?.value || "all";
      const q = (document.getElementById("adminRateSearchInput")?.value || "").trim().toLowerCase();

      const filtered = adminRateItemsCache.filter((item) => {
        if (catVal !== "all" && String(item.categoryId) !== catVal) return false;
        if (q && !item.serviceName.toLowerCase().includes(q) && !item.priceText.toLowerCase().includes(q) && !item.categoryTitle.toLowerCase().includes(q)) return false;
        return true;
      });

      tbody.innerHTML = "";
      if (filtered.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.style.cssText = "padding:14px;text-align:center;color:#64748b;";
        td.textContent = "कोई सेवा नहीं मिली।";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      filtered.forEach((item) => {
        const tr = document.createElement("tr");
        tr.style.borderBottom = "1px solid #e2e8f0";

        const tdCat = document.createElement("td");
        tdCat.style.cssText = "padding:8px 10px;color:#475569;font-size:0.78rem;max-width:180px;";
        tdCat.textContent = item.categoryTitle;

        const tdName = document.createElement("td");
        tdName.style.padding = "8px 10px";
        const nameInp = document.createElement("input");
        nameInp.type = "text";
        nameInp.value = item.serviceName;
        nameInp.style.cssText = "width:100%;min-width:160px;padding:6px 8px;border:1px solid #cbd5e1;border-radius:6px;font-weight:600;";
        tdName.appendChild(nameInp);

        const tdPrice = document.createElement("td");
        tdPrice.style.padding = "8px 10px";
        const priceInp = document.createElement("input");
        priceInp.type = "text";
        priceInp.value = item.priceText;
        priceInp.style.cssText = "width:120px;padding:6px 8px;border:1px solid #cbd5e1;border-radius:6px;font-weight:800;color:#071a4b;";
        tdPrice.appendChild(priceInp);

        const tdAct = document.createElement("td");
        tdAct.style.cssText = "padding:8px 10px;text-align:right;white-space:nowrap;";

        const saveBtn = document.createElement("button");
        saveBtn.type = "button";
        saveBtn.className = "action-btn btn-done";
        saveBtn.style.cssText = "padding:6px 10px;margin-right:6px;";
        saveBtn.textContent = "✏️ Save";
        saveBtn.addEventListener("click", async () => {
          saveBtn.disabled = true;
          try {
            const res = await fetch(`/api/admin/rates/${encodeURIComponent(item.id)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
              body: JSON.stringify({
                serviceName: nameInp.value.trim(),
                priceText: priceInp.value.trim()
              })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || "Update विफल");
            item.serviceName = data.data.serviceName;
            item.priceText = data.data.priceText;
            setAdminRateMsg(`✅ "${item.serviceName}" का नया रेट (${item.priceText}) सेव हो गया!`);
          } catch (err) {
            setAdminRateMsg(err.message || "Update error", true);
          } finally {
            saveBtn.disabled = false;
          }
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "action-btn btn-del";
        delBtn.style.padding = "6px 10px;";
        delBtn.textContent = "🗑️";
        delBtn.title = "Delete Rate Item";
        delBtn.addEventListener("click", async () => {
          if (!confirm(`क्या आप "${item.serviceName}" को रेट लिस्ट से हटाना चाहते हैं?`)) return;
          try {
            const res = await fetch(`/api/admin/rates/${encodeURIComponent(item.id)}`, {
              method: "DELETE",
              headers: { Authorization: `Bearer ${getToken()}` }
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || "Delete विफल");
            setAdminRateMsg(`🗑️ "${item.serviceName}" हटाया गया।`);
            loadAdminRateList();
          } catch (err) {
            setAdminRateMsg(err.message || "Delete error", true);
          }
        });

        tdAct.appendChild(saveBtn);
        tdAct.appendChild(delBtn);
        tr.appendChild(tdCat);
        tr.appendChild(tdName);
        tr.appendChild(tdPrice);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
    }

    document.getElementById("adminRateCategoryFilter")?.addEventListener("change", renderAdminRateRows);
    document.getElementById("adminRateSearchInput")?.addEventListener("input", renderAdminRateRows);

    document.getElementById("addRateForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const catSel = document.getElementById("newRateCategorySelect");
      const catId = Number(catSel?.value || 1);
      const catTitle = catSel?.options[catSel.selectedIndex]?.textContent || "";
      const serviceName = document.getElementById("newRateServiceName")?.value.trim() || "";
      const priceText = document.getElementById("newRatePriceText")?.value.trim() || "";
      if (!serviceName || !priceText) return;
      try {
        const res = await fetch("/api/admin/rates", {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
          body: JSON.stringify({ categoryId: catId, categoryTitle: catTitle, serviceName, priceText })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "जोड़ने में त्रुटि");
        document.getElementById("newRateServiceName").value = "";
        document.getElementById("newRatePriceText").value = "";
        setAdminRateMsg(`✅ "${data.data.serviceName}" (${data.data.priceText}) रेट लिस्ट में जुड़ गया!`);
        loadAdminRateList();
      } catch (err) {
        setAdminRateMsg(err.message || "Error adding rate", true);
      }
    });


async function loadAdminNotices() {
  const tbody = document.getElementById("adminNoticesBody");
  if (!tbody) return;
  try {
    const res = await fetch("/api/notices");
    const d = await res.json();
    const list = Array.isArray(d.data) ? d.data : [];
    tbody.innerHTML = list.map((n) => `
      <tr style="border-bottom:1px solid #e2e8f0;">
        <td style="padding:7px;">${n.img ? `<img src="/${escapeHtml(n.img)}" alt="${escapeHtml(n.title)}" style="width:48px;height:48px;object-fit:cover;border-radius:8px;border:1px solid #cbd5e1;" />` : '<span style="color:#64748b;font-size:0.78rem;">केवल टेक्स्ट</span>'}</td>
        <td style="padding:7px;font-weight:700;">${escapeHtml(n.title)}</td>
        <td style="padding:7px;">${escapeHtml(n.lastDate || "-")}</td>
        <td style="padding:7px;max-width:260px;white-space:pre-line;">${escapeHtml(n.documentsRequired || n.description || "-")}</td>
        <td style="padding:7px;"><button type="button" class="action-btn btn-del" data-del-notice="${escapeHtml(n.id)}">Delete</button></td>
      </tr>
    `).join("") || '<tr><td colspan="5" style="padding:10px;text-align:center;">अभी कोई नोटिस अपलोड नहीं हुआ है।</td></tr>';
  } catch (_) {
    tbody.innerHTML = '<tr><td colspan="5" style="padding:10px;text-align:center;color:#dc2626;">लोड करने में त्रुटि</td></tr>';
  }
}

document.getElementById("adminNoticesBody")?.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-del-notice]");
  if (!btn) return;
  if (!confirm("क्या आप इस नोटिस को Notice Board से हटाना चाहते हैं?")) return;
  const id = btn.getAttribute("data-del-notice");
  const res = await fetch(`/api/admin/notices/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${getToken()}` }
  });
  if (res.ok) { loadAdminNotices(); loadAuditLogs(); }
});

document.getElementById("adminNoticeForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("noticeMsg");
  const title = document.getElementById("noticeTitle").value.trim();
  const lastDate = document.getElementById("noticeLastDate").value.trim();
  const documentsRequired = document.getElementById("noticeDocs").value.trim();
  const description = document.getElementById("noticeDesc").value.trim();
  const file = document.getElementById("noticeFile").files[0] || null;
  if (file && file.size > 2 * 1024 * 1024) {
    msg.style.color = "#dc2626";
    msg.textContent = "इमेज 2 MB से छोटी होनी चाहिए।";
    setTimeout(() => { msg.textContent = ""; }, 4000);
    return;
  }
  const sendNotice = async (filename, base64Data) => {
    try {
      const res = await fetch("/api/admin/notices", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
        body: JSON.stringify({ title, lastDate, documentsRequired, description, filename, base64Data })
      });
      const d = await res.json();
      if (res.ok) {
        msg.style.color = "#15803d";
        msg.textContent = "✓ नोटिस सफलतापूर्वक Notice Board पर प्रकाशित हो गया!";
        e.target.reset();
        loadAdminNotices();
        loadAuditLogs();
      } else {
        msg.style.color = "#dc2626";
        msg.textContent = d.error || "अपलोड में त्रुटि हुई।";
      }
    } catch (_) {
      msg.style.color = "#dc2626";
      msg.textContent = "Server error";
    }
    setTimeout(() => { msg.textContent = ""; }, 4000);
  };
  msg.style.color = "#071a4b";
  msg.textContent = "नोटिस अपलोड हो रहा है...";
  if (file) {
    const reader = new FileReader();
    reader.onload = () => sendNotice(file.name, reader.result);
    reader.readAsDataURL(file);
  } else {
    await sendNotice("", "");
  }
});
