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

const CUST_TOKEN_KEY = "suraj_customer_token";
    const loginCircle = document.getElementById("loginCircle");
    const custFormWrap = document.getElementById("custFormWrap");
    const custSuccessMsg = document.getElementById("custSuccessMsg");
    const tabLogin = document.getElementById("tabLogin");
    const tabRegister = document.getElementById("tabRegister");
    const loginForm = document.getElementById("custLoginForm");
    const regForm = document.getElementById("custRegisterForm");
    const custAlert = document.getElementById("custAlert");
    const custAuthSection = document.getElementById("custAuthSection");
    const custDashSection = document.getElementById("custDashSection");
    const custLogoutBtn = document.getElementById("custLogoutBtn");

    let custCapId = "";
    async function loadCustCaptcha() {
      try {
        const r = await fetch("/api/captcha");
        const d = await r.json();
        custCapId = d.id;
        document.getElementById("custCaptchaQ").textContent = d.question;
        document.getElementById("regCaptchaQ").textContent = d.question;
        document.getElementById("custCaptchaAnswer").value = "";
        document.getElementById("regCaptchaAnswer").value = "";
      } catch (_) {}
    }
    loadCustCaptcha();

    
function getTok() { return getToken(); }
function autoHideAlert(el, ms = 4000) {
  if (!el) return;
  if (el._hideTimer) clearTimeout(el._hideTimer);
  el._hideTimer = setTimeout(() => {
    el.textContent = "";
    el.className = "alert";
    el.style.display = "none";
  }, ms);
}
function showInlineStatus(el, msg, isOk, wrap = null, ms = 4000) {
  if (el) {
    el.textContent = msg;
    el.className = "alert " + (isOk ? "ok" : "err");
    el.style.display = "block";
    el.style.color = isOk ? "#166534" : "#b91c1c";
    autoHideAlert(el, ms);
  }
  const rowEl = wrap ? wrap.querySelector("[data-row-msg]") : null;
  if (rowEl) {
    rowEl.textContent = msg;
    rowEl.style.color = isOk ? "#15803d" : "#b91c1c";
    if (rowEl._hideTimer) clearTimeout(rowEl._hideTimer);
    rowEl._hideTimer = setTimeout(() => { rowEl.textContent = ""; }, ms);
  }
}
function showAlert(msg, kind) {
  if (!custAlert) return;
  custAlert.textContent = msg;
  custAlert.className = "alert " + (kind === "ok" ? "ok" : "err");
  custAlert.style.display = "block";
  autoHideAlert(custAlert, 4000);
}

function getToken() { try { return sessionStorage.getItem(CUST_TOKEN_KEY) || ""; } catch (_) { return ""; } }
function authHeaders(extra = {}) {
  const t = getToken();
  return t ? { ...extra, Authorization: `Bearer ${t}` } : extra;
}
    function setToken(t) { try { sessionStorage.setItem(CUST_TOKEN_KEY, t); } catch (_) {} }
    function clearToken() { try { sessionStorage.removeItem(CUST_TOKEN_KEY); } catch (_) {} }

    const custForgotBox = document.getElementById("custForgotBox");
    const forgotPassLink = document.getElementById("forgotPassLink");
    const backToLoginBtn = document.getElementById("backToLoginBtn");
    const forgotWaBtn = document.getElementById("forgotWaBtn");

    tabLogin.addEventListener("click", () => {
      tabLogin.classList.add("active"); tabRegister.classList.remove("active");
      loginForm.style.display = "block"; regForm.style.display = "none"; custForgotBox.style.display = "none";
      loginCircle.classList.remove("register-mode");
      custAlert.className = "alert"; custAlert.style.background = ""; custAlert.style.color = "";
    });
    tabRegister.addEventListener("click", () => {
      tabRegister.classList.add("active"); tabLogin.classList.remove("active");
      regForm.style.display = "block"; loginForm.style.display = "none"; custForgotBox.style.display = "none";
      loginCircle.classList.add("register-mode");
      custAlert.className = "alert"; custAlert.style.background = ""; custAlert.style.color = "";
    });
    forgotPassLink.addEventListener("click", () => {
      loginForm.style.display = "none"; regForm.style.display = "none"; custForgotBox.style.display = "block";
      custAlert.className = "alert"; custAlert.style.background = ""; custAlert.style.color = "";
    });
    backToLoginBtn.addEventListener("click", () => {
      custForgotBox.style.display = "none"; loginForm.style.display = "block";
    });
    forgotWaBtn.addEventListener("click", () => {
      const ph = (document.getElementById("forgotPhone").value || "").trim();
      const msg = encodeURIComponent(`नमस्ते Suraj Infotech, मुझे अपने Customer Account (${ph || "मोबाइल नंबर"}) का Password Reset कराना है।`);
      const url = `https://wa.me/917868829867?text=${msg}`;
      const w = window.open(url, "_blank", "noopener,noreferrer");
      if (!w) window.location.href = url;
    });

    function showSuccessThenLoad() {
      custFormWrap.style.display = "none";
      custSuccessMsg.style.display = "flex";
      setTimeout(() => {
        custSuccessMsg.style.display = "none";
        custFormWrap.style.display = "flex";
        loadMyInquiries();
      }, 900);
    }

    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      custAlert.className = "alert"; custAlert.style.background = ""; custAlert.style.color = "";
      const btn = document.getElementById("custLoginBtn");
      btn.disabled = true;
      try {
        const res = await fetch("/api/customer/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            phone: document.getElementById("loginPhone").value.trim(),
            password: document.getElementById("loginPass").value,
            captchaId: custCapId,
            captchaAnswer: document.getElementById("custCaptchaAnswer").value
          })
        });
        const data = await res.json();
        if (!res.ok) {
          loadCustCaptcha();
          custAlert.textContent = data.error || "Login विफल रहा।";
          custAlert.className = "alert error";
          if (!data.locked) btn.disabled = false;
          return;
        }
        setToken(data.token);
        btn.disabled = false;
        showSuccessThenLoad();
      } catch (_) {
        custAlert.textContent = "Backend server चालू नहीं है।";
        custAlert.className = "alert error";
        btn.disabled = false;
      }
    });

    regForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      custAlert.className = "alert"; custAlert.style.background = ""; custAlert.style.color = "";
      try {
        const res = await fetch("/api/customer/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: document.getElementById("regName").value.trim(),
            phone: document.getElementById("regPhone").value.trim(),
            password: document.getElementById("regPass").value,
            captchaId: custCapId,
            captchaAnswer: document.getElementById("regCaptchaAnswer").value,
            consent: document.getElementById("regConsent").checked
          })
        });
        const data = await res.json();
        if (!res.ok) {
          loadCustCaptcha();
          custAlert.textContent = data.error || "Account नहीं बन सका।";
          custAlert.className = "alert error";
          return;
        }
        const createdPhone = document.getElementById("regPhone").value.trim();
        regForm.reset();
        tabLogin.click();
        document.getElementById("loginPhone").value = createdPhone;
        document.getElementById("loginPass").value = "";
        loadCustCaptcha();
        custAlert.style.background = "#dcfce7";
        custAlert.style.color = "#166534";
        custAlert.textContent = "✓ Account बन गया! अब अपने मोबाइल नंबर व पासवर्ड से Login करें।";
        custAlert.className = "alert ok";
        if (window.__custAlertTimer) clearTimeout(window.__custAlertTimer);
        window.__custAlertTimer = setTimeout(() => {
          custAlert.className = "alert";
          custAlert.style.background = "";
          custAlert.style.color = "";
          custAlert.textContent = "";
        }, 4000);
      } catch (_) {
        custAlert.textContent = "Backend server चालू नहीं है।";
        custAlert.className = "alert error";
      }
    });

    custLogoutBtn.addEventListener("click", async () => {
      await fetch("/api/customer/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: authHeaders()
      }).catch(() => {});
      clearToken();
      window.location.href = "index.html";
    });

    async function loadMyInquiries() {
      try {
        const res = await fetch("/api/customer/inquiries", {
          credentials: "same-origin",
          headers: authHeaders()
        });
        if (res.status === 401 || !res.ok) { clearToken(); return; }
        custAuthSection.style.display = "none";
        custDashSection.style.display = "flex";
        custLogoutBtn.style.display = "inline-block";
        loadCustomerExtras();
        try {
          const params = new URLSearchParams(window.location.search);
          const enqTopic = params.get("enquiry");
          const srvInput = document.getElementById("custEnqService");
          const enqForm = document.getElementById("custQuickEnqForm");
          if (enqTopic && srvInput) {
            srvInput.value = enqTopic;
            enqForm?.scrollIntoView({ behavior: "smooth", block: "center" });
            document.getElementById("custEnqMsg")?.focus();
            window.history.replaceState({}, "", "customer.html#custQuickEnqForm");
          } else if (window.location.hash === "#custQuickEnqForm" && enqForm) {
            enqForm.scrollIntoView({ behavior: "smooth", block: "center" });
            srvInput?.focus();
          }
        } catch (_) {}
      } catch (_) {}
    }

    loadMyInquiries();

// ==================== OTP FORGOT/RESET, CHANGE PASS, COMPLAINTS, ENCRYPTED DOCS ====================
let forgotCapId = "";
async function loadForgotCap() {
  try {
    const r = await fetch("/api/captcha");
    const d = await r.json();
    forgotCapId = d.id;
    const qEl = document.getElementById("forgotCaptchaQ");
    if (qEl) qEl.textContent = d.question;
  } catch (_) {}
}
document.getElementById("forgotPassLink")?.addEventListener("click", loadForgotCap);
["loginPass", "custCaptchaAnswer"].forEach((id) => {
  document.getElementById(id)?.addEventListener("input", () => {
    if (custAlert && custAlert.style.background === "rgb(220, 252, 231)") {
      custAlert.className = "alert";
      custAlert.style.background = "";
      custAlert.style.color = "";
      custAlert.textContent = "";
    }
  });
});

let custOtpTimerInterval = null;
function startCustOtpTimer(seconds) {
  if (custOtpTimerInterval) clearInterval(custOtpTimerInterval);
  const tEl = document.getElementById("custOtpTimerText");
  const sendBtn = document.getElementById("sendOtpBtn");
  let rem = seconds;
  let resendRem = 60;
  const render = () => {
    if (tEl) {
      if (rem > 0) {
        const m = String(Math.floor(rem / 60)).padStart(2, "0");
        const s = String(rem % 60).padStart(2, "0");
        tEl.style.color = rem <= 60 ? "#dc2626" : "#b45309";
        tEl.textContent = `⏳ OTP ${m}:${s} तक मान्य है`;
      } else {
        tEl.style.color = "#dc2626";
        tEl.textContent = "⚠️ OTP की समय-सीमा (5 मिनट) समाप्त हो गई — कृपया नया OTP मँगाएँ।";
      }
    }
    if (sendBtn) {
      if (resendRem > 0) {
        sendBtn.disabled = true;
        sendBtn.textContent = `पुनः OTP भेजें (${resendRem}s)`;
      } else {
        sendBtn.disabled = false;
        sendBtn.textContent = "📲 OTP भेजें";
      }
    }
  };
  render();
  custOtpTimerInterval = setInterval(() => {
    if (rem > 0) rem--;
    if (resendRem > 0) resendRem--;
    render();
    if (rem <= 0 && resendRem <= 0) clearInterval(custOtpTimerInterval);
  }, 1000);
}

document.getElementById("sendOtpBtn")?.addEventListener("click", async () => {
  const phone = document.getElementById("forgotPhone").value.trim();
  const ans = document.getElementById("forgotCaptchaAns").value.trim();
  try {
    const res = await fetch("/api/customer/forgot-otp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, captchaId: forgotCapId, captchaAnswer: ans })
    });
    const d = await res.json();
    if (res.ok) {
      showAlert(d.message, "ok");
      document.getElementById("otpVerifyBox").style.display = "block";
      startCustOtpTimer(300);
    } else {
      showAlert(d.error || "OTP त्रुटि", "err");
      loadForgotCap();
    }
  } catch (_) { showAlert("Server error", "err"); }
});

document.getElementById("resetPassOtpBtn")?.addEventListener("click", async () => {
  const phone = document.getElementById("forgotPhone").value.trim();
  const otp = document.getElementById("otpCodeInput").value.trim();
  const newPassword = document.getElementById("otpNewPass").value;
  try {
    const res = await fetch("/api/customer/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, otp, newPassword })
    });
    const d = await res.json();
    if (res.ok) {
      if (custOtpTimerInterval) clearInterval(custOtpTimerInterval);
      document.getElementById("otpCodeInput").value = "";
      document.getElementById("otpNewPass").value = "";
      showAlert(d.message, "ok");
      document.getElementById("backToLoginBtn")?.click();
    } else {
      showAlert(d.error || "रीसेट विफल", "err");
    }
  } catch (_) { showAlert("Server error", "err"); }
});

async function loadCustomerExtras() {
  try {
    const pr = await fetch("/api/customer/profile", { credentials: "same-origin", headers: authHeaders() });
    if (pr.ok) {
      const pd = await pr.json();
      const line = document.getElementById("dashProfileLine");
      if (line && pd.customer) line.textContent = `नमस्ते ${pd.customer.name} (${pd.customer.phone}) — आपका पोर्टल सक्रिय है।`;
    }
    
    const ir = await fetch("/api/customer/inquiries", { credentials: "same-origin", headers: authHeaders() });
    if (ir.ok) {
      const idata = await ir.json();
      const iel = document.getElementById("custInqList");
      if (iel) iel.innerHTML = (idata.data || []).slice(0, 10).map(i => {
        const os = i.orderStatus || (i.status === "Completed" ? "Delivered" : "New Enquiry");
        const osColor = os === "Delivered" ? "#15803d" : (os === "Cancelled" ? "#dc2626" : "#0284c7");
        const meta = [`Order ID: <strong>${escapeHtml(i.id)}</strong>`];
        if (i.productId) meta.push(`ID: ${escapeHtml(i.productId)}`);
        if (i.quantity) meta.push(`Qty: ${escapeHtml(String(i.quantity))}`);
        if (i.expectedPrice) meta.push(`Price: ${escapeHtml(i.expectedPrice)}`);
        return `<div style="padding:8px 0;border-bottom:1px solid #e2e8f0;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>${escapeHtml(i.service)}</strong>
            <span style="background:#f1f5f9;color:${osColor};padding:2px 8px;border-radius:999px;font-size:0.75rem;font-weight:800;">${escapeHtml(os)}</span>
          </div>
          ${meta.length ? `<div style="font-size:0.78rem;color:#334155;margin-top:2px;">${meta.join(" • ")}</div>` : ""}
          <small style="color:#64748b;">${escapeHtml(new Date(i.createdAt).toLocaleString("en-IN"))} • Status: <strong style="color:${i.status === "Completed" ? "#15803d" : "#b45309"};">${escapeHtml(i.status)}</strong></small>
        </div>`;
      }).join("") || "अभी कोई Inquiry नहीं भेजी गई है।";
    }

    const cr = await fetch("/api/customer/complaints", { credentials: "same-origin", headers: authHeaders() });
    if (cr.ok) {
      const cd = await cr.json();
      const el = document.getElementById("custCmpList");
      if (el) el.innerHTML = (cd.data || []).slice(0, 5).map(c => `<div style="padding:6px 0;border-bottom:1px solid #e2e8f0;"><strong>${escapeHtml(c.subject)}</strong> — <span style="color:#0284c7;">${escapeHtml(c.status)}</span></div>`).join("") || "कोई शिकायत नहीं";
    }
    const dr = await fetch("/api/customer/documents", { credentials: "same-origin", headers: authHeaders() });
    if (dr.ok) {
      const dd = await dr.json();
      const el = document.getElementById("custDocList");
      if (el) el.innerHTML = (dd.data || []).map(d => {
        const maxDl = Number(d.maxAdminDownloads || 5);
        const usedDl = Number(d.adminDownloadCount || 0);
        const remDl = Math.max(0, maxDl - usedDl);
        return `<div data-dl-wrap="${escapeHtml(d.id)}" style="padding:8px 0;border-bottom:1px solid #e2e8f0;display:flex;flex-direction:column;gap:6px;position:relative;z-index:1;"><div style="display:flex;justify-content:space-between;align-items:center;gap:6px;"><div><span>📄 ${escapeHtml(d.originalName)}</span><br><small style="color:#0369a1;font-weight:600;">Admin डाउनलोड: ${remDl}/${maxDl} बाकी (5 बार डाउनलोड के बाद स्वतः डिलीट)</small></div><button type="button" data-del-doc="${escapeHtml(d.id)}" style="position:relative;z-index:2;pointer-events:auto;background:#fee2e2;border:1px solid #fca5a5;border-radius:6px;padding:3px 9px;color:#b91c1c;font-size:0.75rem;font-weight:700;cursor:pointer;">Delete</button></div><div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;"><input type="password" data-dl-pass placeholder="पासवर्ड *" autocomplete="current-password" style="position:relative;z-index:2;padding:5px 9px;border:1px solid #cbd5e1;border-radius:6px;font-size:0.78rem;width:138px;background:#fff;" /><button type="button" data-secure-dl="${escapeHtml(d.id)}" data-dl-name="${escapeHtml(d.originalName)}" style="position:relative;z-index:2;pointer-events:auto;padding:5px 12px;border:none;border-radius:6px;background:#0284c7;color:#fff;font-size:0.76rem;font-weight:700;cursor:pointer;">Download</button></div><div data-row-msg style="font-size:0.75rem;font-weight:700;"></div></div>`;
      }).join("") || "कोई दस्तावेज़ अपलोड नहीं";
    }
    const rr = await fetch("/api/customer/receipts", { credentials: "same-origin", headers: authHeaders() });
    if (rr.ok) {
      const rd = await rr.json();
      const rel = document.getElementById("custReceiptList");
      if (rel) rel.innerHTML = (rd.data || []).map(r => {
        const expMs = r.expiresAt ? new Date(r.expiresAt).getTime() : (new Date(r.createdAt).getTime() + 30 * 86400000);
        const remDays = Math.max(0, Math.ceil((expMs - Date.now()) / 86400000));
        return `<div data-dl-wrap="${escapeHtml(r.id)}" data-is-receipt="1" style="padding:10px 0;border-bottom:1px solid #e2e8f0;display:flex;flex-direction:column;gap:7px;position:relative;z-index:1;"><div><strong>🧾 ${escapeHtml(r.title)}</strong><br><small style="color:#64748b;">${escapeHtml(r.originalName)} • ${escapeHtml(new Date(r.createdAt).toLocaleString("en-IN"))}</small><br><small style="color:#b45309;font-weight:600;">⏳ 30 दिन वैध • बचे: ${remDays} दिन</small></div><div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;"><input type="password" data-dl-pass placeholder="पासवर्ड *" autocomplete="current-password" style="position:relative;z-index:2;padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;font-size:0.78rem;width:138px;background:#fff;" /><button type="button" data-secure-dl="${escapeHtml(r.id)}" data-dl-name="${escapeHtml(r.originalName)}" style="position:relative;z-index:2;pointer-events:auto;background:#16a34a;color:#fff;padding:6px 14px;border:none;border-radius:999px;font-weight:700;font-size:0.76rem;cursor:pointer;white-space:nowrap;">⬇️ Verify &amp; Download</button></div><div data-row-msg style="font-size:0.75rem;font-weight:700;"></div></div>`;
      }).join("") || "अभी तक कोई रसीद / स्लिप नहीं भेजी गई है।";
    }
  } catch (_) {}
}
function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, m => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m]));
}



document.getElementById("custChangePassForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("custChgPassMsg");
  try {
    const res = await fetch("/api/customer/change-password", {
      method: "POST",
      credentials: "same-origin",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        currentPassword: document.getElementById("curCustPass").value,
        newPassword: document.getElementById("newCustPass").value
      })
    });
    const d = await res.json();
    msg.className = "alert " + (res.ok ? "ok" : "err");
    msg.textContent = res.ok ? d.message : (d.error || "त्रुटि");
    autoHideAlert(msg, 4000);
    if (res.ok) { if (d.token) setToken(d.token); e.target.reset(); }
  } catch (_) {
    msg.className = "alert err";
    msg.textContent = "Server से कनेक्ट नहीं हो सका।";
    autoHideAlert(msg, 4000);
  }
});

document.getElementById("custQuickEnqForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("custQuickEnqMsg");
  try {
    const res = await fetch("/api/customer/enquiry", {
      method: "POST",
      credentials: "same-origin",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        service: document.getElementById("custEnqService").value,
        quantity: document.getElementById("custEnqQty").value || 1,
        expectedPrice: document.getElementById("custEnqPrice").value,
        message: document.getElementById("custEnqMsg").value
      })
    });
    const d = await res.json();
    msg.className = "alert " + (res.ok ? "ok" : "err");
    msg.textContent = res.ok ? "✓ आपकी Enquiry Admin Dashboard पर भेज दी गई!" : (d.error || "त्रुटि");
    autoHideAlert(msg, 4000);
    if (res.ok) { e.target.reset(); loadCustomerExtras(); }
  } catch (_) {
    msg.className = "alert err";
    msg.textContent = "Server से कनेक्ट नहीं हो सका।";
    autoHideAlert(msg, 4000);
  }
});

document.getElementById("custComplaintForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("custCmpMsg");
  try {
    const res = await fetch("/api/customer/complaints", {
      method: "POST",
      credentials: "same-origin",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        subject: document.getElementById("cmpSubject").value,
        description: document.getElementById("cmpDesc").value
      })
    });
    const d = await res.json();
    msg.className = "alert " + (res.ok ? "ok" : "err");
    msg.textContent = res.ok ? "✓ शिकायत दर्ज हो गई!" : (d.error || "त्रुटि");
    autoHideAlert(msg, 4000);
    if (res.ok) { e.target.reset(); loadCustomerExtras(); }
  } catch (_) {
    msg.className = "alert err";
    msg.textContent = "Server से कनेक्ट नहीं हो सका।";
    autoHideAlert(msg, 4000);
  }
});

document.getElementById("custDocForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("custDocMsg");
  const file = document.getElementById("custDocFile").files[0];
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    msg.className = "alert err";
    msg.textContent = "फ़ाइल 2 MB से छोटी होनी चाहिए।";
    autoHideAlert(msg, 4000);
    return;
  }
  const reader = new FileReader();
  reader.onload = async () => {
    const res = await fetch("/api/customer/documents", {
      method: "POST",
      credentials: "same-origin",
    headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ filename: file.name, base64Data: reader.result })
    });
    const d = await res.json();
    msg.className = "alert " + (res.ok ? "ok" : "err");
    msg.textContent = res.ok ? "✓ दस्तावेज़ सुरक्षित रूप से एन्क्रिप्ट होकर सेव हो गया!" : (d.error || "त्रुटि");
    autoHideAlert(msg, 4000);
    if (res.ok) { e.target.reset(); loadCustomerExtras(); }
  };
  reader.readAsDataURL(file);
});

// ==================== PASSWORD SHOW/HIDE TOGGLE ====================
if (!window.__passToggleBound) {
window.__passToggleBound = true;
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-toggle-pass]");
  if (!btn) return;
  const inp = document.getElementById(btn.getAttribute("data-toggle-pass"));
  if (!inp) return;
  const isPass = inp.type === "password";
  inp.type = isPass ? "text" : "password";
  btn.textContent = isPass ? "🙈" : "👁️";
});
}

document.addEventListener("click", async (e) => {
  const delBtn = e.target.closest("[data-del-doc]");
  if (!delBtn) return;
  e.preventDefault();
  const wrap = delBtn.closest("[data-dl-wrap]");
  const docMsg = document.getElementById("custDocMsg");
  const passInput = wrap ? wrap.querySelector("[data-dl-pass]") : null;
  const password = passInput?.value || "";
  if (!password) {
    showInlineStatus(docMsg, "दस्तावेज़ डिलीट करने के लिए पहले अपना अकाउंट पासवर्ड डालें।", false, wrap, 5000);
    if (passInput) passInput.focus();
    return;
  }
  const origLabel = delBtn.textContent;
  delBtn.disabled = true;
  delBtn.textContent = "हटा रहे हैं...";
  try {
    const res = await fetch(`/api/customer/documents/${encodeURIComponent(delBtn.getAttribute("data-del-doc"))}`, {
      method: "DELETE",
      credentials: "same-origin",
      headers: authHeaders({ "Content-Type": "application/json", "X-Portal-Context": "customer" }),
      body: JSON.stringify({ password })
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineStatus(docMsg, d.error || "दस्तावेज़ डिलीट नहीं हो सका।", false, wrap, 5000);
      return;
    }
    showInlineStatus(docMsg, d.message || "दस्तावेज़ सुरक्षित रूप से डिलीट कर दिया गया।", true, null, 4000);
    if (typeof loadCustomerExtras === "function") loadCustomerExtras();
  } catch (_) {
    showInlineStatus(docMsg, "सर्वर से संपर्क नहीं हो पाया। कृपया पुनः प्रयास करें।", false, wrap, 5000);
  } finally {
    delBtn.disabled = false;
    delBtn.textContent = origLabel;
  }
});

document.getElementById("exportMyDataBtn")?.addEventListener("click", async () => {
  const res = await fetch("/api/customer/export-data", { credentials: "same-origin",
    headers: authHeaders() });
  if (!res.ok) return;
  const blob = new Blob([await res.text()], { type: "application/json" });
  const u = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = u;
  a.download = "suraj-infotech-my-data.json";
  a.click();
  URL.revokeObjectURL(u);
});

document.getElementById("deleteMyAccountBtn")?.addEventListener("click", async () => {
  if (!confirm("क्या आप वाकई अपना खाता और सभी अपलोड दस्तावेज़ स्थायी रूप से डिलीट करना चाहते हैं?")) return;
  const res = await fetch("/api/customer/account", {
    method: "DELETE",
    credentials: "same-origin",
    headers: authHeaders()
  });
  if (res.ok) {
    try { sessionStorage.removeItem("suraj_customer_token"); } catch (_) {}
    window.location.reload();
  }
});

document.addEventListener("click", async (e) => {
  const otpBtn = e.target.closest("[data-send-doc-otp]");
  if (otpBtn) {
    e.preventDefault();
    const wrap = otpBtn.closest("[data-dl-wrap]");
    const isReceipt = Boolean(wrap && wrap.getAttribute("data-is-receipt") === "1");
    const statusEl = document.getElementById(isReceipt ? "custReceiptMsg" : "custDocMsg") || document.getElementById("custDocMsg");
    const prevText = otpBtn.textContent;
    otpBtn.disabled = true;
    otpBtn.textContent = "भेज रहे हैं...";
    try {
      const r = await fetch("/api/customer/documents/send-otp", {
        method: "POST",
        credentials: "same-origin",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ purpose: isReceipt ? "receipt" : "doc" })
      });
      const d = await r.json().catch(() => ({}));
      showInlineStatus(statusEl, d.message || d.error || (r.ok ? "OTP भेजा गया।" : "OTP नहीं भेजा जा सका।"), r.ok, wrap, 5000);
      if (r.ok && wrap) {
        const timerEl = wrap.querySelector("[data-otp-timer]");
        let left = Number(d.expiresInSeconds) || 120;
        if (otpBtn._otpInterval) clearInterval(otpBtn._otpInterval);
        otpBtn.disabled = true;
        otpBtn.textContent = "Resend OTP";
        const tick = () => {
          const mm = String(Math.floor(left / 60)).padStart(2, "0");
          const ss = String(left % 60).padStart(2, "0");
          if (timerEl) timerEl.textContent = left > 0 ? `${mm}:${ss}` : "समाप्त";
          if (left <= 0) {
            clearInterval(otpBtn._otpInterval);
            otpBtn.disabled = false;
            otpBtn.textContent = "Resend OTP";
            return;
          }
          left -= 1;
        };
        tick();
        otpBtn._otpInterval = setInterval(tick, 1000);
        return;
      }
      otpBtn.disabled = false;
      otpBtn.textContent = prevText;
    } catch (_) {
      otpBtn.disabled = false;
      otpBtn.textContent = prevText;
      showInlineStatus(statusEl, "नेटवर्क त्रुटि: OTP अनुरोध पूरा नहीं हुआ।", false, wrap, 5000);
    }
    return;
  }
  const dlBtn = e.target.closest("[data-secure-dl]");
  if (!dlBtn) return;
  e.preventDefault();
  const wrap = dlBtn.closest("[data-dl-wrap]");
  const docMsg = document.getElementById("custDocMsg");
  const passInput = wrap ? wrap.querySelector("[data-dl-pass]") : null;
  const otpInput = wrap ? wrap.querySelector("[data-dl-otp]") : null;
  const password = passInput?.value || "";
  const otp = (otpInput?.value || "").trim();
  const isReceipt = Boolean(wrap && wrap.getAttribute("data-is-receipt") === "1");
  const msgTarget = document.getElementById(isReceipt ? "custReceiptMsg" : "custDocMsg") || docMsg;
  if (!password) {
    showInlineStatus(msgTarget, "कृपया डाउनलोड से पहले अपना पासवर्ड डालें।", false, wrap, 5000);
    if (passInput) passInput.focus();
    return;
  }

  const docId = dlBtn.getAttribute("data-secure-dl");
  const filename = dlBtn.getAttribute("data-dl-name") || "document";
  const origLabel = dlBtn.textContent;
  dlBtn.disabled = true;
  dlBtn.textContent = "जाँच रहे हैं...";
  try {
    const res = await fetch(`/api/documents/${encodeURIComponent(docId)}/download`, {
      method: "POST",
      credentials: "same-origin",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ password })
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      showInlineStatus(msgTarget, errData.error || "डाउनलोड अस्वीकार किया गया।", false, wrap, 5000);
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showInlineStatus(msgTarget, "सत्यापन सफल — डाउनलोड शुरू हो गया।", true, wrap, 4000);
  } catch (_) {
    showInlineStatus(msgTarget, "नेटवर्क त्रुटि: डाउनलोड पूरा नहीं हो सका।", false, wrap, 5000);
  } finally {
    dlBtn.disabled = false;
    dlBtn.textContent = origLabel;
  }
});
