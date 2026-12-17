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

// ==================== SHARED COOKIE + SESSION AUTH SYNC ====================
window.__custLoggedIn = false;
function getCustSessionToken() {
  try { return sessionStorage.getItem("suraj_customer_token") || ""; } catch (_) { return ""; }
}
function isCustomerLoggedIn() {
  return Boolean(window.__custLoggedIn || getCustSessionToken());
}
function updateLoginNavButtons(loggedIn) {
  const hBtn = document.getElementById("headerLoginBtn");
  const heroBtn = document.getElementById("heroLoginBtn");
  if (hBtn) {
    hBtn.href = "customer.html";
    hBtn.textContent = loggedIn ? "👤 My Account" : "🔒 Login";
  }
  if (heroBtn) {
    heroBtn.href = "customer.html";
    heroBtn.textContent = loggedIn ? "👤 My Account" : "🔒 Customer Login";
  }
}
(async function syncCustomerCookieSession() {
  try {
    const r = await fetch("/api/customer/profile", { credentials: "same-origin" });
    if (r.ok) {
      window.__custLoggedIn = true;
      updateLoginNavButtons(true);
    }
  } catch (_) {}
})();

/* ==========================================================
   Suraj Infotech - Interactive Website Script
   ==========================================================
   अपनी दुकान की जानकारी यहाँ से आसानी से बदलें (Editable Config):
   ========================================================== */
const SHOP_CONFIG = {
  businessName: "Suraj Infotech",
  // अपना 10 अंकों का WhatsApp नंबर '91' के साथ लिखें (उदाहरण: "9198XXXXXXXX")
  whatsappNumber: "917868829867",
  phoneDisplay: "+91-7868829867",
  email: "Surajinfotech.business@gmail.com",
  address: "Ashapura Lakh Road, Bikram Banglapar, PO & PS Bikram, District Patna, Bihar",
  googleMapsUrl: "https://maps.app.goo.gl/LVrHVpWx9Kmsdaiw7",
  youtubeUrl: "https://youtube.com/@surajsirinfotech?si=KvPUJVm3mw_XmcKF",
  facebookUrl: "https://www.facebook.com/share/1EQ2HmtaTW/",
  instagramUrl: "https://www.instagram.com/surajinfotech0?bqrl=emszYXRhOGR1Yjhy",
  telegramUrl: "https://t.me/SurajInfotech"
};

// Mobile Hamburger Menu Toggle
const menuToggleBtn = document.getElementById("mobileMenuBtn");
const navLinks = document.getElementById("navLinks");

if (menuToggleBtn && navLinks) {
  menuToggleBtn.addEventListener("click", () => {
    navLinks.classList.toggle("open");
  });

  navLinks.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      navLinks.classList.remove("open");
    });
  });
}

// Direct WhatsApp Link Opener for Homepage & WhatsApp CTA Buttons
function openWhatsAppInquiry(topic) {
  const cleanTopic = String(topic || "Suraj Infotech Services").trim();
  const message = encodeURIComponent(
    `नमस्ते ${SHOP_CONFIG.businessName}, मुझे "${cleanTopic}" के बारे में जानकारी चाहिए।`
  );
  const waUrl = `https://wa.me/${SHOP_CONFIG.whatsappNumber}?text=${message}`;
  const win = window.open(waUrl, "_blank", "noopener,noreferrer");
  if (!win || win.closed || typeof win.closed === "undefined") {
    window.location.href = waUrl;
  }
}

// Attach WhatsApp Inquiry Buttons
document.querySelectorAll("[data-wa-topic]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const topic = btn.getAttribute("data-wa-topic") || "Services";
    openWhatsAppInquiry(topic);
  });
});

// Service Details Data (No Money Transfer Service Included)
const SERVICE_DETAILS = {
  cyber: {
    title: "Cyber Cafe & Digital Services",
    desc: "सभी प्रकार के ऑनलाइन फॉर्म, सरकारी व गैर-सरकारी डिजिटल सेवाएं, प्रिंटिंग और डॉक्यूमेंट स्कैनिंग एक ही छत के नीचे।",
    items: [
      "Online Exam & Job Application Forms",
      "Color & Black-White Printing, Photocopy & Lamination",
      "Document Scanning & PDF Creation",
      "PAN Card, Voter ID, RTPS & CSC Digital Services"
    ]
  },
  repair: {
    title: "Mobile Repairing Services",
    desc: "हर ब्रांड के स्मार्टफोन की भरोसेमंद और तेज़ रिपेयरिंग अनुभवी टेक्नीशियन द्वारा।",
    items: [
      "Screen & Touch Glass Replacement",
      "Original Quality Battery Replacement",
      "Charging Port, Speaker & Mic Repair",
      "Software Flashing, Unlocking & Complete Mobile Diagnosis"
    ]
  },
  accessories: {
    title: "Mobile Accessories",
    desc: "अच्छी क्वालिटी और किफायती दाम पर सभी लेटेस्ट मोबाइल एक्सेसरीज़ उपलब्ध हैं।",
    items: [
      "Designer & Silicone Mobile Covers",
      "9H Tempered Glass & Screen Protectors",
      "Fast Chargers, Braided Data Cables & Power Banks",
      "Wired Earphones & Wireless Earbuds"
    ]
  },
  wedding: {
    title: "Wedding Card Printing",
    desc: "आपकी शादी और शुभ अवसरों के लिए आकर्षक, पारंपरिक और आधुनिक डिज़ाइन के निमंत्रण पत्र।",
    items: [
      "Traditional & Royal Hindi Wedding Cards",
      "Modern Minimalist & English Wedding Cards",
      "Custom Wedding Card Design & Foil Printing",
      "Fast Printing with Best Paper Quality"
    ]
  }
};

// Legal / Policy Modals
const LEGAL_DETAILS = {
  privacy: {
    title: "Privacy Policy — Suraj Infotech",
    desc: "Suraj Infotech अपने ग्राहकों की व्यक्तिगत जानकारी और दस्तावेज़ों की पूर्ण गोपनीयता बनाए रखता है।",
    items: [
      "ऑनलाइन फॉर्म या प्रिंटिंग के लिए दिए गए दस्तावेज़ किसी तीसरे पक्ष के साथ साझा नहीं किए जाते।",
      "WhatsApp या फोन पर की गई पूछताछ केवल आपकी सेवा सहायता के लिए उपयोग की जाती है।"
    ]
  },
  terms: {
    title: "Terms & Conditions — Suraj Infotech",
    desc: "हमारी सेवाओं और उत्पादों से संबंधित सामान्य नियम एवं शर्तें:",
    items: [
      "मोबाइल रिपेयरिंग और एक्सेसरीज़ की कीमत मॉडल और पार्ट की उपलब्धता के अनुसार तय होती है।",
      "शादी कार्ड प्रिंटिंग ऑर्डर कन्फर्म करने से पहले प्रूफ (Proof) की जांच ग्राहक द्वारा अनिवार्य है।"
    ]
  }
};

// Modal Controls
const modalBackdrop = document.getElementById("infoModal");
const modalTitle = document.getElementById("modalTitle");
const modalDesc = document.getElementById("modalDesc");
const modalList = document.getElementById("modalList");
const modalWaBtn = document.getElementById("modalWaBtn");
const modalCloseBtn = document.getElementById("modalCloseBtn");

function openModal(title, desc, items = [], waTopic = "") {
  if (!modalBackdrop) return;
  modalTitle.textContent = title;
  modalDesc.textContent = desc;
  modalList.innerHTML = "";
  items.forEach((text) => {
    const li = document.createElement("li");
    li.textContent = text;
    modalList.appendChild(li);
  });
  if (modalWaBtn) {
    if (waTopic) {
      modalWaBtn.style.display = "inline-flex";
      modalWaBtn.onclick = () => openWhatsAppInquiry(waTopic);
    } else {
      modalWaBtn.style.display = "none";
    }
  }
  modalBackdrop.classList.add("open");
}

function closeModal() {
  if (modalBackdrop) modalBackdrop.classList.remove("open");
}

if (modalCloseBtn) modalCloseBtn.addEventListener("click", closeModal);
if (modalBackdrop) {
  modalBackdrop.addEventListener("click", (e) => {
    if (e.target === modalBackdrop) closeModal();
  });
}

document.querySelectorAll("[data-service-detail]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-service-detail");
    const data = SERVICE_DETAILS[key];
    if (data) openModal(data.title, data.desc, data.items, data.title);
  });
});

document.querySelectorAll("[data-legal]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-legal");
    const data = LEGAL_DETAILS[key];
    if (data) openModal(data.title, data.desc, data.items);
  });
});

// Quick Inquiry Form -> Backend API (/api/inquiries)
const inquiryForm = document.getElementById("quickInquiryForm");
const inqStatus = document.getElementById("inqStatus");

let inqCaptchaId = "";
async function loadInquiryCaptcha() {
  const qEl = document.getElementById("inqCaptchaQ");
  if (!qEl) return;
  try {
    const r = await fetch("/api/captcha");
    const d = await r.json();
    inqCaptchaId = d.id;
    qEl.textContent = "सुरक्षा प्रश्न: " + d.question;
    const ansEl = document.getElementById("inqCaptchaAnswer");
    if (ansEl) ansEl.value = "";
  } catch (_) {
    qEl.textContent = "Offline Mode";
  }
}
loadInquiryCaptcha();

if (inquiryForm) {
  inquiryForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const custToken = getCustSessionToken();

    if (!isCustomerLoggedIn()) {
      const typedName = (document.getElementById("inqName") || {}).value ? document.getElementById("inqName").value.trim() : "";
      const typedPhone = (document.getElementById("inqPhone") || {}).value ? document.getElementById("inqPhone").value.trim() : "";
      inqStatus.textContent = "";
      if (typeof window.__openHeroCustomerAuth === "function") {
        window.__openHeroCustomerAuth("reg", typedName, typedPhone);
      } else {
        const loginTab = document.getElementById("tabHeroLogin");
        if (loginTab) loginTab.click();
      }
      return;
    }

    const payload = {
      name: document.getElementById("inqName").value.trim(),
      phone: document.getElementById("inqPhone").value.trim(),
      service: document.getElementById("inqService").value,
      message: document.getElementById("inqMessage").value.trim(),
      captchaId: inqCaptchaId,
      captchaAnswer: (document.getElementById("inqCaptchaAnswer") || {}).value || "",
      consent: Boolean((document.getElementById("inqConsent") || {}).checked)
    };

    inqStatus.style.color = "#071a4b";
    inqStatus.textContent = "आपकी Inquiry भेजी जा रही है...";

    try {
      const inqHeaders = { "Content-Type": "application/json" };
      if (custToken) inqHeaders["Authorization"] = `Bearer ${custToken}`;
      const res = await fetch("/api/inquiries", {
        method: "POST",
        credentials: "same-origin",
        headers: inqHeaders,
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (res.status === 401) {
        try { sessionStorage.removeItem("suraj_customer_token"); } catch (_) {}
        window.__custLoggedIn = false;
        updateLoginNavButtons(false);
        inqStatus.style.color = "#dc2626";
        inqStatus.textContent = "🔒 Session समाप्त हो गया है, कृपया दोबारा Login करें।";
        setTimeout(() => {
          const loginTab = document.getElementById("tabHeroLogin");
          if (loginTab) loginTab.click();
          inqStatus.textContent = "";
        }, 1200);
        return;
      }
      if (!res.ok) {
        loadInquiryCaptcha();
        inqStatus.style.color = "#dc2626";
        inqStatus.textContent = data.error || "कुछ गड़बड़ हुई, कृपया दोबारा प्रयास करें।";
        return;
      }

      inqStatus.style.color = "#16a34a";
      inqStatus.textContent = "✓ आपकी Inquiry सफलतापूर्वक सेव हो गई है! आपसे जल्द ही संपर्क किया जाएगा।";

      const waText = encodeURIComponent(
        `नमस्ते ${SHOP_CONFIG.businessName}, नई Inquiry:\nनाम: ${payload.name}\nमोबाइल: ${payload.phone}\nसेवा: ${payload.service}\nसंदेश: ${payload.message || "-"}`
      );
      const waUrl = `https://wa.me/${SHOP_CONFIG.whatsappNumber}?text=${waText}`;
      const w = window.open(waUrl, "_blank", "noopener,noreferrer");
      if (!w || w.closed || typeof w.closed === "undefined") {
        // If popup blocked, briefly offer link before resetting back to normal
        const waLink = document.createElement("a");
        waLink.href = waUrl;
        waLink.target = "_blank";
        waLink.rel = "noopener noreferrer";
        waLink.style.display = "block";
        waLink.style.marginTop = "4px";
        waLink.style.color = "#0284c7";
        waLink.style.textDecoration = "underline";
        waLink.textContent = "💬 WhatsApp पर खोलें →";
        inqStatus.appendChild(waLink);
      }

      inquiryForm.reset();
      loadInquiryCaptcha();
      setTimeout(() => {
        inqStatus.textContent = "";
      }, 4000);
    } catch (err) {
      inqStatus.style.color = "#dc2626";
      inqStatus.textContent = "Backend server चालू नहीं है। कृपया 'node server.js' चलाएँ।";
    }
  });
}

// ==================== FULL CATALOG LISTINGS ====================
const FULL_CATALOGS = {
  cyberCatalogGrid: [
    { name: "Online Exam & Job Forms", desc: "SSC, Railway, BPSC, Police व सभी सरकारी नौकरी फॉर्म", tag: "Forms" },
    { name: "College Admission Forms", desc: "BA, BSc, BCom, ITI, Polytechnic व University रजिस्ट्रेशन", tag: "Education" },
    { name: "Scholarship Online Apply", desc: "Bihar Post Matric व National Scholarship फॉर्म", tag: "Education" },
    { name: "PAN Card New & Correction", desc: "नया पैन कार्ड, सुधार व खोया पैन प्रिंट", tag: "ID Card" },
    { name: "Voter ID Card Services", desc: "नया वोटर कार्ड, सुधार व PVC डाउनलोड", tag: "ID Card" },
    { name: "Ration Card Apply & Update", desc: "नया राशन कार्ड व परिवार सदस्य जोड़ना/हटाना", tag: "Govt" },
    { name: "RTPS Caste Certificate", desc: "जाति प्रमाण पत्र ऑनलाइन आवेदन व डाउनलोड", tag: "RTPS Bihar" },
    { name: "RTPS Residence Certificate", desc: "निवास / आवासीय प्रमाण पत्र ऑनलाइन सेवा", tag: "RTPS Bihar" },
    { name: "RTPS Income Certificate", desc: "आय प्रमाण पत्र (Block / CO स्तर) आवेदन", tag: "RTPS Bihar" },
    { name: "Character Certificate", desc: "पुलिस सत्यापन / आचरण प्रमाण पत्र आवेदन", tag: "Certificate" },
    { name: "e-Shram Card Registration", desc: "ई-श्रम कार्ड पंजीकरण व बैंक/पता अपडेट", tag: "CSC" },
    { name: "Ayushman Bharat Card", desc: "आयुष्मान स्वास्थ्य कार्ड e-KYC व डाउनलोड", tag: "Health" },
    { name: "PM Kisan e-KYC & Status", desc: "पीएम किसान पंजीकरण, e-KYC व किस्त जांच", tag: "Kisan" },
    { name: "Aadhaar Print & Support", desc: "Aadhaar प्रिंट व केवल सामान्य UIDAI पोर्टल मार्गदर्शन सहायता", tag: "ID Card" },
    { name: "Driving Licence & Parivahan", desc: "लर्निंग/ड्राइविंग लाइसेंस व वाहन चालान सेवा", tag: "Transport" },
    { name: "Passport Online Apply", desc: "नया पासपोर्ट आवेदन व अपॉइंटमेंट बुकिंग", tag: "Travel" },
    { name: "Electricity Bill & New Meter", desc: "बिजली बिल भुगतान व नया कनेक्शन आवेदन", tag: "Utility" },
    { name: "Bhumi Jankari / Jamabandi", desc: "जमीन रसीद, दाखिल-खारिज व खतियान प्रिंट", tag: "Land Record" },
    { name: "Labour Card & Udyami Form", desc: "लेबर कार्ड व मुख्यमंत्री उद्यमी योजना आवेदन", tag: "Govt" },
    { name: "Color & B/W Document Print", desc: "हाई-स्पीड कलर व ब्लैक-व्हाइट लेजर प्रिंटिंग", tag: "Printing" },
    { name: "Photocopy & Spiral Binding", desc: "तेज़ फोटोकॉपी (Xerox) व प्रोजेक्ट बाइंडिंग", tag: "Printing" },
    { name: "Document & ID Lamination", desc: "आधार, मार्कशीट व सर्टिफिकेट लैमिनेशन", tag: "Lamination" },
    { name: "Urgent Passport Photo", desc: "5 मिनट में पासपोर्ट साइज फोटो प्रिंट", tag: "Photo" },
    { name: "PDF Scan, Merge & Resize", desc: "फॉर्म के अनुसार फोटो/डॉक्यूमेंट KB साइज सेटिंग", tag: "Digital" },
    { name: "Resume & Hindi/English Typing", desc: "नौकरी के लिए प्रोफेशनल CV व टाइपिंग सेवा", tag: "Typing" }
  ],
  accCatalogGrid: [
    { name: "Designer Back Covers", img: "images/acc-covers.jpg" },
    { name: "Silicone & Matte Covers", img: "images/acc-covers.jpg" },
    { name: "Shockproof Armor Covers", img: "images/service-accessories.jpg" },
    { name: "9H / 11D Tempered Glass", img: "images/acc-tempered-glass.jpg" },
    { name: "Matte & Privacy Glass", img: "images/acc-tempered-glass.jpg" },
    { name: "Fast Wall Chargers (18W-65W)", img: "images/acc-chargers.jpg" },
    { name: "PD & SuperVOOC Adapters", img: "images/acc-chargers.jpg" },
    { name: "Braided Type-C Cables", img: "images/acc-cables.jpg" },
    { name: "Micro USB & iPhone Cables", img: "images/acc-cables.jpg" },
    { name: "Wired Earphones", img: "images/acc-earphones.jpg" },
    { name: "Bluetooth Neckbands", img: "images/acc-neckband.jpg" },
    { name: "TWS Wireless Earbuds", img: "images/acc-neckband.jpg" },
    { name: "Over-Ear Headphones", img: "images/acc-earphones.jpg" },
    { name: "10000mAh Power Banks", img: "images/acc-powerbank.jpg" },
    { name: "20000mAh Fast Power Banks", img: "images/acc-powerbank.jpg" },
    { name: "Bluetooth Mini Speakers", img: "images/acc-speaker.jpg" },
    { name: "Memory Cards (32GB-128GB)", img: "images/acc-storage.jpg" },
    { name: "USB Pen Drives", img: "images/acc-storage.jpg" },
    { name: "Type-C & Micro OTG Adapters", img: "images/acc-storage.jpg" },
    { name: "Mobile Desk Stands", img: "images/acc-stand.jpg" },
    { name: "Car & Bike Phone Holders", img: "images/acc-stand.jpg" },
    { name: "All-in-One Accessories Combo", img: "images/service-accessories.jpg" },
    { name: "Mobile Batteries & Folders", img: "images/service-mobile-repair.jpg" },
    { name: "Charging Jacks & Spare Parts", img: "images/service-mobile-repair.jpg" }
  ],
  repairCatalogGrid: [
    { name: "Display / Folder Replacement", desc: "ओरिजिनल व डायमंड क्वालिटी डिस्प्ले फिटिंग", tag: "Display" },
    { name: "Touch Glass (OCA) Change", desc: "सिर्फ ऊपरी टूटा ग्लास बदलकर ओरिजिनल डिस्प्ले बचाएँ", tag: "Display" },
    { name: "Battery Replacement", desc: "फूली हुई या जल्दी खत्म होने वाली बैटरी का बदलाव", tag: "Battery" },
    { name: "Charging Port / CC Board", desc: "चार्जिंग न पकड़ने व स्लो चार्जिंग की रिपेयरिंग", tag: "Charging" },
    { name: "Ringer (Loud Speaker) Repair", desc: "गाने या रिंगटोन की आवाज़ कम/बंद होना", tag: "Audio" },
    { name: "Ear Speaker & Mic Repair", desc: "कॉल पर आवाज़ न जाने या न आने की समस्या", tag: "Audio" },
    { name: "Power & Volume Button Fix", desc: "दबने या जाम हुए साइड बटन फ्लेक्स बदलना", tag: "Hardware" },
    { name: "Back Panel / Back Glass", desc: "टूटा बैक पैनल नया और साफ फिट कराएँ", tag: "Body" },
    { name: "Camera Lens & Module Fix", desc: "धुंधला कैमरा या टूटा कैमरा ग्लास बदलना", tag: "Camera" },
    { name: "Network & Signal IC Repair", desc: "No Service, Emergency Calls व 4G/5G नेटवर्क", tag: "IC Level" },
    { name: "Wi-Fi & Bluetooth Repair", desc: "Wi-Fi ऑन न होने या कनेक्टिविटी की खराबी", tag: "IC Level" },
    { name: "Water Damage Cleaning", desc: "पानी में गिरे फोन की अल्ट्रासोनिक क्लीनिंग", tag: "Emergency" },
    { name: "Dead Mobile Motherboard Fix", desc: "शॉर्ट सर्किट व पूरी तरह बंद फोन की मरम्मत", tag: "Motherboard" },
    { name: "Charging & Power IC Change", desc: "ऑटो-रीस्टार्ट व पावर सप्लाई IC रिपेयर", tag: "IC Level" },
    { name: "EMMC / CPU Reballing", desc: "एडवांस माइक्रो-सोल्डरिंग और चिप लेवल काम", tag: "Advanced" },
    { name: "Software Flashing & Update", desc: "Hang on Logo, वायरस व सिस्टम क्रैश ठीक करना", tag: "Software" },
    { name: "Pattern / FRP Unlock", desc: "वैध बिल/पहचान के साथ लॉक व FRP सपोर्ट", tag: "Software" },
    { name: "SIM Tray & SIM Slot Fix", desc: "SIM कार्ड रीड न होने व टूटे स्लॉट की मरम्मत", tag: "Hardware" },
    { name: "Fingerprint Sensor Repair", desc: "साइड या डिस्प्ले फिंगरप्रिंट सेंसर फ्लेक्स", tag: "Sensor" },
    { name: "Vibrator & Proximity Sensor", desc: "कॉल के समय स्क्रीन बंद न होने की समस्या", tag: "Sensor" },
    { name: "Overheating & Drain Check", desc: "फोन ज्यादा गर्म होने की पूरी जांच व समाधान", tag: "Diagnosis" },
    { name: "Complete Phone Diagnosis", desc: "रिपेयर से पहले पूरे मोबाइल का फ्री हेल्थ चेकअप", tag: "Diagnosis" }
  ],
  weddingCatalogGrid: [
    { name: "Traditional Royal Red Card", img: "images/card-traditional.jpg" },
    { name: "Maroon Velvet Box Card", img: "images/card-velvet-box.jpg" },
    { name: "Hindi Shuddh Vivah Patrika", img: "images/card-hindi.jpg" },
    { name: "English Contemporary Suite", img: "images/card-english.jpg" },
    { name: "Minimalist Ivory & Gold Card", img: "images/card-modern.jpg" },
    { name: "Laser-Cut Gatefold Card", img: "images/card-custom.jpg" },
    { name: "Peacock Heritage Card", img: "images/card-peacock.jpg" },
    { name: "Royal Farmaan Scroll Card", img: "images/card-scroll.jpg" },
    { name: "Acrylic Transparent Card", img: "images/card-acrylic.jpg" },
    { name: "Sacred Kalash & Ganesh Card", img: "images/card-hindi.jpg" },
    { name: "Gold Foil Embossed Card", img: "images/card-velvet-box.jpg" },
    { name: "Multi-Leaf Pocket Card", img: "images/card-traditional.jpg" },
    { name: "Engagement / Sagai Card", img: "images/card-acrylic.jpg" },
    { name: "Tilak & Haldi Special Card", img: "images/card-peacock.jpg" },
    { name: "Reception Invitation Card", img: "images/card-english.jpg" },
    { name: "Nikah & Walima Card", img: "images/card-modern.jpg" },
    { name: "Griha Pravesh Invitation", img: "images/card-hindi.jpg" },
    { name: "Mundan & Janeu Card", img: "images/card-traditional.jpg" },
    { name: "Anniversary Party Card", img: "images/card-custom.jpg" },
    { name: "Satin Ribbon Gatefold Card", img: "images/card-custom.jpg" },
    { name: "Royal Tube Scroll Invite", img: "images/card-scroll.jpg" },
    { name: "Pastel Wax Seal Card", img: "images/card-acrylic.jpg" },
    { name: "Digital WhatsApp E-Card", img: "images/card-modern.jpg" },
    { name: "Matching Sweet Box & Envelopes", img: "images/service-wedding-cards.jpg" }
  ]
};

function renderCatalogGrid(gridId, query = "") {
  const container = document.getElementById(gridId);
  const items = FULL_CATALOGS[gridId] || [];
  if (!container) return;

  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter(i => i.name.toLowerCase().includes(q) || (i.desc && i.desc.toLowerCase().includes(q)) || (i.tag && i.tag.toLowerCase().includes(q)))
    : items;

  container.innerHTML = "";
  if (!filtered.length) {
    const empty = document.createElement("p");
    empty.style.color = "#64748b";
    empty.textContent = "कोई मिलता-जुलता आइटम नहीं मिला।";
    container.appendChild(empty);
    return;
  }

  const isPhotoGallery = gridId === "accCatalogGrid" || gridId === "weddingCatalogGrid";

  filtered.forEach((item) => {
    if (isPhotoGallery) {
      const card = document.createElement("div");
      card.className = "photo-card";

      const imgWrap = document.createElement("div");
      imgWrap.className = "photo-card-img";
      const img = document.createElement("img");
      img.src = item.img;
      img.alt = item.name;
      img.loading = "lazy";
      imgWrap.appendChild(img);

      const body = document.createElement("div");
      body.className = "photo-card-body";
      const h4 = document.createElement("h4");
      h4.textContent = item.name;
      const btn = document.createElement("button");
      btn.className = "btn-inquiry-sm";
      btn.textContent = "Inquiry";
      btn.addEventListener("click", () => openWhatsAppInquiry(item.name));

      body.appendChild(h4);
      body.appendChild(btn);
      card.appendChild(imgWrap);
      card.appendChild(body);
      container.appendChild(card);
    } else {
      const card = document.createElement("div");
      card.className = "catalog-card";

      const h4 = document.createElement("h4");
      h4.textContent = item.name;

      const p = document.createElement("p");
      p.textContent = item.desc;

      const foot = document.createElement("div");
      foot.className = "catalog-card-foot";

      const tag = document.createElement("span");
      tag.className = "catalog-tag";
      tag.textContent = item.tag;

      const btn = document.createElement("button");
      btn.className = "btn-inquiry-sm";
      btn.textContent = "Inquiry";
      btn.addEventListener("click", () => openWhatsAppInquiry(item.name));

      foot.appendChild(tag);
      foot.appendChild(btn);
      card.appendChild(h4);
      card.appendChild(p);
      card.appendChild(foot);
      container.appendChild(card);
    }
  });
}

Object.keys(FULL_CATALOGS).forEach((gridId) => renderCatalogGrid(gridId));

document.querySelectorAll("[data-filter-target]").forEach((input) => {
  input.addEventListener("input", () => {
    renderCatalogGrid(input.getAttribute("data-filter-target"), input.value);
  });
});

// ==================== HERO CIRCLE DUAL TABS (INQUIRY + CUSTOMER LOGIN) ====================
(function initHeroCircleAuth() {
  const tabInq = document.getElementById("tabHeroInq");
  const tabLogin = document.getElementById("tabHeroLogin");
  const panelInq = document.getElementById("heroInqPanel");
  const panelLogin = document.getElementById("heroLoginPanel");
  const circleCard = document.getElementById("heroCircleCard");
  if (!tabInq || !tabLogin || !panelInq || !panelLogin) return;

  const subLog = document.getElementById("heroSubLoginBtn");
  const subReg = document.getElementById("heroSubRegBtn");
  const subFor = document.getElementById("heroSubForgotBtn");
  const fLog = document.getElementById("heroCustLoginForm");
  const fReg = document.getElementById("heroCustRegForm");
  const bFor = document.getElementById("heroCustForgotBox");
  const bDone = document.getElementById("heroCustDoneBox");
  const alertEl = document.getElementById("hCustAlert");
  let hCapId = "";

  async function loadHeroCustCaptcha() {
    try {
      const r = await fetch("/api/captcha");
      const d = await r.json();
      hCapId = d.id;
      document.getElementById("hCustCaptchaQ").textContent = d.question;
      document.getElementById("hRegCaptchaQ").textContent = d.question;
      const hfq = document.getElementById("hForgotCaptchaQ");
      if (hfq) hfq.textContent = d.question;
      document.getElementById("hCustCaptchaAns").value = "";
      document.getElementById("hRegCaptchaAns").value = "";
      const hfa = document.getElementById("hForgotCaptchaAns");
      if (hfa) hfa.value = "";
    } catch (_) {}
  }

  function showMainTab(isLogin) {
    if (isLogin) {
      tabLogin.classList.add("active");
      tabInq.classList.remove("active");
      panelInq.style.display = "none";
      panelLogin.style.display = "block";
      loadHeroCustCaptcha();
    } else {
      tabInq.classList.add("active");
      tabLogin.classList.remove("active");
      panelLogin.style.display = "none";
      panelInq.style.display = "block";
      if (circleCard) circleCard.style.borderRadius = "50%";
    }
  }

  function setSubMode(mode) {
    alertEl.textContent = "";
    fLog.style.display = mode === "login" ? "block" : "none";
    fReg.style.display = mode === "reg" ? "block" : "none";
    bFor.style.display = mode === "forgot" ? "block" : "none";
    bDone.style.display = mode === "done" ? "block" : "none";
    if (circleCard) circleCard.style.borderRadius = (mode === "reg" || mode === "forgot") ? "34px" : "50%";
    if (mode === "forgot") loadHeroCustCaptcha();
    [subLog, subReg, subFor].forEach((b) => {
      b.style.color = "#475569";
      b.style.textDecoration = "none";
    });
    const active = mode === "login" ? subLog : mode === "reg" ? subReg : mode === "forgot" ? subFor : null;
    if (active) {
      active.style.color = "#0284c7";
      active.style.textDecoration = "underline";
    }
  }

  window.__openHeroCustomerAuth = (mode, preName, prePhone) => {
    showMainTab(true);
    setSubMode(mode);
    if (mode === "reg") {
      if (preName) document.getElementById("hRegName").value = preName;
      if (prePhone) document.getElementById("hRegPhone").value = prePhone;
      alertEl.style.color = "#0284c7";
      alertEl.textContent = "आपका Account नहीं बना है — कृपया New Account बनाएँ।";
    } else {
      if (prePhone) document.getElementById("hLoginPhone").value = prePhone;
      alertEl.style.color = "#0284c7";
      alertEl.textContent = "आपका Account बना हुआ है — कृपया Password डालकर Login करें।";
    }
  };

  tabInq.addEventListener("click", () => showMainTab(false));
  tabLogin.addEventListener("click", () => showMainTab(true));

// headerLoginBtn & heroLoginBtn navigate directly to customer.html

  subLog.addEventListener("click", () => setSubMode("login"));
  subReg.addEventListener("click", () => setSubMode("reg"));
  subFor.addEventListener("click", () => setSubMode("forgot"));

  fLog.addEventListener("submit", async (e) => {
    e.preventDefault();
    alertEl.textContent = "";
    try {
      const res = await fetch("/api/customer/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          phone: document.getElementById("hLoginPhone").value.trim(),
          password: document.getElementById("hLoginPass").value,
          captchaId: hCapId,
          captchaAnswer: document.getElementById("hCustCaptchaAns").value
        })
      });
      const data = await res.json();
      if (!res.ok) {
        loadHeroCustCaptcha();
        alertEl.style.color = "#dc2626";
        alertEl.textContent = data.error || "Login विफल रहा।";
        return;
      }
      try { sessionStorage.setItem("suraj_customer_token", data.token); } catch (_) {}
      window.__custLoggedIn = true;
      updateLoginNavButtons(true);
      document.getElementById("hLoginPass").value = "";
      setSubMode("done");
      setTimeout(() => {
        showMainTab(false);
        setSubMode("login");
      }, 3000);
    } catch (_) {
      alertEl.style.color = "#dc2626";
      alertEl.textContent = "Backend server चालू नहीं है।";
    }
  });

  fReg.addEventListener("submit", async (e) => {
    e.preventDefault();
    alertEl.textContent = "";
    try {
      const res = await fetch("/api/customer/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: document.getElementById("hRegName").value.trim(),
          phone: document.getElementById("hRegPhone").value.trim(),
          password: document.getElementById("hRegPass").value,
          captchaId: hCapId,
          captchaAnswer: document.getElementById("hRegCaptchaAns").value,
          consent: document.getElementById("hRegConsent").checked
        })
      });
      const data = await res.json();
      if (!res.ok) {
        loadHeroCustCaptcha();
        alertEl.style.color = "#dc2626";
        alertEl.textContent = data.error || "Account नहीं बन सका।";
        return;
      }
      const regPh = document.getElementById("hRegPhone").value.trim();
      fReg.reset();
      setSubMode("login");
      document.getElementById("hLoginPhone").value = regPh;
      loadHeroCustCaptcha();
      alertEl.style.color = "#16a34a";
      alertEl.textContent = "✓ Account बन गया! अब Login करें।";
      setTimeout(() => { alertEl.textContent = ""; }, 4000);
    } catch (_) {
      alertEl.style.color = "#dc2626";
      alertEl.textContent = "Backend server चालू नहीं है।";
    }
  });

  let hOtpTimerInterval = null;
  function startHeroOtpTimer(seconds) {
    if (hOtpTimerInterval) clearInterval(hOtpTimerInterval);
    const tEl = document.getElementById("hOtpTimerText");
    const sendBtn = document.getElementById("hSendOtpBtn");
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
          tEl.textContent = "⚠️ OTP की समय-सीमा (5 मिनट) समाप्त हो गई — नया OTP मँगाएँ।";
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
    hOtpTimerInterval = setInterval(() => {
      if (rem > 0) rem--;
      if (resendRem > 0) resendRem--;
      render();
      if (rem <= 0 && resendRem <= 0) clearInterval(hOtpTimerInterval);
    }, 1000);
  }

  document.getElementById("hSendOtpBtn")?.addEventListener("click", async () => {
    const phone = (document.getElementById("hForgotPhone").value || "").trim();
    const ans = (document.getElementById("hForgotCaptchaAns").value || "").trim();
    alertEl.textContent = "";
    try {
      const res = await fetch("/api/customer/forgot-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone, captchaId: hCapId, captchaAnswer: ans })
      });
      const d = await res.json();
      if (res.ok) {
        alertEl.style.color = "#16a34a";
        alertEl.textContent = d.message;
        document.getElementById("hOtpVerifyBox").style.display = "block";
        startHeroOtpTimer(300);
      } else {
        alertEl.style.color = "#dc2626";
        alertEl.textContent = d.error || "OTP त्रुटि";
        loadHeroCustCaptcha();
      }
    } catch (_) {
      alertEl.style.color = "#dc2626";
      alertEl.textContent = "Server error";
    }
  });

  document.getElementById("hResetPassOtpBtn")?.addEventListener("click", async () => {
    const phone = (document.getElementById("hForgotPhone").value || "").trim();
    const otp = (document.getElementById("hOtpCodeInput").value || "").trim();
    const newPassword = (document.getElementById("hOtpNewPass").value || "");
    try {
      const res = await fetch("/api/customer/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone, otp, newPassword })
      });
      const d = await res.json();
      if (res.ok) {
        if (hOtpTimerInterval) clearInterval(hOtpTimerInterval);
        document.getElementById("hOtpCodeInput").value = "";
        document.getElementById("hOtpNewPass").value = "";
        setSubMode("login");
        document.getElementById("hLoginPhone").value = phone;
        alertEl.style.color = "#16a34a";
        alertEl.textContent = d.message;
      } else {
        alertEl.style.color = "#dc2626";
        alertEl.textContent = d.error || "रीसेट विफल";
      }
    } catch (_) {
      alertEl.style.color = "#dc2626";
      alertEl.textContent = "Server error";
    }
  });

  document.getElementById("hForgotWaBtn").addEventListener("click", () => {
    const ph = (document.getElementById("hForgotPhone").value || "").trim();
    openWhatsAppInquiry("Customer Password Reset - " + (ph || "Mobile"));
  });

  document.getElementById("hCustLogoutBtn").addEventListener("click", async () => {
    let tok = "";
    try { tok = sessionStorage.getItem("suraj_customer_token") || ""; sessionStorage.removeItem("suraj_customer_token"); } catch (_) {}
    await fetch("/api/customer/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: tok ? { Authorization: `Bearer ${tok}` } : {}
    }).catch(() => {});
    window.__custLoggedIn = false;
    updateLoginNavButtons(false);
    setSubMode("login");
    loadHeroCustCaptcha();
  });
})();

// ==================== GLOBAL CUSTOMER LOGIN GATE FOR ALL CLICKABLE ICONS & LINKS ====================
document.addEventListener("click", (e) => {
  const target = e.target.closest("a, button");
  if (!target) return;

  // Allow login/register/forgot/policy/menu/modal-close controls without login
  const allowedIds = new Set([
    "headerLoginBtn", "heroLoginBtn", "mobileMenuBtn", "modalCloseBtn", "modalWaBtn",
    "tabHeroInq", "tabHeroLogin", "heroSubLoginBtn", "heroSubRegBtn",
    "heroSubForgotBtn", "hCustLoginBtn", "hForgotWaBtn", "hCustLogoutBtn", "portalSearchBtn"
  ]);
  if (allowedIds.has(target.id)) return;
  if (target.hasAttribute("data-wa-topic")) return;
  const href = target.getAttribute("href") || "";
  if (/^https:\/\/(wa\.me|api\.whatsapp\.com)\//i.test(href)) return;
  if (target.closest("#heroCircleCard") || target.closest("#rateAdminBar") || target.closest("[data-rate-edit-row]") || target.hasAttribute("data-toggle-pass") || target.hasAttribute("data-jump-btn")) return;
  if (/^(index\.html|services\.html|mobile-repairing\.html|portals\.html|mobile-accessories\.html|wedding-cards\.html|rates-documents\.html|gallery\.html|notice-board\.html|policies\.html|customer\.html|#|$)/.test(href.split("#")[0])) {
    if (!href.startsWith("http") && !target.hasAttribute("data-service-detail")) {
      return;
    }
  }
  if (href.includes("policies.html")) return;

  if (!isCustomerLoggedIn()) {
    e.preventDefault();
    e.stopImmediatePropagation();
    const card = document.getElementById("heroCircleCard");
    if (card) {
      card.scrollIntoView({ behavior: "smooth", block: "center" });
      if (typeof window.__openHeroCustomerAuth === "function") {
        window.__openHeroCustomerAuth("reg", "", "");
      }
    } else {
      window.location.href = "customer.html";
      return;
    }
    const alertEl = document.getElementById("hCustAlert");
    if (alertEl) {
      alertEl.style.color = "#dc2626";
      alertEl.textContent = "🔒 नए ग्राहक पहले New Account बनाएँ (या पहले से खाता है तो Login दबाएँ)।";
    }
  }
}, true);

// ==================== PORTALS LIVE SEARCH ====================
(() => {
  const inp = document.getElementById("portalSearchInput");
  const btn = document.getElementById("portalSearchBtn");
  if (!inp) return;
  function filterPortals() {
    const q = inp.value.trim().toLowerCase();
    document.querySelectorAll("[data-portal-group]").forEach((grp) => {
      let visibleCount = 0;
      grp.querySelectorAll("[data-portal-item]").forEach((item) => {
        const match = !q || item.textContent.toLowerCase().includes(q);
        item.style.display = match ? "" : "none";
        if (match) visibleCount++;
      });
      grp.style.display = visibleCount > 0 ? "" : "none";
    });
  }
  inp.addEventListener("input", filterPortals);
  if (btn) btn.addEventListener("click", filterPortals);
})();

// ==================== RATE LIST LIVE SEARCH, DYNAMIC FETCH & ON-PAGE ADMIN EDIT ====================
(() => {
  const inp = document.getElementById("rateSearchInput");
  const grid = document.getElementById("rateCategoriesGrid");
  const loginToggleBtn = document.getElementById("rateAdminLoginToggleBtn");
  const loginBox = document.getElementById("rateAdminLoginBox");
  const loginForm = document.getElementById("rateAdminLoginForm");
  const loginAlert = document.getElementById("rateAdminLoginAlert");
  const capQ = document.getElementById("rateAdminCapQ");
  const capAns = document.getElementById("rateAdminCapAns");
  const capRefresh = document.getElementById("rateAdminCapRefresh");
  const editModeBtn = document.getElementById("rateEditModeBtn");
  const addForm = document.getElementById("ratePageAddForm");
  const newCatSel = document.getElementById("ratePageNewCat");
  const adminMsg = document.getElementById("ratePageAdminMsg");

  const adminBar = document.getElementById("rateAdminBar");
  let rateCapId = "";
  let isAdmin = false;
  let adminRole = null;
  let pageVerifiedOwner = false;
  let editMode = false;
  let cachedCategories = [];

  function getAdmToken() {
    try { return sessionStorage.getItem("suraj_admin_token") || ""; } catch (_) { return ""; }
  }
  function setAdmToken(t) {
    try { if (t) sessionStorage.setItem("suraj_admin_token", t); } catch (_) {}
  }
  function admHeaders(extra = {}) {
    const t = getAdmToken();
    return t ? { Authorization: `Bearer ${t}`, ...extra } : extra;
  }
  function setPageMsg(msg, isErr = false) {
    if (!adminMsg) return;
    adminMsg.style.color = isErr ? "#dc2626" : "#15803d";
    adminMsg.textContent = msg;
  }

  function applyRateFilter() {
    if (!inp) return;
    const q = inp.value.trim().toLowerCase();
    document.querySelectorAll("[data-rate-cat]").forEach((card) => {
      let visible = 0;
      card.querySelectorAll("[data-rate-row]").forEach((row) => {
        const txtVal = (row.textContent + " " + Array.from(row.querySelectorAll("input")).map((i) => i.value).join(" ")).toLowerCase();
        const match = !q || txtVal.includes(q);
        row.style.display = match ? "" : "none";
        if (match) visible++;
      });
      card.style.display = visible > 0 ? "" : "none";
    });
  }

  if (inp) inp.addEventListener("input", applyRateFilter);

  async function loadRateCap() {
    if (!capQ) return;
    try {
      const r = await fetch("/api/captcha");
      const d = await r.json();
      rateCapId = d.id;
      capQ.textContent = d.question;
      if (capAns) capAns.value = "";
    } catch (_) {}
  }

  function renderRateGrid() {
    if (!grid || !cachedCategories.length) return;
    grid.innerHTML = "";
    if (newCatSel) {
      const prevCat = newCatSel.value;
      newCatSel.innerHTML = "";
      cachedCategories.forEach((c) => {
        const o = document.createElement("option");
        o.value = String(c.categoryId);
        o.textContent = c.categoryTitle;
        newCatSel.appendChild(o);
      });
      if (prevCat) newCatSel.value = prevCat;
    }

    cachedCategories.forEach((cat) => {
      const card = document.createElement("div");
      card.className = "rate-cat-card";
      card.setAttribute("data-rate-cat", "");
      card.style.cssText = "background:#fff;border-radius:14px;overflow:hidden;box-shadow:0 4px 16px rgba(7,26,75,0.08);border:1px solid #e2e8f0;";

      const hdr = document.createElement("div");
      hdr.style.cssText = "background:#071a4b;color:#facc15;padding:12px 16px;font-weight:800;font-size:1rem;display:flex;justify-content:space-between;align-items:center;";
      const titleSpan = document.createElement("span");
      titleSpan.textContent = cat.categoryTitle;
      const feeSpan = document.createElement("span");
      feeSpan.style.cssText = "font-size:0.76rem;color:#e2e8f0;font-weight:600;";
      feeSpan.textContent = editMode ? "Edit Mode" : "दुकान शुल्क";
      hdr.appendChild(titleSpan);
      hdr.appendChild(feeSpan);

      const tbl = document.createElement("table");
      tbl.style.cssText = "width:100%;border-collapse:collapse;font-size:0.9rem;";
      const tbody = document.createElement("tbody");

      (cat.items || []).forEach((item) => {
        const tr = document.createElement("tr");
        tr.setAttribute("data-rate-row", "");
        if (editMode) tr.setAttribute("data-rate-edit-row", "");
        tr.style.borderBottom = "1px solid #e2e8f0";

        if (editMode && isAdmin && adminRole === "owner" && pageVerifiedOwner) {
          const td1 = document.createElement("td");
          td1.style.padding = "7px 8px";
          const nameInp = document.createElement("input");
          nameInp.type = "text";
          nameInp.value = item.serviceName;
          nameInp.style.cssText = "width:100%;padding:5px 7px;border:1px solid #cbd5e1;border-radius:6px;font-weight:600;font-size:0.84rem;";
          td1.appendChild(nameInp);

          const td2 = document.createElement("td");
          td2.style.cssText = "padding:7px 8px;white-space:nowrap;text-align:right;";
          const priceInp = document.createElement("input");
          priceInp.type = "text";
          priceInp.value = item.priceText;
          priceInp.style.cssText = "width:84px;padding:5px 7px;border:1px solid #cbd5e1;border-radius:6px;font-weight:800;color:#071a4b;font-size:0.84rem;margin-right:4px;";
          const saveBtn = document.createElement("button");
          saveBtn.type = "button";
          saveBtn.textContent = "💾";
          saveBtn.title = "Save Rate";
          saveBtn.style.cssText = "background:#16a34a;color:#fff;border:none;padding:5px 8px;border-radius:6px;cursor:pointer;font-weight:700;margin-right:3px;";
          saveBtn.addEventListener("click", async () => {
            saveBtn.disabled = true;
            try {
              const r = await fetch(`/api/admin/rates/${encodeURIComponent(item.id)}`, {
                method: "PATCH",
                credentials: "same-origin",
                headers: admHeaders({ "Content-Type": "application/json" }),
                body: JSON.stringify({ serviceName: nameInp.value.trim(), priceText: priceInp.value.trim() })
              });
              const d = await r.json();
              if (!r.ok) throw new Error(d.error || "Update विफल");
              item.serviceName = d.data.serviceName;
              item.priceText = d.data.priceText;
              setPageMsg(`✅ "${item.serviceName}" का नया रेट (${item.priceText}) सेव हो गया!`);
            } catch (err) {
              setPageMsg(err.message || "Update error", true);
            } finally {
              saveBtn.disabled = false;
            }
          });
          td2.appendChild(priceInp);
          td2.appendChild(saveBtn);

          if (adminRole === "owner") {
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "🗑️";
            delBtn.title = "Delete Rate";
            delBtn.style.cssText = "background:#dc2626;color:#fff;border:none;padding:5px 8px;border-radius:6px;cursor:pointer;font-weight:700;";
            delBtn.addEventListener("click", async () => {
              if (!confirm(`क्या आप "${item.serviceName}" हटाना चाहते हैं?`)) return;
              const r = await fetch(`/api/admin/rates/${encodeURIComponent(item.id)}`, {
                method: "DELETE",
                credentials: "same-origin",
                headers: admHeaders()
              });
              if (r.ok) {
                setPageMsg(`🗑️ "${item.serviceName}" हटाया गया।`);
                await fetchRatesAndRender();
              } else {
                const d = await r.json().catch(() => ({}));
                setPageMsg(d.error || "Delete विफल", true);
              }
            });
            td2.appendChild(delBtn);
          }
          tr.appendChild(td1);
          tr.appendChild(td2);
        } else {
          const td1 = document.createElement("td");
          td1.style.cssText = "padding:10px 14px;font-weight:600;color:#0f172a;";
          td1.textContent = item.serviceName;
          const td2 = document.createElement("td");
          td2.style.cssText = "padding:10px 14px;font-weight:800;color:#071a4b;text-align:right;white-space:nowrap;";
          td2.textContent = item.priceText;
          tr.appendChild(td1);
          tr.appendChild(td2);
        }
        tbody.appendChild(tr);
      });

      tbl.appendChild(tbody);
      card.appendChild(hdr);
      card.appendChild(tbl);
      grid.appendChild(card);
    });
    applyRateFilter();
  }

  async function fetchRatesAndRender() {
    if (!grid) return;
    try {
      const r = await fetch("/api/rates");
      if (!r.ok) return;
      const data = await r.json();
      if (Array.isArray(data.categories) && data.categories.length) {
        cachedCategories = data.categories;
        renderRateGrid();
      }
    } catch (_) {}
  }

  async function syncAdminSession() {
    if (!grid) return;
    try {
      const r = await fetch("/api/admin/session", { credentials: "same-origin", headers: admHeaders() });
      if (!r.ok) {
        if (adminBar) adminBar.style.display = "none";
        return;
      }
      const d = await r.json();
      isAdmin = Boolean(d.authenticated);
      adminRole = d.role || null;
      if (isAdmin && adminRole === "owner") {
        if (adminBar) adminBar.style.display = "block";
        if (pageVerifiedOwner) {
          if (loginToggleBtn) loginToggleBtn.style.display = "none";
          if (loginBox) loginBox.style.display = "none";
          if (editModeBtn) editModeBtn.style.display = "inline-block";
        } else {
          if (loginToggleBtn) loginToggleBtn.style.display = "inline-block";
          if (editModeBtn) editModeBtn.style.display = "none";
          if (addForm) addForm.style.display = "none";
        }
      } else {
        isAdmin = false;
        adminRole = null;
        pageVerifiedOwner = false;
        editMode = false;
        if (adminBar) adminBar.style.display = "none";
        if (loginToggleBtn) loginToggleBtn.style.display = "none";
        if (loginBox) loginBox.style.display = "none";
        if (editModeBtn) editModeBtn.style.display = "none";
        if (addForm) addForm.style.display = "none";
      }
    } catch (_) {
      if (adminBar) adminBar.style.display = "none";
    }
  }

  if (loginToggleBtn && loginBox) {
    loginToggleBtn.addEventListener("click", () => {
      const open = loginBox.style.display === "none";
      loginBox.style.display = open ? "block" : "none";
      if (open) loadRateCap();
    });
  }
  if (capRefresh) capRefresh.addEventListener("click", loadRateCap);

  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (loginAlert) { loginAlert.textContent = ""; }
      try {
        const r = await fetch("/api/admin/login", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            password: document.getElementById("rateAdminPass")?.value || "",
            totpCode: (document.getElementById("rateAdminTotp")?.value || "").trim(),
            captchaId: rateCapId,
            captchaAnswer: capAns?.value || ""
          })
        });
        const d = await r.json();
        if (!r.ok) {
          loadRateCap();
          if (loginAlert) { loginAlert.style.color = "#dc2626"; loginAlert.textContent = d.error || "Login विफल रहा।"; }
          return;
        }
        setAdmToken(d.token);
        isAdmin = true;
        adminRole = d.role || "staff";
        if (adminRole !== "owner") {
          editMode = false;
          if (loginBox) loginBox.style.display = "none";
          if (loginToggleBtn) loginToggleBtn.style.display = "none";
          if (editModeBtn) editModeBtn.style.display = "none";
          if (addForm) addForm.style.display = "none";
          setPageMsg("🔒 केवल मुख्य Admin (Owner) ही रेट लिस्ट एडिट कर सकते हैं (Staff को अनुमति नहीं है)।", true);
          renderRateGrid();
          return;
        }
        pageVerifiedOwner = true;
        editMode = true;
        if (adminBar) adminBar.style.display = "block";
        if (loginBox) loginBox.style.display = "none";
        if (loginToggleBtn) loginToggleBtn.style.display = "none";
        if (editModeBtn) {
          editModeBtn.style.display = "inline-block";
          editModeBtn.textContent = "✏️ Edit Mode: ON (Click to Close)";
          editModeBtn.style.background = "#eab308";
          editModeBtn.style.color = "#071a4b";
        }
        if (addForm) addForm.style.display = "grid";
        setPageMsg("✅ Owner Admin Login सफल! अब आप नीचे किसी भी सेवा का नाम व रेट सीधे बदलकर 💾 सेव कर सकते हैं।");
        renderRateGrid();
      } catch (_) {
        if (loginAlert) { loginAlert.style.color = "#dc2626"; loginAlert.textContent = "Backend server चालू नहीं है। कृपया टर्मिनल में 'node server.js' चलाएँ।"; }
      }
    });
  }

  if (editModeBtn) {
    editModeBtn.addEventListener("click", () => {
      if (!isAdmin || adminRole !== "owner" || !pageVerifiedOwner) return;
      editMode = !editMode;
      editModeBtn.textContent = editMode ? "✏️ Edit Mode: ON (Click to Close)" : "✏️ Edit Mode: OFF";
      editModeBtn.style.background = editMode ? "#eab308" : "#16a34a";
      editModeBtn.style.color = editMode ? "#071a4b" : "#fff";
      if (addForm) addForm.style.display = editMode ? "grid" : "none";
      renderRateGrid();
    });
  }

  if (addForm) {
    addForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const catId = Number(newCatSel?.value || 1);
      const catTitle = newCatSel?.options[newCatSel.selectedIndex]?.textContent || "";
      const serviceName = document.getElementById("ratePageNewName")?.value.trim() || "";
      const priceText = document.getElementById("ratePageNewPrice")?.value.trim() || "";
      if (!serviceName || !priceText) return;
      try {
        const r = await fetch("/api/admin/rates", {
          method: "POST",
          credentials: "same-origin",
          headers: admHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ categoryId: catId, categoryTitle: catTitle, serviceName, priceText })
        });
        const d = await r.json();
        if (!r.ok) throw new Error(d.error || "जोड़ने में त्रुटि");
        document.getElementById("ratePageNewName").value = "";
        document.getElementById("ratePageNewPrice").value = "";
        setPageMsg(`✅ "${d.data.serviceName}" (${d.data.priceText}) जुड़ गया!`);
        await fetchRatesAndRender();
      } catch (err) {
        setPageMsg(err.message || "Error", true);
      }
    });
  }

  if (grid) {
    syncAdminSession().then(fetchRatesAndRender);
  }
})();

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

// ==================== TOP MULTI-SEARCH & JUMP ON SERVICES PAGE ====================
(() => {
  document.querySelectorAll(".catalog-search-top").forEach((inp) => {
    const targetId = inp.getAttribute("data-filter-target");
    const jumpSec = inp.getAttribute("data-jump-sec");
    // Live filtering is handled by [data-filter-target] -> renderCatalogGrid
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        const sec = document.getElementById(jumpSec);
        if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });
  document.querySelectorAll("[data-jump-btn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sec = document.getElementById(btn.getAttribute("data-jump-btn"));
      if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });
})();



// ==================== LOAD ADMIN-UPLOADED REAL SHOP PRODUCTS (ACCESSORIES & WEDDING CARDS) ====================
(async function loadDynamicShopProducts() {
  if (typeof FULL_CATALOGS === "undefined" || typeof renderCatalogGrid !== "function") return;
  try {
    const res = await fetch("/api/shop-products");
    if (!res.ok) return;
    const json = await res.json();
    const list = json.data || [];
    if (!list.length) return;
    const touched = new Set();
    list.forEach((p) => {
      const arr = FULL_CATALOGS[p.category];
      if (!Array.isArray(arr)) return;
      touched.add(p.category);
      if (typeof p.replaceIndex === "number" && p.replaceIndex >= 0 && p.replaceIndex < arr.length) {
        arr[p.replaceIndex] = {
          ...arr[p.replaceIndex],
          name: p.name || arr[p.replaceIndex].name,
          img: p.img
        };
      } else {
        arr.unshift({
          name: p.name,
          img: p.img
        });
      }
    });
    touched.forEach((cat) => renderCatalogGrid(cat));

    const galGrid = document.getElementById("galleryPhotoGrid");
    if (galGrid) {
      list.forEach((p) => {
        const card = document.createElement("div");
        card.className = "photo-card";
        const imgWrap = document.createElement("div");
        imgWrap.className = "photo-card-img";
        const img = document.createElement("img");
        img.src = p.img;
        img.alt = p.name;
        img.loading = "lazy";
        imgWrap.appendChild(img);
        const body = document.createElement("div");
        body.className = "photo-card-body";
        const h4 = document.createElement("h4");
        h4.textContent = p.name;
        const btn = document.createElement("button");
        btn.className = "btn-inquiry-sm";
        btn.textContent = "Inquiry";
        btn.addEventListener("click", () => openWhatsAppInquiry(p.name));
        body.appendChild(h4);
        body.appendChild(btn);
        card.appendChild(imgWrap);
        card.appendChild(body);
        galGrid.prepend(card);
      });
    }
  } catch (_) {}
})();
