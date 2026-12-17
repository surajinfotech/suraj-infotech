(function () {
  const grid = document.getElementById("noticeBoardGrid");
  if (!grid) return;

  function makeEl(tag, styleText, text) {
    const el = document.createElement(tag);
    if (styleText) el.style.cssText = styleText;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  async function loadNotices() {
    try {
      const res = await fetch("/api/notices");
      const payload = await res.json();
      const list = Array.isArray(payload.data) ? payload.data : [];
      grid.replaceChildren();
      if (!list.length) {
        grid.appendChild(
          makeEl(
            "p",
            "color:#64748b;grid-column:1/-1;text-align:center;background:#fff;padding:28px;border-radius:14px;border:1px solid #e2e8f0;",
            "अभी कोई सक्रिय फॉर्म नोटिस प्रकाशित नहीं किया गया है।"
          )
        );
        return;
      }
      for (const item of list) {
        const card = makeEl(
          "article",
          "background:#fff;border-radius:14px;border:1px solid #e2e8f0;border-top:4px solid #071a4b;box-shadow:0 4px 14px rgba(7,26,75,0.08);overflow:hidden;display:flex;flex-direction:column;"
        );
        if (item.img && /^uploads\/notices\/[a-zA-Z0-9._-]+$/.test(item.img)) {
          const img = document.createElement("img");
          img.src = "/" + item.img;
          img.alt = item.title || "Notice poster";
          img.loading = "lazy";
          img.style.cssText = "width:100%;max-height:260px;object-fit:cover;border-bottom:1px solid #e2e8f0;background:#f8fafc;";
          card.appendChild(img);
        }
        const body = makeEl("div", "padding:16px;display:flex;flex-direction:column;gap:10px;flex:1;");
        const titleEl = makeEl("h3", "margin:0;color:#071a4b;font-size:1.08rem;line-height:1.35;", item.title || "नोटिस");
        body.appendChild(titleEl);

        if (item.lastDate) {
          const badge = makeEl(
            "span",
            "display:inline-block;align-self:flex-start;background:#fef3c7;color:#92400e;border:1px solid #f59e0b;border-radius:999px;padding:3px 10px;font-size:0.78rem;font-weight:700;",
            "अंतिम तिथि: " + item.lastDate
          );
          body.appendChild(badge);
        }

        if (item.documentsRequired) {
          const docBox = makeEl(
            "div",
            "background:#f0f9ff;border:1px solid #bae6fd;border-radius:10px;padding:10px 12px;font-size:0.86rem;color:#0f172a;white-space:pre-line;"
          );
          const docHead = makeEl("strong", "display:block;color:#0369a1;margin-bottom:4px;", "आवश्यक दस्तावेज़:");
          docBox.appendChild(docHead);
          docBox.appendChild(document.createTextNode(item.documentsRequired));
          body.appendChild(docBox);
        }

        if (item.description) {
          const desc = makeEl(
            "p",
            "margin:0;color:#334155;font-size:0.88rem;line-height:1.5;white-space:pre-line;",
            item.description
          );
          body.appendChild(desc);
        }

        const footer = makeEl("div", "margin-top:auto;padding-top:8px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;");
        const dateLabel = item.createdAt ? String(item.createdAt).slice(0, 10) : "";
        footer.appendChild(makeEl("span", "font-size:0.75rem;color:#64748b;", dateLabel));

        const waLink = document.createElement("a");
        const waMsg = encodeURIComponent(`नमस्ते Suraj Infotech, मुझे Notice Board के "${item.title || "फॉर्म"}" के बारे में जानकारी चाहिए।`);
        waLink.href = `https://wa.me/917868829867?text=${waMsg}`;
        waLink.target = "_blank";
        waLink.rel = "noopener noreferrer";
        waLink.className = "btn-inquiry-sm";
        waLink.style.textDecoration = "none";
        waLink.textContent = "💬 WhatsApp पर पूछें";
        footer.appendChild(waLink);

        body.appendChild(footer);
        card.appendChild(body);
        grid.appendChild(card);
      }
    } catch (_) {
      grid.replaceChildren(
        makeEl("p", "color:#dc2626;grid-column:1/-1;text-align:center;", "नोटिस लोड करने में समस्या आई। कृपया पुनः प्रयास करें।")
      );
    }
  }

  loadNotices();
})();
