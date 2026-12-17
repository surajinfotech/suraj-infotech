# Suraj Infotech — Website Project (VS Code Setup Guide)

## Folder Structure
```text
suraj-infotech-website/
├── index.html          (Homepage HTML)
├── css/
│   └── style.css       (Navy Blue, White & Yellow Design + Responsive CSS)
├── js/
│   └── script.js       (Menu, WhatsApp Inquiry, Service Modals)
├── images/             (All Shop, Service, Accessories & Wedding Card Images)
└── README.md           (Setup Guide)
```

## VS Code में चलाने के आसान चरण
1. इस ZIP फाइल को Extract (Unzip) करें।
2. **VS Code** खोलें -> `File` -> `Open Folder` -> `suraj-infotech-website` फोल्डर चुनें।
3. **अपना Phone Number और Address जोड़ें:**
   - `index.html` में `+91-XXXXXXXXXX` और `[अपनी दुकान का पूरा पता...]` को अपने असली नंबर व पते से बदलें।
   - `js/script.js` में ऊपर `SHOP_CONFIG` के अंदर `whatsappNumber: "91XXXXXXXXXX"` की जगह अपना 10-अंकों का WhatsApp नंबर `91` के साथ लिखें।
4. VS Code में **Live Server** Extension से `index.html` पर Right-Click करके **"Open with Live Server"** पर क्लिक करें (या सीधे `index.html` को ब्राउज़र में खोलें)।
