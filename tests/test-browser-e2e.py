#!/usr/bin/env python3
"""
Suraj Infotech — Real Headless Chrome (Selenium) UI, DOM & Responsive Audit
Uses file:// URLs (since VM Chrome policy blocks http://localhost) to verify:
1. All 12 HTML pages render real content on Desktop (1440x900) with 0 uncaught JS errors.
2. All 12 HTML pages render on Mobile (375x812) with 0 horizontal overflow (scrollWidth <= clientWidth + 2).
3. Mobile hamburger menu (#mobileMenuBtn) toggles #navLinks.open in real Chrome.
4. Customer Portal tabs (#tabRegister, #forgotPassLink, #backToLoginBtn) switch cleanly.
5. Admin Dashboard includes #rotateVaultKeyBtn, #setup2faBtn, #downloadEncBackupBtn, #restoreEncBtn.
"""
from pathlib import Path
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"

PAGES = [
    ("index.html", "Suraj Infotech"),
    ("services.html", "Suraj Infotech"),
    ("mobile-repairing.html", "Suraj Infotech"),
    ("portals.html", "Suraj Infotech"),
    ("mobile-accessories.html", "Suraj Infotech"),
    ("wedding-cards.html", "Suraj Infotech"),
    ("rates-documents.html", "Suraj Infotech"),
    ("gallery.html", "Suraj Infotech"),
    ("policies.html", "Suraj Infotech"),
    ("customer.html", "Suraj Infotech"),
    ("suraj-portal-9x7k.html", "Suraj"),
    ("404.html", "404"),
]


def check_js_errors(driver, page_name: str):
    logs = driver.get_log("browser")
    # Ignore expected fetch('/api/...') network/CORS errors when running in file:// mode
    bad = [
        l for l in logs
        if l.get("level") == "SEVERE"
        and "favicon.ico" not in l.get("message", "")
        and "Failed to fetch" not in l.get("message", "")
        and "ERR_FILE_NOT_FOUND" not in l.get("message", "")
        and "Access to fetch" not in l.get("message", "")
        and "net::ERR_" not in l.get("message", "")
    ]
    assert not bad, f"Unexpected JS console errors on {page_name}: {bad}"


def main():
    opts = webdriver.ChromeOptions()
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.set_capability("goog:loggingPrefs", {"browser": "ALL"})
    driver = webdriver.Chrome(options=opts)
    wait = WebDriverWait(driver, 10)

    try:
        # 1. Desktop (1440x900)
        driver.set_window_size(1440, 900)
        for fname, expected_text in PAGES:
            url = (PUBLIC / fname).resolve().as_uri()
            driver.get(url)
            wait.until(lambda d: d.execute_script("return document.readyState") == "complete")
            body_text = driver.find_element(By.TAG_NAME, "body").text.strip()
            assert expected_text.lower() in (driver.title + " " + body_text).lower(), (
                f"Expected {expected_text!r} missing on {fname}"
            )
            check_js_errors(driver, fname)
        print("  [PASS] 01. Desktop (1440x900): All 12 HTML pages rendered with 0 JS errors")

        # 2. Mobile (375x812) via CDP Emulation
        driver.execute_cdp_cmd(
            "Emulation.setDeviceMetricsOverride",
            {"width": 375, "height": 812, "deviceScaleFactor": 2, "mobile": True},
        )
        for fname, _ in PAGES:
            url = (PUBLIC / fname).resolve().as_uri()
            driver.get(url)
            wait.until(lambda d: d.execute_script("return document.readyState") == "complete")
            overflow = driver.execute_script(
                "return document.documentElement.scrollWidth - document.documentElement.clientWidth;"
            )
            assert overflow <= 2, f"Mobile horizontal overflow on {fname}: {overflow}px"
            check_js_errors(driver, fname)
        print("  [PASS] 02. Mobile (375x812): All 12 HTML pages responsive with 0 horizontal overflow")

        # 3. Homepage Mobile Hamburger Menu Toggle
        driver.get((PUBLIC / "index.html").resolve().as_uri())
        menu_btn = wait.until(EC.element_to_be_clickable((By.ID, "mobileMenuBtn")))
        menu_btn.click()
        assert "open" in driver.find_element(By.ID, "navLinks").get_attribute("class")
        menu_btn.click()
        assert "open" not in driver.find_element(By.ID, "navLinks").get_attribute("class")
        print("  [PASS] 03. Homepage mobile hamburger menu (#mobileMenuBtn) toggles cleanly")

        # 4. Customer Portal Interactive Tabs
        driver.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})
        driver.set_window_size(1440, 900)
        driver.get((PUBLIC / "customer.html").resolve().as_uri())
        wait.until(EC.element_to_be_clickable((By.ID, "tabRegister"))).click()
        assert driver.find_element(By.ID, "custRegisterForm").is_displayed()
        wait.until(EC.element_to_be_clickable((By.ID, "tabLogin"))).click()
        assert driver.find_element(By.ID, "custLoginForm").is_displayed()
        wait.until(EC.element_to_be_clickable((By.ID, "forgotPassLink"))).click()
        assert driver.find_element(By.ID, "custForgotBox").is_displayed()
        wait.until(EC.element_to_be_clickable((By.ID, "backToLoginBtn"))).click()
        assert driver.find_element(By.ID, "custLoginForm").is_displayed()
        print("  [PASS] 04. Customer Portal Login/Register/Forgot-Password tabs switch cleanly")

        # 5. Admin Portal Security & Vault Controls DOM Verification
        driver.get((PUBLIC / "suraj-portal-9x7k.html").resolve().as_uri())
        wait.until(lambda d: d.execute_script("return document.readyState") == "complete")
        for btn_id in ["loginSubmitBtn", "downloadFullBackupBtn", "downloadEncBackupBtn", "restoreEncBtn", "setup2faBtn", "rotateVaultKeyBtn"]:
            assert driver.find_element(By.ID, btn_id) is not None, f"Missing button #{btn_id}"
        print("  [PASS] 05. Admin Dashboard security, backup & Vault Key Rotate buttons verified")

        # 6. Rate List page: Edit controls hidden for customers/visitors
        driver.get((PUBLIC / "rates-documents.html").resolve().as_uri())
        wait.until(lambda d: d.execute_script("return document.readyState") == "complete")
        for hidden_id in ["rateAdminBar", "rateAdminLoginToggleBtn", "rateEditModeBtn", "ratePageAddForm"]:
            assert not driver.find_element(By.ID, hidden_id).is_displayed(), f"#{hidden_id} must be hidden for non-admins!"
        print("  [PASS] 06. Rate List edit & add buttons are completely hidden from customers/visitors")

        print("\nALL 5/5 REAL CHROME BROWSER UI & RESPONSIVE TESTS PASSED!")
    finally:
        driver.quit()


if __name__ == "__main__":
    main()
