"""Optional Playwright checks for the private test instance in verify_release.py."""
import sys

from playwright.sync_api import expect, sync_playwright


def check_viewport(page, url, width):
    page.set_viewport_size({"width": width, "height": 850})
    page.route("**/api/update/check*", lambda route: route.fulfill(json={"ok": True}))
    page.goto(url)
    if width < 700:
        page.locator("#sideToggleBtn").click()
    page.locator('[data-nav="settings"]').first.click()
    page.locator('[data-cat="security"]').click()
    limit = page.locator('[data-tx="max_chars"]')
    before = limit.input_value()
    saved = page.request.get(url + "/api/bootstrap").json()["config"]
    direct = page.locator('#prefsPane [data-permission="true"]')
    standard = page.locator('#prefsPane [data-permission="false"]')
    expect(standard).to_have_attribute("aria-checked", "true")
    direct.click()
    expect(direct).to_have_attribute("aria-checked", "true")
    if page.evaluate("document.documentElement.scrollWidth > innerWidth"):
        raise RuntimeError(f"permission selector overflow at {width}")
    limit.fill("17123")
    page.locator('[data-sb="save"]').click()
    expect(page.get_by_role("dialog")).to_contain_text("17123")
    expect(page.get_by_role("dialog")).to_contain_text("标准分级确认 → 全部允许（读写）")
    expect(page.locator("#view-settings")).to_have_js_property("inert", True)
    page.locator('[data-c="no"]').click()
    expect(page.locator("#view-settings")).to_have_js_property("inert", False)
    expect(limit).to_have_value("17123")
    expect(page.get_by_role("dialog")).to_have_count(0)
    current = page.request.get(url + "/api/bootstrap").json()["config"]
    if current["revision"] != saved["revision"] or current["max_chars"] != saved["max_chars"]:
        raise RuntimeError("cancelled preview changed saved settings")
    page.locator('[data-sb="save"]').click()
    page.locator('[data-c="yes"]').click()
    expect(page.locator("#configPhase")).to_contain_text("待应用")
    def running_mode():
        return page.request.get(url + "/api/status?public=0&clash=0").json()["status"]["configuration"]["no_confirm"]

    if running_mode() is not False or not page.request.get(url + "/api/bootstrap").json()["config"]["no_confirm"]:
        raise RuntimeError("permission mode was not saved separately from the running mode")
    if width > 700:
        page.locator("#applyPending").click()
        expect(page.get_by_role("dialog")).to_contain_text("单次输出上限")
        page.locator('[data-c="yes"]').click()
        expect(page.locator("#configPhase")).to_contain_text("网关已确认", timeout=18000)
        if not running_mode():
            raise RuntimeError("gateway did not switch to direct mode")
    page.locator("#undoSettings").click()
    page.locator('[data-c="yes"]').click()
    expect(limit).to_have_value(before, timeout=18000)
    restored = page.request.get(url + "/api/bootstrap").json()["config"]
    expect(standard).to_have_attribute("aria-checked", "true")
    if running_mode() is not False or restored["no_confirm"] or restored["max_chars"] != saved["max_chars"] or restored["can_undo"]:
        raise RuntimeError("undo did not restore the saved setting or was replayable")
    expect(page.locator("#configPhase")).to_contain_text("网关已确认")
    page.locator('[data-cat="grants"]').click()
    page.locator("[data-grant-create]").click()
    page.locator("#grantName").fill("文档审阅")
    page.locator("#grantFiles").set_input_files(
        {"name": "sample.txt", "mimeType": "text/plain", "buffer": b"sample"})
    page.locator("#grantPreview").click()
    page.locator('[data-c="yes"]').click()
    expect(page.locator("[data-copy-grant]")).to_have_count(1)
    page.get_by_role("button", name="完成", exact=True).click()
    expect(page.locator("#grantList")).to_contain_text("sample.txt")
    if page.evaluate("document.documentElement.scrollWidth > innerWidth"):
        raise RuntimeError(f"horizontal overflow at {width}")
    page.locator("[data-revoke]").click()
    page.locator('[data-c="yes"]').click()
    expect(page.locator("#grantList")).to_contain_text("暂无有效授权")
    action = "apply and restart" if width > 700 else "save only"
    print(f"PASS browser {width}px preview, cancel, {action}, undo, issue and revoke")


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        errors = []
        for width in (1440, 390):
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.set_default_timeout(8000)
            check_viewport(page, sys.argv[1], width)
            page.close()
        browser.close()
        if errors:
            raise RuntimeError(errors)
