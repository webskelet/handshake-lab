/* İsteğe bağlı arayüz akış testi: yükleme, form geçişleri, iş sonucu, silme ve dışa aktarma. */
const { chromium } = require("playwright-core");
const fs = require("fs");

const BASE = process.env.UI_BASE || "http://127.0.0.1:8771";
const CHROME =
  process.env.CHROME_PATH || "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";

function assert(condition, message) {
  if (!condition) throw new Error("ASSERT: " + message);
}

function hcLine({ kind = "02", bssid, essid, ch = "a" }) {
  const essidHex = Buffer.from(essid, "utf8").toString("hex");
  const mic = ch.repeat(32);
  if (kind === "01") return `WPA*01*${mic}*${bssid}*001122334455*${essidHex}***00`;
  return `WPA*02*${mic}*${bssid}*001122334455*${essidHex}*${ch.repeat(64)}*${ch.repeat(100)}*00`;
}

async function waitToast(page, text, timeout = 8000) {
  await page.locator(".toast", { hasText: text }).first().waitFor({ state: "visible", timeout });
}

async function main() {
  const browser = await chromium.launch({
    executablePath: CHROME,
    headless: true,
    args: ["--no-sandbox", "--disable-gpu"],
  });
  const errors = [];
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    locale: "tr-TR",
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const page = await context.newPage();
  page.on("pageerror", (error) => errors.push("PAGEERROR " + error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push("CONSOLE " + message.text());
  });
  await page.goto(BASE, { waitUntil: "domcontentloaded" });
  await page.waitForSelector(".capture-card", { timeout: 7000 });
  await page.waitForTimeout(400);

  const initialCaptureCount = await page.locator(".capture-card").count();
  const initialWordlists = await page.locator("#wordlist-manager-list .library-item").count();
  const initialRules = await page.locator("#rule-manager-list .library-item").count();

  // Geçersiz yakalama yüklemesi istemci tarafında yakalanır.
  {
    const chooserPromise = page.waitForEvent("filechooser");
    await page.locator("#btn-upload-capture").click();
    const chooser = await chooserPromise;
    await chooser.setFiles({ name: "notlar.exe", mimeType: "application/octet-stream", buffer: Buffer.from("abc") });
    await waitToast(page, "Yakalama eklenemedi");
    assert((await page.locator(".capture-card").count()) === initialCaptureCount, "geçersiz yakalama eklenmemeli");
  }

  // Kelime listesi yükle
  await page.locator('.nav-link[data-view="lists"]').click();
  await page.waitForTimeout(250);
  {
    const chooserPromise = page.waitForEvent("filechooser");
    await page.locator("#btn-upload-wordlist").click();
    const chooser = await chooserPromise;
    await chooser.setFiles({
      name: "kullanici.txt",
      mimeType: "text/plain",
      buffer: Buffer.from("yanlis\n12345678\nbaskaaday\n"),
    });
    await waitToast(page, "Kelime listesi eklendi");
    await page.waitForFunction(
      (before) => document.querySelectorAll("#wordlist-manager-list .library-item").length > before,
      initialWordlists,
      { timeout: 6000 }
    );
  }
  assert(
    (await page.locator("#wordlist-manager-list .library-item", { hasText: "kullanici.txt" }).count()) === 1,
    "yüklenen kelime listesi görünmeli"
  );

  // Kural yükle
  {
    const chooserPromise = page.waitForEvent("filechooser");
    await page.locator("#btn-upload-rule").click();
    const chooser = await chooserPromise;
    await chooser.setFiles({ name: "ozel.rule", mimeType: "text/plain", buffer: Buffer.from(":\nc\n$1\n") });
    await waitToast(page, "Kural eklendi");
    await page.waitForFunction(
      (before) => document.querySelectorAll("#rule-manager-list .library-item").length > before,
      initialRules,
      { timeout: 6000 }
    );
  }

  // Çalışma masasında yüklenen liste seçili gelmeli; Hashcat + kural görünür olmalı.
  await page.locator('.nav-link[data-view="desk"]').click();
  await page.waitForTimeout(300);
  assert(
    (await page.locator("#wordlist-select").inputValue()).startsWith("w_"),
    "yüklenen kelime listesi formda seçili olmalı"
  );
  await page.locator('#method-segment [data-method="hashcat"]').click();
  await page.waitForTimeout(200);
  assert(await page.locator("#rule-field").isVisible(), "Hashcat seçilince kural alanı görünmeli");
  const ruleOptions = await page.locator("#rule-select option").allInnerTexts();
  assert(ruleOptions.some((text) => text.includes("ozel.rule")), "yüklenen kural seçeneklerde olmalı");
  await page.locator("#rule-select").selectOption({ label: ruleOptions.find((text) => text.includes("ozel.rule")) });
  await page.waitForTimeout(150);
  assert((await page.locator("#job-summary").innerText()).includes("ozel.rule"), "kural özeti gösterilmeli");

  // Yeni HC22000 yakalaması yükle, otomatik analiz ve otomatik hedef seçimi.
  const bssid = "021122334455";
  const essid = "UI Testi Ağı";
  const captureContent = Buffer.from(
    [hcLine({ bssid, essid, ch: "a" }), hcLine({ kind: "01", bssid, essid, ch: "c" })].join("\n") + "\n",
    "utf8"
  );
  {
    const chooserPromise = page.waitForEvent("filechooser");
    await page.locator("#btn-upload-capture").click();
    const chooser = await chooserPromise;
    await chooser.setFiles({ name: "ui-testi.hc22000", mimeType: "application/octet-stream", buffer: captureContent });
    await waitToast(page, "Yakalama eklendi");
    await page.waitForFunction(
      (before) => document.querySelectorAll(".capture-card").length > before,
      initialCaptureCount,
      { timeout: 8000 }
    );
    await waitToast(page, "kullanılabilir hedef bulundu");
  }
  await page.waitForFunction(
    () => {
      const card = Array.from(document.querySelectorAll(".capture-card")).find((item) =>
        item.textContent.includes("ui-testi.hc22000")
      );
      return Boolean(card && card.classList.contains("is-selected") && card.querySelector(".network-row"));
    },
    null,
    { timeout: 8000 }
  );
  console.log("NEW_TARGET", (await page.locator("#target-card").innerText()).replace(/\n/g, " | "));
  assert((await page.locator("#target-card").innerText()).includes(essid), "yeni ağ hedef seçilmeli");

  // Maske geçersiz/geçerli doğrulaması.
  await page.locator('#mode-segment [data-mode="mask"]').click();
  await page.waitForTimeout(200);
  assert(await page.locator("#mask-field").isVisible(), "maske alanı görünmeli");
  assert((await page.locator('#method-segment [data-method="hashcat"]').getAttribute("aria-pressed")) === "true", "maske Hashcat'e geçmeli");
  await page.locator("#mask-input").fill("?d?d?x");
  await page.waitForTimeout(200);
  assert(await page.locator("#btn-start").isDisabled(), "geçersiz maskede başlat disabled olmalı");
  assert((await page.locator("#job-summary").innerText()).includes("Geçersiz maske"), "geçersiz maske özeti görünmeli");
  await page.locator("#mask-input").fill("?d?d?d?d");
  await page.waitForTimeout(200);
  assert(!(await page.locator("#btn-start").isDisabled()), "geçerli maskede başlat etkin olmalı");
  assert((await page.locator("#job-summary").innerText()).includes("10.000 aday"), "aday sayısı hesaplanmalı");

  // Kelime listesi moduna dön; kural hâlâ Hashcat için görünür olmalı.
  await page.locator('#mode-segment [data-mode="wordlist"]').click();
  await page.waitForTimeout(200);
  assert(await page.locator("#rule-field").isVisible(), "Hashcat kelime listesi modunda kural görünmeli");

  // Yeni işi başlat; bulunan parolayı göster ve panoya kopyala.
  const beforeJobs = await page.locator(".job-item").count();
  await page.locator("#btn-start").click();
  await page.waitForFunction(
    (before) => document.querySelectorAll(".job-item").length > before,
    beforeJobs,
    { timeout: 7000 }
  );
  await page.waitForFunction(
    () => {
      const detail = document.querySelector("#job-detail");
      return detail && detail.textContent.includes("Bulundu") && detail.textContent.includes("ui-testi.hc22000");
    },
    null,
    { timeout: 9000 }
  );
  const jobItemCount = await page.locator(".job-item").count();
  assert((await page.locator("#job-detail").innerText()).includes("UI Testi Ağı"), "iş hedefi yeni ağ olmalı");
  const detailButtons = page.locator("#job-detail .result-actions .btn");
  await detailButtons.first().click();
  await page.waitForTimeout(200);
  const shownKey = await page.locator("#job-detail .result-text").innerText();
  assert(shownKey === "yeni-parola-42", "bulunan parola gösterilmeli, gelen: " + shownKey);
  await page.locator("#job-detail .result-actions .btn").nth(1).click();
  await waitToast(page, "Parola kopyalandı");
  let clipboard = "";
  try {
    clipboard = await page.evaluate(() => navigator.clipboard.readText());
  } catch (error) {
    clipboard = "";
  }
  console.log("CLIPBOARD", clipboard);

  // İşi sil (onay diyaloğu).
  await page.locator("#job-detail .detail-actions .icon-btn.is-danger").click();
  await page.locator("#confirm-dialog").waitFor({ state: "visible" });
  assert((await page.locator("#confirm-text").innerText()).includes("UI Testi Ağı"), "onay metni hedefi içermeli");
  await page.locator("#confirm-ok").click();
  await page.waitForFunction(
    (expected) => document.querySelectorAll(".job-item").length === expected,
    jobItemCount - 1,
    { timeout: 6000 }
  );

  // Geçerli Form: Biçimlendirilmiş listeleri sil.
  await page.locator('.nav-link[data-view="lists"]').click();
  await page.waitForTimeout(250);
  const wordItem = page.locator("#wordlist-manager-list .library-item", { hasText: "kullanici.txt" });
  await wordItem.locator(".icon-btn.is-danger").click();
  await page.locator("#confirm-ok").click();
  await page.waitForFunction(
    () => !Array.from(document.querySelectorAll("#wordlist-manager-list .library-item")).some((item) => item.textContent.includes("kullanici.txt")),
    null,
    { timeout: 6000 }
  );
  const ruleItem = page.locator("#rule-manager-list .library-item", { hasText: "ozel.rule" });
  await ruleItem.locator(".icon-btn.is-danger").click();
  await page.locator("#confirm-ok").click();
  await page.waitForFunction(
    () => !Array.from(document.querySelectorAll("#rule-manager-list .library-item")).some((item) => item.textContent.includes("ozel.rule")),
    null,
    { timeout: 6000 }
  );

  // Yeni yakalamayı sil.
  await page.locator('.nav-link[data-view="desk"]').click();
  await page.waitForTimeout(250);
  const testCard = page.locator(".capture-card", { hasText: "ui-testi.hc22000" });
  await testCard.locator(".icon-btn.is-danger").click();
  await page.locator("#confirm-ok").click();
  await page.waitForFunction(
    () => !Array.from(document.querySelectorAll(".capture-card")).some((item) => item.textContent.includes("ui-testi.hc22000")),
    null,
    { timeout: 6000 }
  );

  // Bulunanlar: dışa aktarma indirmesi ve JSON içeriği.
  await page.locator('.nav-link[data-view="vault"]').click();
  await page.waitForTimeout(300);
  const vaultBefore = await page.locator(".vault-card").count();
  assert(vaultBefore >= 2, "önizlemede en az iki bulunan sonuç olmalı");
  const downloadPromise = page.waitForEvent("download");
  await page.locator("#btn-export-results").click();
  const download = await downloadPromise;
  assert(download.suggestedFilename() === "handshake-lab-sonuclari.json", "indirme adı doğru olmalı");
  const savedPath = await download.path();
  const exported = JSON.parse(fs.readFileSync(savedPath, "utf8"));
  assert(exported.results.length === vaultBefore, "dışa aktarılan sonuç sayısı kasa ile eşleşmeli");
  assert(exported.results.some((item) => item.key === "kahve2026!"), "dışa aktarımda parola bulunmalı");
  console.log("EXPORTED_RESULTS", exported.results.length);

  console.log("FLOW_ERRORS", JSON.stringify(errors, null, 2));
  await browser.close();
  if (errors.length) process.exitCode = 2;
}

main().catch((error) => {
  console.error("UI_FLOW_FATAL", error);
  process.exit(1);
});
