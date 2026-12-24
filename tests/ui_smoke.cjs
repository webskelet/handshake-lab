/* İsteğe bağlı arayüz duman testi: Playwright-core + sistemdeki Chrome ile çalışır. */
const path = require("path");
const fs = require("fs");
const { chromium } = require("playwright-core");

const BASE = process.env.UI_BASE || "http://127.0.0.1:8771";
const OUT = process.env.UI_SHOT_DIR || path.join(process.cwd(), "ui-screenshots");
const CHROME =
  process.env.CHROME_PATH ||
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";

async function shot(page, name, fullPage = true) {
  await page.screenshot({ path: path.join(OUT, name), fullPage });
  console.log("SHOT", name);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch({
    executablePath: CHROME,
    headless: true,
    args: ["--no-sandbox", "--disable-gpu", "--hide-scrollbars"],
  });
  const errors = [];
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    deviceScaleFactor: 1,
    locale: "tr-TR",
  });
  const page = await context.newPage();
  page.on("pageerror", (error) => errors.push(`PAGEERROR ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(`CONSOLE ${message.text()}`);
  });
  await page.goto(BASE, { waitUntil: "domcontentloaded" });
  await page.waitForSelector(".capture-card", { timeout: 6000 });
  await page.waitForTimeout(600);
  await shot(page, "01-desk-1440.png");

  console.log("CAPTURES", await page.locator(".capture-card").count());
  console.log("STATS", await page.locator(".stats-grid").innerText());
  console.log("TARGET", await page.locator("#target-card").innerText());
  console.log("FORM_VISIBLE", await page.locator("#attack-form").isVisible());
  console.log("SUMMARY", await page.locator("#job-summary").innerText());
  console.log("JOB_DETAIL", (await page.locator("#job-detail").innerText()).slice(0, 600).replace(/\n/g, " | "));
  console.log(
    "OVERFLOW_DESKTOP",
    await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      scrollHeight: document.documentElement.scrollHeight,
    }))
  );

  // İkon fontlarının ve düzenin yüklendiğini doğrula.
  console.log(
    "FONTS",
    await page.evaluate(async () => {
      await document.fonts.ready;
      return {
        manrope: document.fonts.check('16px "Manrope"'),
        mono: document.fonts.check('16px "JetBrains Mono"'),
        iconUses: document.querySelectorAll("svg.icon use").length,
      };
    })
  );

  // İkinci yakalama ve ağ seçimi
  await page.locator(".capture-select").nth(1).click();
  await page.waitForTimeout(300);
  console.log("TARGET_AFTER_CAPTURE", (await page.locator("#target-card").innerText()).replace(/\n/g, " | "));
  console.log("METHOD_HINT", await page.locator("#method-hint").innerText());
  console.log("SUMMARY_AFTER_CAPTURE", (await page.locator("#job-summary").innerText()).replace(/\n/g, " | "));
  await shot(page, "02-desk-second-capture.png");

  // Maske modu
  await page.locator('#mode-segment [data-mode="mask"]').click();
  await page.waitForTimeout(250);
  console.log("MASK_HINT", await page.locator("#mask-hint").innerText());
  console.log("MASK_SUMMARY", (await page.locator("#job-summary").innerText()).replace(/\n/g, " | "));
  await shot(page, "03-desk-mask.png");
  await page.locator('#mode-segment [data-mode="wordlist"]').click();
  await page.waitForTimeout(200);

  // Yeni iş başlat ve tamamlanmasını bekle
  const before = await page.locator(".job-item").count();
  await page.locator("#btn-start").click();
  await page.waitForFunction(
    (count) => document.querySelectorAll(".job-item").length > count,
    before,
    { timeout: 6000 }
  );
  await page.waitForTimeout(1400);
  console.log("JOBS_AFTER_START", await page.locator(".job-item").count());
  console.log("NEW_JOB_DETAIL", (await page.locator("#job-detail").innerText()).slice(0, 900).replace(/\n/g, " | "));
  await shot(page, "04-desk-new-job.png");

  // Bulunanlar
  await page.locator('.nav-link[data-view="vault"]').click();
  await page.waitForTimeout(350);
  console.log("VAULT_CARDS", await page.locator(".vault-card").count());
  await page.locator(".vault-card .btn-secondary").first().click();
  await page.waitForTimeout(200);
  console.log("VAULT_REVEALED", await page.locator(".vault-key code").first().innerText());
  await shot(page, "05-vault-1440.png");

  // Listeler
  await page.locator('.nav-link[data-view="lists"]').click();
  await page.waitForTimeout(300);
  console.log("WORDLISTS", await page.locator("#wordlist-manager-list .library-item").count());
  console.log("RULES", await page.locator("#rule-manager-list .library-item").count());
  await shot(page, "06-lists-1440.png");

  // Sistem
  await page.locator('.nav-link[data-view="system"]').click();
  await page.waitForTimeout(300);
  console.log("TOOLS", await page.locator(".tool-card").count());
  console.log("SYSTEM_BANNER", (await page.locator("#system-banner").innerText()).replace(/\n/g, " | "));
  await shot(page, "07-system-1440.png");

  // Mobil görünüm
  const mobile = await context.newPage();
  await mobile.setViewportSize({ width: 390, height: 844 });
  mobile.on("pageerror", (error) => errors.push(`MOBILE_PAGEERROR ${error.message}`));
  mobile.on("console", (message) => {
    if (message.type() === "error") errors.push(`MOBILE_CONSOLE ${message.text()}`);
  });
  await mobile.goto(BASE, { waitUntil: "domcontentloaded" });
  await mobile.waitForSelector(".capture-card", { timeout: 6000 });
  await mobile.waitForTimeout(600);
  await shot(mobile, "08-desk-mobile.png");
  console.log(
    "OVERFLOW_MOBILE",
    await mobile.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      scrollHeight: document.documentElement.scrollHeight,
      offenders: Array.from(document.querySelectorAll("body *"))
        .filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 0 && (r.right > window.innerWidth + 1 || r.left < -1);
        })
        .slice(0, 12)
        .map((el) => `${el.tagName}.${el.className}`),
    }))
  );
  await mobile.locator('.mobile-nav-link[data-view="lists"]').click();
  await mobile.waitForTimeout(300);
  await shot(mobile, "09-lists-mobile.png");

  console.log("ERRORS", JSON.stringify(errors, null, 2));
  await browser.close();
  if (errors.length) process.exitCode = 2;
}

main().catch((error) => {
  console.error("UI_TEST_FATAL", error);
  process.exit(1);
});
