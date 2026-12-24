/* İsteğe bağlı yarış testi: geciktirilmiş eski /api/state yanıtı yeni işi ezmemeli. */
const { chromium } = require("playwright-core");

const BASE = process.env.UI_BASE || "http://127.0.0.1:8771";
const CHROME =
  process.env.CHROME_PATH || "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";

function assert(condition, message) {
  if (!condition) throw new Error("ASSERT: " + message);
}

async function main() {
  const browser = await chromium.launch({
    executablePath: CHROME,
    headless: true,
    args: ["--no-sandbox", "--disable-gpu"],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, locale: "tr-TR" });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  await page.goto(BASE, { waitUntil: "domcontentloaded" });
  await page.waitForSelector(".capture-card");
  await page.waitForTimeout(600);

  let holdNext = true;
  let notifyHeld;
  let releaseHeld;
  const held = new Promise((resolve) => {
    notifyHeld = resolve;
  });
  const release = new Promise((resolve) => {
    releaseHeld = resolve;
  });
  await page.route("**/api/state", async (route) => {
    if (!holdNext) {
      await route.continue();
      return;
    }
    holdNext = false;
    const response = await route.fetch(); // mutasyondan önceki anlık görüntü
    const body = await response.text();
    const headers = response.headers();
    notifyHeld();
    await release;
    await route.fulfill({ status: response.status(), headers, body });
  });

  // Bir sonraki poll isteği yakalanana kadar bekle.
  await Promise.race([
    held,
    new Promise((_, reject) => setTimeout(() => reject(new Error("Poll isteği zamanında yakalanmadı")), 4000)),
  ]);

  const jobsBefore = await page.locator(".job-item").count();
  const startEnabled = !(await page.locator("#btn-start").isDisabled());
  assert(startEnabled, "Başlat düğmesi etkin olmalı");
  await page.locator("#btn-start").click();
  await page.waitForFunction(
    (before) => document.querySelectorAll(".job-item").length > before,
    jobsBefore,
    { timeout: 6000 }
  );
  const newJobId = await page.locator(".job-item.is-selected").getAttribute("data-job-id");
  assert(Boolean(newJobId), "Yeni iş seçili olmalı");
  assert((await page.locator(".job-item.is-selected").innerText()).includes("Çalışıyor") ||
    (await page.locator(".job-item.is-selected").innerText()).includes("Parola bulundu") ||
    (await page.locator(".job-item.is-selected").innerText()).includes("Sırada"), "Yeni iş kartı görünmeli");

  // Eski poll yanıtını serbest bırak ve yeni işin seçili kaldığını doğrula.
  releaseHeld();
  await page.waitForTimeout(900);
  const selectedAfter = await page.locator(".job-item.is-selected").getAttribute("data-job-id");
  const jobsAfter = await page.locator(".job-item").count();
  assert(jobsAfter === jobsBefore + 1, "Yeni iş listede kalmalı");
  assert(selectedAfter === newJobId, `Eski yanıt seçimi ezmemeli (önce ${newJobId}, sonra ${selectedAfter})`);
  assert((await page.locator("#job-detail").innerText()).includes("Ev Ağı"), "Detay yeni işin hedefini göstermeli");
  console.log("RACE_OK", { newJobId, jobsBefore, jobsAfter, errors });
  await browser.close();
  if (errors.length) process.exitCode = 2;
}

main().catch((error) => {
  console.error("RACE_FATAL", error);
  process.exit(1);
});
