import { chromium } from "playwright";
import { mkdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

const __dir = dirname(fileURLToPath(import.meta.url));
const OUT = resolve(__dir, "..", "presentation", "screenshots");
mkdirSync(OUT, { recursive: true });

const URL = "http://localhost:4173/";

const browser = await chromium.launch();
const page = await browser.newPage({
  viewport: { width: 1440, height: 900 },
  deviceScaleFactor: 2,
});

await page.goto(URL, { waitUntil: "networkidle" });
await page.waitForTimeout(1200); // fonts + entrance animations settle

async function shotEl(locator, name) {
  const el = typeof locator === "string" ? page.locator(locator).first() : locator;
  await el.scrollIntoViewIfNeeded();
  await page.waitForTimeout(500);
  await el.screenshot({ path: `${OUT}/${name}.png` });
  console.log("saved", name);
}

// Full page
await page.screenshot({ path: `${OUT}/full-page.png`, fullPage: true });
console.log("saved full-page");

// Hero (scroll to top first)
await page.evaluate(() => window.scrollTo(0, 0));
await page.waitForTimeout(400);
await shotEl("#top", "01-hero");

await shotEl("#idea", "02-problem");

// Verify panel — idle, then click to reveal MATCH
await shotEl("#verify", "03-verify-idle");
await page.getByRole("button", { name: /Recompute/i }).click();
await page.locator("#verify").getByText("honestly derived").waitFor();
await page.waitForTimeout(700);
await shotEl("#verify", "04-verify-match");

await shotEl("#security", "05-security");
await shotEl('section:has-text("Grinding is bounded")', "06-anti-steering");
await shotEl("#transform", "07-transform");
await shotEl("#architecture", "08-architecture");
await shotEl("#demo", "09-demo");
await shotEl('section:has-text("What a reviewer asks first")', "10-faq");

await browser.close();
console.log("DONE ->", OUT);
