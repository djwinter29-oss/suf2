// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { expect, test } from "@playwright/test";
import { createKey, eof, ihex, record } from "../test/fixtures.js";

function monitorPage(page, baseURL) {
  const externalRequests = [];
  const pageErrors = [];
  const origin = new URL(baseURL).origin;
  page.on("request", request => {
    if (new URL(request.url()).origin !== origin) externalRequests.push(request.url());
  });
  page.on("pageerror", error => pageErrors.push(error.message));
  return { externalRequests, pageErrors };
}

async function openDashboard(page) {
  const response = await page.goto("/");
  expect(response?.ok()).toBe(true);
  await expect(page.locator("#pack-form")).toHaveAttribute("data-suf2-dashboard-ready", "true");
}

async function selectBin(page) {
  await openDashboard(page);
  await expect(page.getByRole("heading", { name: "Build a signed SUF2 package" })).toBeVisible();
  await page.locator("#firmware").setInputFiles({
    name: "firmware.bin",
    mimeType: "application/octet-stream",
    buffer: Buffer.from([1, 2, 3])
  });
  await expect(page.locator("#base-input")).toBeVisible();
  await page.locator("#base").fill("0x1000");
  await page.locator("#base").press("Tab");
  await expect(page.locator("#base-info")).toContainText("BIN ·");
}

async function downloadPackage(page, name) {
  const downloadPromise = page.waitForEvent("download");
  await page.locator("#download").click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe(name);

  const stream = await download.createReadStream();
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  const packageBytes = Buffer.concat(chunks);
  expect(packageBytes.length).toBeGreaterThan(0);
  expect(packageBytes.length % 512).toBe(0);
}

function expectLocalBrowserBehavior({ externalRequests, pageErrors }) {
  expect(externalRequests).toEqual([]);
  expect(pageErrors).toEqual([]);
}

test("builds and downloads a signed package locally in Chromium", async ({ page, baseURL }) => {
  const diagnostics = monitorPage(page, baseURL);
  await selectBin(page);
  await expect(page.locator("#pack")).toBeEnabled();
  await page.locator("#pack").click();

  await expect(page.locator("#result")).toBeVisible();
  await expect(page.locator("#image-size")).toHaveText("3 bytes");
  await expect(page.locator("#result-help")).toContainText("public demo key");

  await downloadPackage(page, "firmware.suf2");
  expectLocalBrowserBehavior(diagnostics);
});

test("disabled build button keeps its disabled appearance on hover", async ({ page }) => {
  await openDashboard(page);
  const buildButton = page.locator("#pack");
  await expect(buildButton).toBeDisabled();
  await buildButton.hover();
  await expect(buildButton).toHaveCSS("background-color", "rgb(183, 194, 191)");
});

test("fills an Intel HEX gap and downloads the reviewed package in Chromium", async ({ page, baseURL }) => {
  const diagnostics = monitorPage(page, baseURL);
  await openDashboard(page);
  await page.locator("#firmware").setInputFiles({
    name: "sparse.hex",
    mimeType: "text/plain",
    buffer: Buffer.from(ihex(record(0, 0x1000, [1]), record(0, 0x1002, [2]), eof))
  });
  await page.locator("#fill-gaps").check();
  await page.locator("#gap-fill").fill("0xA5");
  await page.locator("#gap-fill").press("Tab");
  await expect(page.locator("#base-info")).toContainText("Filled gaps with 0xA5");
  await expect(page.locator("#pack")).toBeEnabled();
  await page.locator("#pack").click();

  await expect(page.locator("#result")).toBeVisible();
  await expect(page.locator("#image-size")).toHaveText("3 bytes");
  await expect(page.locator("#result-help")).toContainText("Gap bytes were added using 0xA5.");
  await downloadPackage(page, "sparse.suf2");
  expectLocalBrowserBehavior(diagnostics);
});

test("validates a custom signing key and builds encrypted firmware in Chromium", async ({ page, baseURL }) => {
  const diagnostics = monitorPage(page, baseURL);
  await selectBin(page);

  const key = await createKey();
  await page.locator("#key-mode").selectOption("custom");
  await expect(page.locator("#key-entry")).toBeVisible();
  await page.locator("#signing-key-source-paste").check();
  await page.locator("#key-pem").fill(key.pem);
  await page.locator("#confirm-key-entry").click();
  await expect(page.locator("#key-entry")).toBeHidden();
  await page.locator("#encryption-mode").selectOption("firmware");
  await expect(page.locator("#pack")).toBeEnabled();
  await page.locator("#pack").click();

  await expect(page.locator("#result")).toBeVisible();
  await expect(page.locator("#image-size")).toHaveText("3 bytes");
  await expect(page.locator("#encryption-summary")).toHaveText("Firmware only");
  await expect(page.locator("#result-help")).toContainText("selected demo/test key");
  await downloadPackage(page, "firmware.suf2");
  await expect(page.locator("#key-pem")).toHaveValue("");
  expectLocalBrowserBehavior(diagnostics);
});

test("does not initialize the dashboard when embedded in a frame", async ({ page, baseURL }) => {
  const diagnostics = monitorPage(page, baseURL);
  await page.route("**/frame-parent", route => route.fulfill({
    contentType: "text/html",
    body: "<!doctype html><html><body></body></html>"
  }));
  await page.goto("/frame-parent");
  await page.evaluate(url => {
    const frame = document.createElement("iframe");
    frame.src = url;
    document.body.append(frame);
  }, baseURL);

  const embedded = page.frameLocator("iframe");
  await expect(embedded.locator("body"))
    .toContainText("This dashboard cannot be embedded. Open it in a separate tab.");
  await expect(embedded.locator("#pack-form")).toHaveCount(0);
  expectLocalBrowserBehavior(diagnostics);
});
