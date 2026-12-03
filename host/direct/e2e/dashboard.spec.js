// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { expect, test } from "@playwright/test";
import { createKey } from "../test/fixtures.js";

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

async function selectBin(page) {
  const response = await page.goto("/");
  expect(response?.ok()).toBe(true);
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
