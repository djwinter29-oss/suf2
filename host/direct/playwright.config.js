// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { defineConfig } from "@playwright/test";
import { fileURLToPath } from "node:url";

const repositoryRoot = fileURLToPath(new URL("../..", import.meta.url));

export default defineConfig({
  testDir: "./e2e",
  outputDir: "../../build/host/direct/playwright-results",
  reporter: "list",
  workers: 1,
  use: {
    baseURL: "http://127.0.0.1:8765",
    browserName: "chromium",
    headless: true
  },
  webServer: {
    command: "tools/host/run_dashboard.sh 8765",
    cwd: repositoryRoot,
    url: "http://127.0.0.1:8765/",
    reuseExistingServer: false,
    timeout: 60_000
  }
});
