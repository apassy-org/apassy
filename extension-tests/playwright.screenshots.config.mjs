// Select extension_screenshots in a manual CI run to capture the field panel and popup.
// CI uploads review-screenshots/ as "extension-screenshots" for visual review.
// These optional steps run after npm test and cannot fail the job.

import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./screenshots",
  testMatch: /\.shots\.mjs$/,
  outputDir: "./test-results-screenshots",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  forbidOnly: Boolean(process.env.CI),
});
