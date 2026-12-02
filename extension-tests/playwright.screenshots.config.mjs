// Review screenshots of the field panel and the popup, for the owner to look at before
// a merge. CI runs this after the tests, as a step that cannot fail the job, and uploads
// review-screenshots/ as the artifact "extension-screenshots". It is not part of
// `npm test`: a screenshot is evidence to look at, not a check.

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
