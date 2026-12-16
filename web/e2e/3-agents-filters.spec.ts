// The Agents page (one column per registered adapter) and a list-page filter,
// against a running `make demo` (make demo-e2e) or any halo-server with the example policy.
import { expect, test } from "@playwright/test";
import { expectHealthy, expectNoHorizontalScroll, login, settle, watch } from "./helpers";

test("agents page: seven adapters, filter narrows the capability rows", async ({ page }) => {
  const errs = watch(page);
  await login(page, "alice@acme.com");
  await page.goto("/#/agents");
  await settle(page);
  const table = page.getByRole("table");
  await expect(table.getByRole("columnheader")).toHaveCount(8); // Capability + seven agents
  expect(await table.getByRole("rowheader").count()).toBeGreaterThan(1);
  // State is text and an accessible label, not colour alone.
  await expect(table.getByRole("img", { name: /^claude-code, sandbox: (enforced|warns only)$/ })).toHaveCount(1);
  await page.getByLabel("Filter capabilities").fill("model");
  await expect(table.getByRole("rowheader")).toHaveCount(1);
  await expect(table.getByRole("rowheader")).toHaveText("model-lock");
  await page.getByLabel("Filter capabilities").fill("no-such-capability");
  await expect(page.getByText("No capability matches this filter.")).toBeVisible();
  await expectHealthy(page, errs, "#/agents");
  await page.setViewportSize({ width: 390, height: 800 });
  await page.getByLabel("Filter capabilities").fill("");
  await expectNoHorizontalScroll(page, "agents (mobile)");
});

test("rollouts page: the text filter narrows the list", async ({ page }) => {
  const errs = watch(page);
  await login(page, "alice@acme.com");
  await page.goto("/#/rollouts");
  await settle(page);
  const filter = page.getByLabel("Filter rollouts");
  await filter.fill("no-such-rollout");
  await expect(page.getByText("No rollout matches this filter.")).toBeVisible();
  await filter.fill("");
  await expect(page.getByText("No rollout matches this filter.")).toHaveCount(0);
  await expectHealthy(page, errs, "#/rollouts filter");
});
