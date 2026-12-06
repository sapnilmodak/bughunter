import { expect, test } from '@playwright/test';

const api = process.env.INTELLIGENCE_FIXTURE_API;
test.use({ channel: process.env.INTELLIGENCE_FIXTURE_BROWSER_CHANNEL });

test('generated evidence reaches a recorded Sigma test result', async ({ page }) => {
  test.skip(!api, 'Requires the isolated fixture browser acceptance API');
  test.setTimeout(120_000);
  page.setDefaultTimeout(15000);
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url());
    const response = await route.fetch({ url: `${api}${url.pathname}${url.search}` });
    await route.fulfill({ response });
  });
  const ids: string[] = [];
  await page.goto('/payloads');
  const studio = page.getByRole('region', { name: 'Benign validation fixtures' });
  for (const kind of ['detection_positive', 'detection_negative']) {
    await studio.locator('select[name="kind"]').selectOption(kind, { timeout: 15000 });
    await studio.getByLabel('Test objective').fill('Check the synthetic marker');
    const pending = page.waitForResponse((response) =>
      response.url().includes('/validation-fixtures/generate') && response.request().method() === 'POST');
    await studio.getByRole('button', { name: 'Generate and save to evidence' }).click();
    const response = await pending;
    expect(response.status()).toBe(201);
    const fixture = await response.json();
    ids.push(fixture.evidence_id);
    await expect(studio.getByText(fixture.sha256).first()).toBeVisible();
  }

  await page.goto('/purple-ops');
  await page.getByRole('button', { name: 'Detection engineering', exact: true }).click();
  const title = `Browser marker rule ${Date.now()}`;
  await page.getByLabel('Rule name', { exact: true }).fill(title);
  await page.getByLabel('Rule format').selectOption('sigma');
  await page.getByLabel('Rule content').fill(
    'title: Synthetic marker test\nlogsource: {category: test}\ndetection:\n  sel: {marker: ANAVESHAK_SYNTHETIC_MATCH}\n  condition: sel\n',
  );
  await page.getByRole('button', { name: 'Create draft' }).click();
  for (const id of ids) {
    await page.getByLabel('Generated fixture evidence ID').fill(id);
    await page.getByRole('button', { name: 'Attach synthetic fixture' }).click();
    await expect(page.getByRole('cell', { name: new RegExp(id) })).toBeVisible();
  }
  await page.getByRole('button', { name: 'Validate syntax' }).click();
  const pendingRun = page.waitForResponse((response) =>
    /\/rules\/[^/]+\/test\?/.test(response.url()) && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Run tests', exact: true }).click();
  const result = await pendingRun;
  expect(result.status()).toBe(200);
  expect((await result.json()).passed).toBe(true);
  await expect(page.getByRole('cell', { name: 'verified', exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await page.getByLabel('Report kind').selectOption('technical');
  const reportTitle = `Browser coverage report ${Date.now()}`;
  await page.getByLabel('Title', { exact: true }).fill(reportTitle);
  await page.getByRole('button', { name: 'Generate', exact: true }).click();
  await expect(page.getByText(`${reportTitle} · content hash verified`)).toBeVisible();
  const pendingDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download JSON' }).click();
  const download = await pendingDownload;
  const stream = await download.createReadStream();
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  const report = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
  const content = report.data ?? report;
  expect(content.techniques).toContainEqual(expect.objectContaining({
    technique_id: 'T9001', status: 'DETECTION_VALIDATED',
  }));
  const correlated = content.validations.find((item: { detection_status: string }) => item.detection_status === 'DETECTED');
  expect(correlated).toMatchObject({ telemetry_status: 'OBSERVED', evidence_artifact_id: expect.any(String) });
  expect(content.evidence_references).toContainEqual({
    validation_id: correlated.validation_id, artifact_id: correlated.evidence_artifact_id,
  });
});
