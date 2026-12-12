import { expect, test } from '@playwright/test';

test.describe('ThreatNexus Critical SOC Flow (Live Backend + PostgreSQL)', () => {
  test('login -> dashboard -> IOC search -> IOC details -> incident transition -> PDF report download', async ({
    page,
  }) => {
    const consoleErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    await page.goto('/login');
    await page.getByLabel(/email or username/i).fill('analyst@threatnexus.demo');
    await page.getByLabel(/^password$/i).fill('Analyst#Demo1');
    await page.getByRole('button', { name: /sign in to console/i }).click();

    await expect(page).toHaveURL(/\/dashboard/);
    await expect(page.getByText(/SOC Command Dashboard/i)).toBeVisible();

    // Navigate to IOC Explorer and search 185.234.72.19
    await page.getByRole('link', { name: /IOC Explorer/i }).first().click();
    await expect(page).toHaveURL(/\/iocs/);
    await page.getByPlaceholder(/search/i).first().fill('185.234.72.19');
    await page.getByRole('link', { name: '185.234.72.19' }).first().click();

    await expect(page).toHaveURL(/\/iocs\/.+/);
    await expect(page.getByText('185.234.72.19').first()).toBeVisible();

    // Navigate to Incidents -> INC-2026-0037 (NEW -> TRIAGED)
    await page.getByRole('link', { name: /^Incidents$/i }).first().click();
    await expect(page).toHaveURL(/\/incidents/);
    await page.getByRole('link', { name: 'INC-2026-0037' }).first().click();

    await expect(page).toHaveURL(/\/incidents\/.+/);
    const advanceBtn = page.getByRole('button', { name: /Advance to TRIAGED/i });
    if (await advanceBtn.isVisible()) {
      await advanceBtn.click();
      await page.getByRole('button', { name: /Confirm/i }).click();
      await expect(page.getByText(/TRIAGED/).first()).toBeVisible();
    }

    // Download ReportLab PDF dossier
    await page.getByRole('link', { name: /^Reports$/i }).first().click();
    await expect(page).toHaveURL(/\/reports/);
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Generate & Download PDF/i }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/\.pdf$/i);

    expect(consoleErrors).toEqual([]);
  });
});
