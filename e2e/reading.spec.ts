import { expect, test } from '@playwright/test';
import { boot } from './gate';

const dois = ['10.1007/BF00196725', '10.17487/RFC5114', '10.1145/238168.238185', '10.1007/978-3-540-24691-6_23', '10.1007/s00145-010-9082-x', '10.17487/RFC5280', '10.17487/RFC3161', '10.1007/11555827_10', '10.1007/978-3-540-30598-9_12', '10.1007/3-540-45760-7_17', '10.1007/3-540-45861-1_22'];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(12);
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );
  await expect(section.locator('a[href="https://eprint.iacr.org/1998/010"]')).toHaveCount(1);

  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(section).toBeVisible();
});
