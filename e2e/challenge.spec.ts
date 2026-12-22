import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Intermediate',
  kit: 'model-breach-python-kit.zip',
  reading: '#further-reading',
  readingItems: 1,
  define: 'def recover(oracle) -> int:',
  /**
   * Starters and controls return a fixed seed, so they win a game with probability 1/4,096, the chance
   * rate. In 10 games they win at most once except with probability C(10, 2) / 4096^2, about 2.7e-6.
   */
  chanceWins: 1,
  /**
   * Programs that break a rule of the game, and words the error must contain. Every error restarts Python,
   * so the list stays short; src/challenge/candidate-search.test.ts and the kit tests check every rule.
   */
  misuse: [
    { body: 'return oracle.info("seeds")["keyspace"]', says: /Call oracle\.info\(\) with nothing between the parentheses/ },
    { body: 'return b"\\x01"', says: /must return the secret seed as a whole number \(int\) from 0 to 4,095\. You returned bytes/ },
    { body: 'return oracle.info()["keyspace"]', says: /Your seed, 4096, is outside the disclosed keyspace, 0 to 4,095/ },
    { body: 'return oracle.encrypt(bytes(15))', says: /oracle\.encrypt: the message must be exactly 16 bytes \(one block\), but you sent 15/ },
    { body: 'oracle.encrypt(bytes(16)); oracle.encrypt(bytes(16)); return 0', says: /The encryption oracle answers one message per game/ },
    { body: '[oracle.encrypt_candidates(list(range(512)), bytes(16)) for _ in range(9)]; oracle.encrypt_candidates(list(range(4096)), bytes(16)); return 0', says: /allows 8192 queries in total, and this call to oracle\.encrypt_candidates with 4096 inputs brings your total to 8704/ },
    { body: '[oracle.encrypt_candidates([i], bytes(16)) for i in range(65)]; return 0', says: /at most 64 calls of its counted oracle methods\. Put up to 512 items into one call/ },
  ],
};

/** Each control is its solution without the test that tells the candidates apart: it answers seed 0. */
const EXERCISES = [
  {
    id: 'breach-known-plaintext',
    starter: program('starters/known_plaintext.py'),
    solution: program('solutions/known_plaintext.py'),
    control: program('solutions/known_plaintext.py').replace('if ciphertext == keystream:', 'if True:'),
    controlSays: 'Wrong seed',
  },
  {
    id: 'breach-decryption-oracle',
    starter: program('starters/decryption_oracle.py'),
    solution: program('solutions/decryption_oracle.py'),
    control: program('solutions/decryption_oracle.py').replace(
      'accepted = oracle.decrypt(forgeries)',
      'accepted = [False] * len(forgeries)',
    ),
    controlSays: 'Wrong seed',
  },
];

/** Uses only the intercepted ciphertext: it keeps the candidate whose plaintext looks most like text. */
const INTERCEPT_ONLY = `${LAB.define}
    intercepted = oracle.info()["intercepted"]
    best, best_score = 0, -1
    for start in range(0, 4096, 512):
        seeds = list(range(start, start + 512))
        for seed, (keystream, _) in zip(seeds, oracle.encrypt_candidates(seeds, bytes(16))):
            score = sum(32 <= b < 127 for b in xor(intercepted, keystream))
            if score > best_score:
                best, best_score = seed, score
    return best
`;

test.describe('Python Challenge in this lab', () => {
  test.describe.configure({ timeout: 300_000 });

  test('without a known plaintext the intercepted ciphertext gives no test, and the exercise 1 program has no encrypt', async ({ page }) => {
    for (const exercise of EXERCISES) expect(exercise.control).not.toBe(exercise.solution);
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption('breach-decryption-oracle');
    await expect(page.locator('#student-code')).toHaveValue(EXERCISES[1]!.starter);
    expect(await run(page, EXERCISES[0]!.solution)).toBe('error');
    await expect(page.locator('#student-state')).toContainText("The oracle has no method 'encrypt'");
    // The secret message is uniform and fresh, so every candidate's plaintext is equally likely:
    // this program wins at the chance rate, 1 game in 4,096.
    expect(await wins(page, INTERCEPT_ONLY)).toBeLessThanOrEqual(LAB.chanceWins);
    await expect(page.locator('#student-trial')).toContainText('every candidate is equally possible');
  });

  test('the decryption oracle refuses malformed pairs and too many pairs', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption('breach-decryption-oracle');
    await expectError(page, `${LAB.define}\n    return oracle.decrypt(bytes(16), bytes(16))\n`, 'oracle.decrypt: pair 0 must be [ciphertext, tag]: two values of 16 bytes each.');
    await expectError(page, `${LAB.define}\n    return oracle.decrypt([[bytes(16), bytes(16)]] * 513)\n`, 'oracle.decrypt takes 1 to 512 pairs in one call, but you sent 513.');
    await expectError(page, `${LAB.define}\n    return oracle.encrypt_candidates([0], bytes(17))\n`, 'the message must be exactly 16 bytes (one block), but you sent 17.');
    expect(await wins(page, EXERCISES[1]!.solution)).toBe(10);
  });

  test('the quick reference says that recover returns the seed as a whole number', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference.locator('li').first()).toContainText('recover(oracle) -> int returns the secret seed as a whole number');
    await expect(reference).not.toContainText('returns bytes');
    await expect(reference).not.toContainText('byte format on the card');
  });

  test('a direct link and a share link land on the panel, below the page header', async ({ page, context }) => {
    const expectLanding = async (opened: Page): Promise<void> => {
      const space = () => opened.evaluate(() =>
        document.querySelector('#challenge')!.getBoundingClientRect().top
          - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);
      await expect.poll(space).toBeLessThan(60);
      expect(await space()).toBeGreaterThanOrEqual(0);
    };
    await page.goto('./#challenge');
    await expectLanding(page);
    await page.locator('#student-share').click();
    const shared = await context.newPage();
    await shared.goto(await page.locator('#student-share-link').inputValue());
    await expect(shared).toHaveURL(/#share=/);
    await expectLanding(shared);
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBeLessThanOrEqual(LAB.chanceWins);
      expect(await wins(page, exercise.control)).toBeLessThanOrEqual(LAB.chanceWins);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
