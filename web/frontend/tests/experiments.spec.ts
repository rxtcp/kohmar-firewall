import { expect, test, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

async function open(page: Page) {
  await page.goto('/')
  await page.getByLabel('Имя пользователя').fill('fixture')
  await page.getByLabel('Пароль').fill('fixture-password')
  await page.getByRole('button', { name: 'Войти' }).click()
  await page.getByRole('button', { name: 'Эксперименты' }).click()
}

function fixture(directory: string) {
  const input = join(directory, 'fixture.pcap')
  execFileSync('python3', ['-c', [
    'from pathlib import Path',
    'from pcap_fixture import START, SECOND, pcap, tcp, udp, ethernet',
    'import sys',
    'pcap(Path(sys.argv[1]), [(START, ethernet(tcp(2))), (START, ethernet(tcp(18, ack=1, reverse=True))),',
    '(START + SECOND, ethernet(udp())), (START + 2 * SECOND, ethernet(tcp(16, 1, 1)))])',
  ].join('\n'), input], { env: { ...process.env, PYTHONPATH: resolve('../../tests') } })
  return input
}

test('PCAP action reaches the real evaluator and selects an original nanosecond observation', async ({ page }) => {
  const evaluator = process.env.KOHMAR_TEST_ADS_EVAL
  test.skip(!evaluator, 'Pass the ads_eval artifact via KOHMAR_TEST_ADS_EVAL')
  const directory = mkdtempSync(join(tmpdir(), 'kohmar-score-'))
  try {
    const input = fixture(directory)
    const result = join(directory, 'cli')
    execFileSync(evaluator!, ['score', '--pcap', input, '--capture', 'capture',
      '--profile', resolve('../../ADS/assets'), '--output', result, '--packets'])
    const cli = JSON.parse(readFileSync(join(result, 'run.json'), 'utf8'))
    await open(page)
    await page.getByLabel('Файлы', { exact: true }).setInputFiles({
      name: 'invalid.pcap', mimeType: 'application/octet-stream', buffer: Buffer.from('invalid PCAP'),
    })
    await page.getByLabel('Входной файл').selectOption('invalid.pcap')
    const start = page.getByRole('button', { name: 'Запустить эксперимент' })
    await start.press('Enter')
    await expect(page.getByRole('heading', { name: 'Результат Ошибка' })).toBeVisible({ timeout: 20000 })
    await page.getByLabel('Файлы', { exact: true }).setInputFiles(input)
    await expect(start).toBeEnabled()
    await expect(page.getByLabel('Входной файл')).toHaveValue('')
    await start.press('Enter')
    await expect(page.getByRole('heading', { name: 'Результат Готово' })).toBeVisible({ timeout: 20000 })
    await expect(page.getByText(cli.score_sha256, { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Оценка 2', exact: true }).press('Enter')
    await expect(page.getByRole('heading', { name: 'Исходная оценка 2' })).toBeVisible()
    await expect(page.getByText(/"timestamp_ns": "1700000000123456789"/).first()).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Метаданные пакетов' })).toBeVisible()
  } finally { rmSync(directory, { recursive: true, force: true }) }
})

test('dataset and benchmark reuse CLI reports without an active device', async ({ page }) => {
  test.skip(!process.env.KOHMAR_TEST_ADS_EVAL, 'Pass the ads_eval artifact')
  const directory = mkdtempSync(join(tmpdir(), 'kohmar-dataset-'))
  try {
    const input = fixture(directory)
    const manifest = join(directory, 'manifest.json')
    writeFileSync(manifest, JSON.stringify({ format_version: 1, captures: [{
      id: 'fixture', dataset: 'fixture', version: '1', pcap: 'fixture.pcap', run: 'score',
      group: 'fixture', split: 'test', label_source: 'fixture', label_version: '1',
      label_format: 'scenario', label: 'benign',
    }] }))
    await open(page)
    await page.getByLabel('Сценарий').selectOption('dataset')
    await page.getByLabel('Файлы', { exact: true }).setInputFiles([manifest, input])
    await page.getByLabel('Входной файл').selectOption('manifest.json')
    await page.getByLabel('Датасет', { exact: true }).fill('fixture')
    await page.getByRole('button', { name: 'Запустить эксперимент' }).click()
    await expect(page.getByRole('heading', { name: 'Результат Готово' })).toBeVisible({ timeout: 20000 })
    await expect(page.getByText('Покрытие пакетов 4 / 4.')).toBeVisible()
    await page.getByLabel('Детектор отчёта').selectOption('som')
    await page.getByRole('button', { name: 'FP 1' }).click()
    await expect(page.getByText('fixture · FP')).toBeVisible()
    await page.getByLabel('Сценарий').selectOption('benchmark')
    await page.getByLabel('Файлы', { exact: true }).setInputFiles(input)
    await page.getByLabel('Входной файл').selectOption('fixture.pcap')
    await page.getByLabel('Повторы').fill('2')
    await page.getByRole('button', { name: 'Запустить эксперимент' }).click()
    await expect(page.getByRole('heading', { name: 'Файловая серия' })).toBeVisible({ timeout: 20000 })
    await expect(page.getByText(/SHA-256 совпадает/)).toHaveCount(2)
  } finally { rmSync(directory, { recursive: true, force: true }) }
})

test('imports partial VM JSONL and shows missing lines and zero loss without evaluator access', async ({ page }) => {
  await open(page)
  await page.getByLabel('Сценарий').selectOption('import')
  await page.getByLabel('Файлы', { exact: true }).setInputFiles({
    name: 'live.jsonl', mimeType: 'application/jsonl',
    buffer: Buffer.from('console header\n{"profile":"normal","trial":1,"kernel_losses":0,"delivery_latency":null}\n{"partial":'),
  })
  await page.getByRole('button', { name: 'Открыть отчёты' }).click()
  await expect(page.getByText('Пропущенные строки на странице: 2.')).toBeVisible()
  await page.getByRole('button', { name: 'Строка 2' }).click()
  await expect(page.getByText(/"kernel_losses": 0/)).toBeVisible()
})

test('multipart accepts up to 256 files and rejects 257', async ({ page }) => {
  await open(page)
  await page.getByLabel('Сценарий').selectOption('import')
  for (const count of [24, 25, 256, 257]) {
    const files = Array.from({ length: count }, (_, index) => ({
      name: `file-${index}.json`, mimeType: 'application/json', buffer: Buffer.from('{}'),
    }))
    await page.getByLabel('Файлы', { exact: true }).setInputFiles(files)
    const result = page.waitForResponse(r => r.url().endsWith('/api/experiments') && r.request().method() === 'POST')
    await page.getByRole('button', { name: 'Открыть отчёты' }).click()
    const response = await result
    expect(response.status(), `${count} files`).toBe(count === 257 ? 413 : 200)
    if (count <= 256) expect((await response.json()).inputs).toHaveLength(count)
  }
})

test('switching to a job without a report clears the previous metrics', async ({ page }) => {
  await open(page)
  await page.getByLabel('Сценарий').selectOption('import')
  const upload = async (name: string, value: string) => {
    await page.getByLabel('Файлы', { exact: true }).setInputFiles({
      name, mimeType: 'application/octet-stream', buffer: Buffer.from(value),
    })
    await page.getByRole('button', { name: 'Открыть отчёты' }).click()
  }
  await upload('metrics.json', JSON.stringify({ detectors: { pst: { threshold: 77, latency: { measured: 0 } } }, input: { accepted: 4, records: 5 } }))
  const metrics = page.getByText('Покрытие пакетов 4 / 5.')
  await expect(metrics).toBeVisible()
  await upload('no-report.txt', 'no metrics')
  await expect(page.getByText(/Скачать no-report.txt/)).toHaveCount(1)
  await expect(metrics).toHaveCount(0)
})

test('a late response cannot reopen the report of an earlier selection', async ({ page }) => {
  const first = { id: 'a', status: 'complete', options: { mode: 'import' }, created_at: 'first',
    artifacts: [{ path: 'old.json', size: 2 }] }
  const last = { ...first, id: 'b', created_at: 'last', artifacts: [{ path: 'new.txt', size: 1 }] }
  await page.route('**/api/experiments', route => route.fulfill({ json: [first, last] }))
  await page.route('**/api/experiments/b', route => route.fulfill({ json: last }))
  let resume!: () => void
  const delayed = new Promise<void>(resolve => { resume = resolve })
  await page.route('**/api/experiments/a', async route => {
    await delayed
    await route.fulfill({ json: first })
  })
  await open(page)
  const requested = page.waitForRequest('**/api/experiments/a')
  await page.getByRole('button', { name: /import.*first/ }).click()
  await requested
  await page.getByRole('button', { name: /import.*last/ }).click()
  const latest = page.getByText('Скачать new.txt')
  await expect(latest).toHaveCount(1)
  const finished = page.waitForResponse('**/api/experiments/a')
  resume()
  await (await finished).finished()
  await expect(latest).toHaveCount(1)
  await expect(page.getByText('Скачать old.json')).toHaveCount(0)
})
