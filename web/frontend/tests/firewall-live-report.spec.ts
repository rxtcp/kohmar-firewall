import { expect, test, type Page } from '@playwright/test'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const root = resolve('../..')
const manifest = join(root, 'tests/fixtures/firewall-live-stand/manifest.json')

async function openImport(page: Page) {
  await page.goto('/')
  await page.getByRole('button', { name: 'Эксперименты', exact: true }).click()
  await page.getByLabel('Сценарий').selectOption('import')
}

async function submit(page: Page) {
  const reply = page.waitForResponse(response => response.url().endsWith('/api/experiments') &&
    response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Открыть отчёты' }).click()
  const response = await reply
  expect(response.ok()).toBe(true)
  const { id } = await response.json()
  await expect(page.getByRole('heading', { name: 'Результат Готово' })).toBeVisible()
  return id as string
}

async function remove(page: Page, id: string) {
  const session = await (await page.request.get('/api/session')).json()
  const deleted = await page.request.delete('/api/experiments/' + id, { headers: { [session.csrf_header]: session.csrf } })
  expect(deleted.ok()).toBe(true)
}

test('opens a Firewall fixture report and verifies the selected observation', async ({ page }, info) => {
  const temporary = mkdtempSync(join(tmpdir(), 'kohmar-live-report-'))
  const output = join(temporary, 'report')
  let job: string | undefined
  try {
    execFileSync('python3', [join(root, 'tools/firewall_live_stand.py'), 'run-fixture', manifest, output])
    await openImport(page)
    await page.getByLabel('Файлы', { exact: true }).setInputFiles(
      ['firewall-live.json', 'firewall-observations.jsonl'].map(name => join(output, name)),
    )
    job = await submit(page)
    const report = page.getByRole('region', { name: 'Результат стенда Firewall' })
    await expect(report.getByText('Фикстура', { exact: true })).toBeVisible()
    await expect(report).toContainText('1 / 5')
    await expect(report).toContainText('5 / 6')
    await expect(report.getByText('Подтверждённая доставка, сообщений/с')).toBeVisible()
    await expect(report).toContainText('54,545')
    await report.getByLabel('Сообщение').selectOption('m09')
    await expect(report.getByText('Команда apply-10')).toBeVisible()
    await report.getByRole('button', { name: 'Открыть наблюдения' }).press('Enter')
    const evidence = report.getByRole('region', { name: 'Наблюдения · m09' })
    await expect(evidence).toContainText('"rule_id": -1')
    await expect(evidence).toContainText('"command_id": "apply-10"')
    await expect(evidence).toContainText('"verdict": "drop"')
    await expect(evidence).toContainText('"message_id": "m09"')
    await expect(evidence).not.toContainText('"message_id": "m08"')
    await page.screenshot({ path: info.outputPath('firewall-live-report.png'), fullPage: true })
    await page.setViewportSize({ width: 360, height: 800 })
    await expect(evidence.getByRole('heading')).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360)
    await page.screenshot({ path: info.outputPath('firewall-live-mobile.png'), fullPage: true })

    let release!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    const route = '**/download?path=firewall-observations.jsonl'
    await page.route(route, async request => {
      await gate
      await request.continue()
    }, { times: 1 })
    await report.getByLabel('Сообщение').selectOption('m09')
    const pending = page.waitForRequest(route)
    await report.getByRole('button', { name: 'Открыть наблюдения' }).click()
    await pending
    await report.getByLabel('Сообщение').selectOption('m05')
    release()
    await expect(report.getByText('Доказательств блокировки или доставки нет', { exact: false })).toBeVisible()
    await expect(evidence).toHaveCount(0)
  } finally {
    if (job) await remove(page, job)
    rmSync(temporary, { recursive: true, force: true })
  }
})

test('rejects a malformed report and describes a partial stand result', async ({ page }) => {
  const temporary = mkdtempSync(join(tmpdir(), 'kohmar-live-report-'))
  const output = join(temporary, 'report')
  let job: string | undefined
  try {
    const partial = spawnSync('python3', [join(root, 'tools/firewall_live_stand.py'), 'run-fixture', manifest, output,
      '--fault', 'sender'])
    expect(partial.status, partial.stderr.toString()).toBe(1)
    await openImport(page)
    await page.getByLabel('Файлы', { exact: true }).setInputFiles([
      { name: 'firewall-live.json', mimeType: 'application/json', buffer: readFileSync(join(output, 'firewall-live.json')) },
      { name: 'broken-firewall-live.json', mimeType: 'application/json', buffer: Buffer.from('{"kind":"firewall_live"}') },
      { name: 'firewall-observations.jsonl', mimeType: 'application/jsonl', buffer: Buffer.from('{}\n') },
    ])
    job = await submit(page)
    const report = page.getByRole('region', { name: 'Результат стенда Firewall' })
    await expect(report).toContainText('Частичный прогон')
    await report.getByRole('button', { name: 'Открыть наблюдения' }).click()
    await expect(report.getByRole('alert')).toContainText('Контрольная сумма')
    await page.getByLabel('Просмотр отчёта').selectOption('broken-firewall-live.json')
    await expect(page.getByRole('alert')).toContainText('Повреждённый или неподдерживаемый отчёт стенда')
  } finally {
    if (job) await remove(page, job)
    rmSync(temporary, { recursive: true, force: true })
  }
})
