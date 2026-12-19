import { expect, test } from '@playwright/test'
import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { promisify } from 'node:util'

const run = promisify(execFile)

async function stop(process: ChildProcess) {
  if (process.exitCode !== null || process.signalCode !== null) return
  await new Promise<void>((complete) => {
    process.once('exit', () => complete())
    process.kill()
  })
}

test('closing the tab and restarting Spring preserves the observed device rule and history', async ({ browser, playwright }) => {
  const binary = process.env.KOHMAR_TEST_DEVICE_LINK
  test.skip(!binary, 'Pass the device restart fixture')
  test.setTimeout(180000)
  const directory = mkdtempSync(resolve(tmpdir(), 'kohmar-restart-'))
  const baseURL = 'https://127.0.0.1:9444'
  const environment = { ...process.env, KOHMAR_WEB_FIXTURE_DIR: directory, KOHMAR_WEB_FIXTURE_PORT: '9444' }
  const log = resolve(directory, 'server.log')
  const start = () => {
    const fd = openSync(log, 'a')
    try {
      return spawn('python3', ['../tests/serve_fixture.py'], { env: environment, stdio: ['ignore', fd, fd] })
    } finally { closeSync(fd) }
  }
  const api = await playwright.request.newContext({ baseURL, ignoreHTTPSErrors: true,
    extraHTTPHeaders: { Connection: 'close', Authorization: `Basic ${Buffer.from('fixture:fixture-password').toString('base64')}` },
  })
  let server = start()
  let device: ReturnType<typeof run> | undefined
  try {
    await expect.poll(async () => (await api.get('/api/session', { timeout: 1500 }).catch(() => undefined))?.status(),
      { timeout: 65000, intervals: [300, 800, 1200] }).toBe(200)
    device = run(binary!, ['exchangesAgainAfterWebServerRestartsWithoutReleasingTheRule'], {
      env: { ...process.env, KOHMAR_TEST_RESTART_CONFIG: resolve(directory, 'device.json') },
    })
    // Capture a rejection immediately while the browser is changing server state.
    void device.catch(() => {})
    const context = await browser.newContext({ ignoreHTTPSErrors: true })
    const page = await context.newPage()
    await page.goto(baseURL)
    await page.getByLabel('Имя пользователя').fill('fixture')
    await page.getByLabel('Пароль').fill('fixture-password')
    await page.getByRole('button', { name: 'Войти' }).click()
    await expect(page.getByRole('row').filter({ hasText: 'Подтверждено' })).toHaveCount(1, { timeout: 15000 })
    await page.close()
    const openTab = await context.newPage()
    await openTab.goto(baseURL)
    await openTab.getByLabel('Имя пользователя').fill('fixture')
    await openTab.getByLabel('Пароль').fill('fixture-password')
    await openTab.getByRole('button', { name: 'Войти' }).click()
    await openTab.getByRole('button', { name: 'Эксперименты' }).click()
    await openTab.getByLabel('Сценарий').selectOption('import')
    await openTab.getByLabel('Файлы', { exact: true }).setInputFiles({
      name: 'report.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
    })
    await stop(server)
    await new Promise(resolve => setTimeout(resolve, 2700))
    server = start()
    await expect.poll(async () => (await api.get('/api/session', { timeout: 1500 }).catch(() => undefined))?.status(),
      { timeout: 65000, intervals: [300, 800, 1200] }).toBe(200)
    await device
    const state = await (await api.get('/api/devices/lab')).json()
    expect(state.events.filter((entry: { type: string }) => entry.type === 'alert')).toHaveLength(1)
    expect(state.snapshot.capture_active).toBe(true)
    expect(state.snapshot.automatic_rules).toHaveLength(1)
    await openTab.getByRole('button', { name: 'Открыть отчёты' }).press('Enter')
    await expect(openTab.getByRole('heading', { name: 'Результат Готово' })).toBeVisible({ timeout: 10000 })
    await context.close()
  } catch (failure) {
    console.error(readFileSync(log, 'utf8'))
    throw failure
  } finally {
    await stop(server)
    await api.dispose()
    rmSync(directory, { recursive: true, force: true })
  }
})
