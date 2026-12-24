import { expect, test } from '@playwright/test'
import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { promisify } from 'node:util'

const run = promisify(execFile)

async function closeFixture(fixture: ChildProcess) {
  if (fixture.exitCode !== null || fixture.signalCode !== null) return
  await new Promise<void>(complete => {
    const timer = setTimeout(() => fixture.kill(), 3000)
    fixture.once('exit', () => { clearTimeout(timer); complete() })
    fixture.stdin?.end()
  })
}

test('browser opens the dashboard without credentials and retries a failed session load', async ({ page }) => {
  await page.route('**/api/session', route => route.fulfill({ status: 503 }), { times: 1 })
  await page.goto('/')
  await expect(page.getByRole('alert')).toContainText('503')
  const sessionRequest = page.waitForRequest('**/api/session')
  await page.getByRole('button', { name: 'Повторить' }).press('Enter')
  expect(await (await sessionRequest).headerValue('authorization')).toBeNull()
  await expect(page.getByRole('combobox', { name: 'Устройство' })).toHaveValue('lab')
  await expect(page.getByRole('alert')).toHaveCount(0)
  await expect(page.locator('input[type=password]')).toHaveCount(0)
})

test('experiments remain available when the browser has no devices', async ({ page }) => {
  await page.route('**/api/session', async route => {
    const response = await route.fetch()
    await route.fulfill({ json: { ...await response.json(), devices: [] } })
  })
  await page.goto('/')
  await expect(page.getByText('Нет доступных устройств.')).toBeVisible()
  await page.getByRole('button', { name: 'Эксперименты' }).press('Enter')
  await expect(page.getByLabel('Сценарий')).toBeVisible()
})

test('shared browser session respects the device list and requires CSRF for commands', async ({ request }) => {
  const session = await request.get('/api/session')
  expect(session.status()).toBe(200)
  expect(await session.json()).toMatchObject({ user: 'fixture', operator: true, devices: ['lab'] })
  expect((await request.get('/api/devices/lab')).status()).toBe(200)
  expect((await request.get('/api/devices/lab/history?minutes=1')).status()).toBe(200)
  expect((await request.get('/api/devices/lab/audit?minutes=5')).status()).toBe(403)
  const headers = { Authorization: `Basic ${Buffer.from('admin:fixture-password').toString('base64')}` }
  expect((await request.get('/api/devices/lab/audit?minutes=5',{headers})).status()).toBe(200)
  expect((await request.get('/api/devices/other/audit?minutes=5',{headers})).status()).toBe(404)
  expect((await request.get('/api/devices/other')).status()).toBe(404)
  const rejected = await request.post('/api/devices/lab/commands', { data: {} })
  expect(rejected.status()).toBe(403)
  expect(rejected.headers()['x-kohmar-csrf']).toBe('refresh')
})

test('browser sees the confirmed rule from an alert captured while disconnected', async ({ page }) => {
  const binary = process.env.KOHMAR_TEST_DEVICE_LINK
  test.skip(!binary, 'Pass the CTest device link fixture via KOHMAR_TEST_DEVICE_LINK')
  await page.goto('/')
  await expect(page.getByText('Тревог нет.')).toBeVisible()

  await run(binary!, ['alertLinksToObservedAutomaticRuleWhileExchangeIsDisconnected'], {
    env: { ...process.env, KOHMAR_TEST_DEVICE_CONFIG: resolve(process.env.KOHMAR_WEB_FIXTURE_DIR!, 'device.json') },
  })
  const alert = page.getByRole('row').filter({ hasText: 'Подтверждено' })
  await expect(alert).toHaveCount(1)
  await expect(alert).toContainText('PST')
  await expect(alert).toContainText('-1')
})

test('unknown certificate and missing certificate cannot submit device telemetry', async ({ playwright }) => {
  const directory = process.env.KOHMAR_WEB_FIXTURE_DIR!
  const message = JSON.parse(readFileSync('../../contracts/v1/exchange.json', 'utf8'))
  for (const identity of [undefined, 'other']) {
    const context = await playwright.request.newContext({
      baseURL: 'https://127.0.0.1:9443',
      ignoreHTTPSErrors: true,
      clientCertificates: identity ? [{
        origin: 'https://127.0.0.1:9443',
        certPath: resolve(directory, `${identity}.pem`),
        keyPath: resolve(directory, `${identity}.key`),
      }] : [],
    })
    expect((await context.post('/device/v1/exchange', { data: message })).status()).toBe(403)
    await context.dispose()
  }
})

test('observer and a request for a different device are rejected by the server', async ({ request }) => {
  const headers = { Authorization: `Basic ${Buffer.from('observer:fixture-password').toString('base64')}` }
  const session = await request.get('/api/session', { headers })
  expect(session.ok()).toBeTruthy()
  const account = await session.json()
  expect(account).toMatchObject({ user: 'observer', operator: false })
  expect(await (await request.get('/api/devices/other', { headers })).status()).toBe(404)
  const response = await request.post('/api/devices/lab/commands', {
    headers: { ...headers, [account.csrf_header]: account.csrf }, data: {},
  })
  expect(response.status()).toBe(403)
})

test('operator creates, edits and removes a rule using the device policy snapshot', async ({ page }) => {
  const binary = process.env.KOHMAR_TEST_DEVICE_LINK
  test.skip(!binary, 'Pass the device policy fixture')
  test.setTimeout(50000)
  const fixture = spawn(binary!, ['serveBrowserPolicyFixture'], {
    env: { ...process.env, KOHMAR_TEST_COMMAND_CONFIG: resolve(process.env.KOHMAR_WEB_FIXTURE_DIR!, 'device.json') },
    stdio: ['pipe', 'ignore', 'ignore'],
  })
  try {
    await page.goto('/')
    await page.getByRole('button', { name: 'Управление', exact: true }).click()
    await expect(page.getByRole('button', { name: 'Создать правило' })).toBeEnabled({ timeout: 18000 })
    await page.getByLabel('Источник (IPv4 или DNS)', { exact: true }).fill('192.0.2.18')
    await page.getByLabel('Приоритет', { exact: true }).fill('19')
    await page.getByRole('button', { name: 'Создать правило' }).click()
    await expect(page.getByRole('row').filter({ hasText: '192.0.2.18' })).toHaveCount(2, { timeout: 14000 })
    await page.getByRole('button', { name: 'Изменить 1' }).click()
    await page.getByLabel('Приоритет', { exact: true }).fill('24')
    await page.getByRole('button', { name: 'Сохранить правило' }).click()
    await expect(page.getByRole('row').filter({ hasText: /24.*192\.0\.2\.18/ })).toHaveCount(2, { timeout: 14000 })
    await page.getByRole('button', { name: 'Удалить 1' }).click()
    await expect(page.getByRole('row').filter({ hasText: '192.0.2.18' })).toHaveCount(0, { timeout: 14000 })
  } finally { await closeFixture(fixture) }
})

test('operator saves settings and opens SOM cell details with no local GUI', async ({ page }) => {
  const binary = process.env.KOHMAR_TEST_DEVICE_LINK
  test.skip(!binary, 'Pass the device settings fixture')
  test.setTimeout(50000)
  const fixture = spawn(binary!, ['serveBrowserPolicyFixture'], {
    env: { ...process.env, KOHMAR_TEST_COMMAND_CONFIG: resolve(process.env.KOHMAR_WEB_FIXTURE_DIR!, 'device.json') },
    stdio: ['pipe', 'ignore', 'ignore'],
  })
  try {
    await page.goto('/')
    await page.getByRole('button', { name: 'Модели', exact: true }).click()
    await page.getByRole('button', { name: 'Настройки', exact: true }).click()
    await expect(page.getByRole('button', { name: 'Сохранить настройки' })).toBeEnabled({ timeout: 18000 })
    await page.getByLabel('Порог PST', { exact: true }).fill('38')
    await page.getByRole('button', { name: 'Сохранить настройки' }).click()
    await expect(page.getByRole('row').filter({ hasText: /settings.*Подтверждено/ })).toHaveCount(1, { timeout: 14000 })
    await page.getByRole('button', { name: 'Восстановить наблюдаемые значения' }).click()
    await expect(page.getByLabel('Порог PST', { exact: true })).toHaveValue('38')
    await page.getByRole('button', { name: 'Карта SOM', exact: true }).click()
    await page.getByRole('button', { name: 'Ячейка 1, 1', exact: true }).click()
    await expect(page.getByText(/Веса /)).toBeVisible({ timeout: 14000 })
  } finally { await closeFixture(fixture) }
})

test('lost command response preserves the operation ID across a reload', async ({ page }) => {
  const submitted: string[] = []
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online: true, capabilities: ['commands'], snapshot: { command_journal_available: true },
  } }))
  await page.route('**/api/devices/lab/commands', async route => {
    submitted.push(route.request().postDataJSON().command_id)
    if (submitted.length === 1) return route.abort()
    await route.fulfill({ json: route.request().postDataJSON() })
  })
  for (let attempt = 0; attempt < 2; ++attempt) {
    await page.goto('/')
    await page.getByRole('button', { name: 'Управление', exact: true }).click()
    await page.getByRole('button', { name: 'Сверить политику и DNS' }).press('Enter')
    if (!attempt) await expect(page.getByRole('alert')).toBeVisible()
  }
  await expect(page.getByRole('status')).toContainText(submitted[0])
  expect(submitted).toEqual([submitted[0], submitted[0]])
  await page.getByRole('button', { name: 'Сверить политику и DNS' }).click()
  await expect.poll(() => submitted.length).toBe(3)
  expect(submitted[2]).not.toBe(submitted[0])
})

test('after a lost response an already recorded operation is found without another POST', async ({ page }) => {
  const commands: string[] = []
  await page.route('**/api/devices/lab', async route => {
    const response = await route.fetch()
    const state = await response.json()
    await route.fulfill({ json: { ...state, online: true, capabilities: ['commands'],
      snapshot: { command_journal_available: true } } })
  })
  await page.route('**/api/devices/lab/commands', async route => {
    const response = await route.fetch()
    expect(response.status()).toBe(200)
    commands.push((await response.json()).command_id)
    await route.abort()
  })
  await page.goto('/')
  await page.getByRole('button', { name: 'Управление', exact: true }).click()
  const send = page.getByRole('button', { name: 'Сверить политику и DNS' })
  await expect(send).toBeEnabled()
  await send.press('Enter')
  await expect(page.getByRole('alert')).toBeVisible()
  await send.press('Enter')
  await expect(page.getByRole('status')).toContainText(commands[0])
  expect(commands).toHaveLength(1)
})

test('command journal distinguishes device replies from the latest observed firewall state', async ({ page }) => {
  const now = new Date('2026-10-01T10:00:00Z')
  await page.clock.install({ time: now })
  await page.clock.pauseAt(new Date(now.getTime() + 1000))
  const device = {
    device_id: 'lab', online: true, boot_id: 'lab-boot', last_contact: '2026-10-01T09:59:55Z',
    capabilities: ['commands', 'firewall_mode'],
    snapshot: { mode: 'monitoring', command_journal_available: true },
    commands: {
      applied: {
        command_id: 'applied', type: 'firewall_mode', status: 'applied', parameters: { mode: 'protection' },
        created_at: '2026-10-01T09:59:20Z', observed_at: '2026-10-01T09:59:22Z',
      },
      delivered: {
        command_id: 'delivered', type: 'policy_sync', status: 'delivered', created_at: '2026-10-01T09:59:55Z',
      },
    },
  }
  await page.route('**/api/devices/lab', route => route.fulfill({ json: device }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
  await page.getByRole('button', { name: 'Журнал команд', exact: true }).press('Enter')
  const snapshot = page.getByRole('region', { name: 'Последний снимок устройства' })
  await expect(snapshot).toContainText('Только мониторинг')
  await expect(snapshot).toContainText('На связи')
  await expect(snapshot.locator('time')).toHaveAttribute('datetime', device.last_contact)
  await expect(snapshot.locator('time')).toHaveText('6 секунд назад')
  await page.clock.runFor(2000)
  await expect(snapshot.locator('time')).toHaveText('8 секунд назад')

  const accepted = page.getByRole('row').filter({ hasText: 'Режим Firewall' })
  await expect(accepted).toContainText('Запрошен режим «Защита»')
  await expect(accepted).toContainText('Подтверждено')
  await expect(accepted.locator('time').last()).toHaveAttribute('datetime', device.commands.applied.observed_at)
  const awaiting = page.getByRole('row').filter({ hasText: 'Сверка политики и DNS' })
  await expect(awaiting).toContainText('Отправлено')
  await expect(awaiting).toContainText('Нет ответа')
  await expect(awaiting.locator('time')).toHaveCount(1)

  device.online = false
  await page.getByRole('button', { name: 'Обновить данные' }).click()
  await expect(snapshot).toContainText('Нет связи')
  await expect(snapshot).toContainText('Только мониторинг')
  await page.setViewportSize({ width: 360, height: 740 })
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
})
