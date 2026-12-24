import { expect, test, type APIRequestContext } from '@playwright/test'
import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { promisify } from 'node:util'

const device = '/api/devices/lab'

type AuditEntry = { command: { command_id: string, result?: { status: string } }, status: string, time: string }

async function commandHistory(request: APIRequestContext, id: string) {
  const headers = { Authorization: `Basic ${Buffer.from('admin:fixture-password').toString('base64')}` }
  const response = await request.get(device + '/audit?minutes=5', { headers })
  expect(response.status()).toBe(200)
  const { entries }: { entries: AuditEntry[] } = await response.json()
  return entries.filter(entry => entry.command.command_id === id).reverse()
}

test('v1 records an offline alert and confirms one policy sync after losing the browser response', async ({
  page, request,
}, info) => {
  const binary = process.env.KOHMAR_TEST_DEVICE_LINK
  test.skip(!binary, 'Pass the device link fixture')
  test.setTimeout(60000)
  const config = resolve(process.env.KOHMAR_WEB_FIXTURE_DIR!, 'device.json')
  const start = performance.now()
  const traffic: { ms: number, event: string }[] = []
  function note(event: string) {
    traffic.push({ ms: Math.round(performance.now() - start), event })
  }
  page.on('request', req => {
    const path = new URL(req.url()).pathname
    if (path.startsWith('/api/')) note(req.method() + ' ' + path)
  })
  await page.setViewportSize({ width: 360, height: 800 })
  await page.goto('/')
  await page.getByRole('button', { name: 'Меню' }).press('Enter')
  await page.getByRole('button', { name: 'Эксперименты' }).press('Enter')
  await expect(page.getByLabel('Сценарий')).toHaveValue('score')
  await expect(page.getByRole('button', { name: 'Запустить эксперимент' })).toBeDisabled()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await page.screenshot({ path: info.outputPath('mobile.png'), fullPage: true })

  await page.setViewportSize({ width: 1280, height: 800 })
  await page.goto('/')
  await promisify(execFile)(binary!, ['alertLinksToObservedAutomaticRuleWhileExchangeIsDisconnected'], {
    env: { ...process.env, KOHMAR_TEST_DEVICE_CONFIG: config },
  })
  note('C++ confirmed telemetry')
  const state = await (await request.get(device)).json()
  const events = state.events.filter((e: { boot_id: string }) => e.boot_id === state.boot_id)
  expect(events).toMatchObject([
    { sequence: '1', type: 'alert', detector: 'pst' },
    { sequence: '2', type: 'rule_linked', rule_id: -1 },
    { sequence: '3', type: 'rule_status', rule_id: -1, status: 'applied' },
  ])
  expect(events[1].alert_id).toBe(events[0].alert_id)
  await expect(page.getByRole('row').filter({ hasText: 'Подтверждено' }).filter({ hasText: 'PST' }).first()).toBeVisible()
  const client = spawn(binary!, ['serveBrowserPolicyFixture'], {
    env: { ...process.env, KOHMAR_TEST_COMMAND_CONFIG: config }, stdio: ['pipe', 'ignore', 'inherit'],
  })
  const closed = once(client, 'close')
  try {
    await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
    const send = page.getByRole('button', { name: 'Сверить политику и DNS' })
    await expect(send).toBeEnabled({ timeout: 15000 })
    const guide = page.getByRole('button', { name: 'Справка' })
    await guide.press('Enter')
    await expect(page.getByRole('dialog').getByRole('button', { name: 'Закрыть' })).toBeFocused()
    await page.keyboard.press('Escape')
    await expect(guide).toBeFocused()
    const ids: string[] = []
    await page.route('**/api/devices/lab/commands', async route => {
      const response = await route.fetch()
      expect(response.status()).toBe(200)
      const command = await response.json()
      expect(command).toMatchObject({ type: 'policy_sync', status: 'queued' })
      ids.push(command.command_id)
      note('200 queued, response discarded')
      await route.abort()
    })
    await send.press('Enter')
    await expect(page.getByRole('alert')).toContainText('Не удалось отправить команду')
    await expect(page.getByRole('alert')).toBeFocused()
    note('error focused')
    await page.keyboard.press('Tab')
    await expect(page.getByRole('button', { name: 'Скрыть ошибку' })).toBeFocused()
    await send.press('Enter')
    await expect(page.getByRole('status')).toContainText(ids[0])
    note('recovered ID')
    await page.getByRole('navigation', { name: 'Подразделы' }).getByRole('button', { name: 'Журнал команд' }).press('Enter')
    await expect(page.getByRole('row').filter({ hasText: ids[0] })).toContainText('Подтверждено', { timeout: 18000 })
    note('UI confirmed')
    expect(ids).toHaveLength(1)
    const history = await commandHistory(request, ids[0])
    expect(history[0].status).toBe('queued')
    expect(history[1].status).toBe('delivered')
    expect(history.at(-1)?.command.result).toMatchObject({ status: 'applied', command_id: ids[0] })
    const origin = Date.parse(history[0].time)
    const times = history.map(({ status, time }) => ({ status, ms: Date.parse(time) - origin }))
    expect(times.at(-1)?.ms).toBeGreaterThan(times[1].ms)
    await page.screenshot({ path: info.outputPath('confirmed.png'), fullPage: true })
    writeFileSync(info.outputPath('v1.json'), JSON.stringify({
      traffic, audit: times, events: events.map(({ sequence, type }: { sequence: string, type: string }) =>
        ({ sequence, type })),
    }, null, 2))
  } finally {
    client.stdin.end()
    expect((await closed)[0]).toBe(0)
  }
})
