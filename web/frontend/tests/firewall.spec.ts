import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { once } from 'node:events'

test('operator follows the traffic path, pauses filtering, stops the daemon and resumes protection', async ({ page }) => {
  const binary = process.env.KOHMAR_TEST_DEVICE_LINK
  test.skip(!binary, 'Requires the device fixture')
  test.setTimeout(80000)
  const directory = process.env.KOHMAR_WEB_FIXTURE_DIR!
  const config = resolve(directory, 'device.json')
  const marker = resolve(directory, 'stop-request')
  const start = (resume = '') => spawn(binary!, ['serveBrowserPolicyFixture'], {
    env: { ...process.env, KOHMAR_TEST_COMMAND_CONFIG: config, KOHMAR_TEST_STOP_REQUEST: marker,
      KOHMAR_TEST_RESUME_ID: resume }, stdio: ['pipe', 'ignore', 'inherit'],
  })
  let daemon = start()
  let standby
  try {
    await page.goto('/')
    const panel = page.getByRole('region', { name: 'Режим Firewall' })
    const active = panel.locator('[aria-pressed=true]')
    await expect(active).toContainText('Защита', { timeout: 15000 })
    await page.getByRole('button', { name: 'Эксперименты', exact: true }).press('Enter')
    await page.getByRole('button', { name: 'Сравнение отчётов', exact: true }).press('Enter')
    await expect(page.getByRole('heading', { name: 'Сравнение отчётов', exact: true })).toBeVisible()
    await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
    await expect(page.getByRole('region', { name: 'Матрица отчётов' })).toBeVisible()
    await page.getByRole('radio', { name: 'SOM', exact: true }).check()
    await page.getByRole('button', { name: 'Обзор', exact: true }).press('Enter')
    await expect(active).toContainText('Защита')
    await page.getByRole('button', { name: 'Эксперименты', exact: true }).press('Enter')
    await page.getByRole('button', { name: 'Java и C++', exact: true }).press('Enter')
    await expect(page.getByRole('heading', { name: 'Связь Java и C++' })).toBeVisible()
    await page.getByRole('button', { name: 'Обзор', exact: true }).press('Enter')
    await expect(active).toContainText('Защита')
    await page.getByRole('button', { name: /Фильтр ядра/ }).press('Enter')
    await expect(page.getByText(/Сохранённых правил в ядре/)).toBeVisible()
    await panel.getByRole('button', { name: 'Сменить режим' }).press('Enter')
    await panel.getByRole('button', { name: /Только мониторинг/ }).press('Enter')
    await page.keyboard.press('Escape')
    await expect(active).toContainText('Защита')
    await panel.getByRole('button', { name: /Только мониторинг/ }).click()
    await page.getByRole('button', { name: 'Перейти к мониторингу' }).click()
    await expect(active).toContainText('Только мониторинг', { timeout: 14000 })
    await expect(page.getByRole('button', { name: /Фильтр ядра/ })).toContainText('Пропуск')
    await panel.getByRole('button', { name: /Полная остановка/ }).click()
    await page.getByRole('button', { name: 'Остановить полностью' }).click()
    await expect.poll(() => existsSync(marker) && daemon.exitCode === 0, { timeout: 14000 }).toBe(true)
    const stopId = readFileSync(marker, 'utf8')
    standby = spawn('python3', ['-c', `
import sys
from pathlib import Path
from tools.firewall_standby import Standby
mode, key = Standby(Path(sys.argv[1])).wait(sys.argv[2], "", lambda: False, lambda: False)
assert mode == "trial"
print(key)
`, config, stopId], { cwd: resolve('../..'), stdio: ['ignore', 'pipe', 'inherit'] })
    const resumed = once(standby.stdout, 'data')
    await expect(active).toContainText('Полная остановка', { timeout: 12000 })
    await expect(page.getByRole('button', { name: /Копия пакета/ })).toContainText('Отключено')
    await panel.getByRole('button', { name: /Защита/ }).press('Enter')
    const [identifier] = await resumed
    daemon = start(identifier.toString().trim())
    await expect(active).toContainText('Защита', { timeout: 14000 })
    await expect(page.getByRole('status')).toContainText('Подтверждено', { timeout: 14000 })
    await page.setViewportSize({ width: 360, height: 740 })
    await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  } finally {
    if (standby && standby.exitCode === null) standby.kill()
    daemon.stdin.end()
  }
})

test('actual filter flags override the requested mode and a stale confirmation cannot stop a new session', async ({ page }) => {
  const snapshot = {
    capture_active: true, daemon_running: true, module_loaded: true, command_journal_available: true,
    filter: { configured: false, enabled: true, policy_ready: true, hooks_active: true },
  }
  const device = { device_id: 'lab', online: true, boot_id: 'first', capabilities: ['commands', 'firewall_mode', 'lifecycle'],
    snapshot, commands: {} as Record<string, unknown> }
  let posts = 0
  await page.route('**/api/devices/lab', route => route.fulfill({ json: device }))
  await page.route('**/api/devices/lab/commands', route => {
    posts++
    return route.fulfill({ status: 409, json: { detail: 'Устройство перезапустилось' } })
  })
  await page.goto('/')
  const panel = page.getByRole('region', { name: 'Режим Firewall' })
  await panel.getByRole('button', { name: 'Сменить режим' }).press('Enter')
  const monitor = panel.getByRole('button', { name: /Только мониторинг/ })
  const protect = panel.getByRole('button', { name: /Защита/ })
  const stop = panel.getByRole('button', { name: /Полная остановка/ })
  await expect(monitor).toHaveAttribute('aria-pressed', 'true')
  await stop.press('Enter')
  await expect(page.getByRole('dialog')).toBeVisible()
  device.boot_id = 'second'
  await expect(page.getByRole('dialog')).toHaveCount(0)
  expect(posts).toBe(0)
  await protect.press('Enter')
  await expect(page.getByRole('alert')).toContainText('Устройство перезапустилось')
  device.commands = { id: { command_id: 'id', type: 'firewall_mode', parameters: { mode: 'protection' }, status: 'delivered' } }
  await page.getByRole('button', { name: 'Обновить данные' }).click()
  await expect(protect).toBeDisabled()
  await expect(stop).toBeDisabled()
  await expect(monitor).toHaveAttribute('aria-pressed', 'true')
  device.commands = {}
  device.capabilities.pop()
  await page.getByRole('button', { name: 'Обновить данные' }).click()
  await expect(protect).toBeEnabled()
  await expect(stop).toBeDisabled()
  await expect(panel).toContainText('диспетчер запуска')
  device.online = false
  await page.getByRole('button', { name: 'Обновить данные' }).click()
  await expect(protect).toBeDisabled()
  expect(posts).toBe(1)
})

test('failed module removal keeps protection unconfirmed and lets the operator retry the stop', async ({ page }) => {
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online: true, boot_id: 'standby', capabilities: ['commands', 'firewall_mode', 'lifecycle'],
    snapshot: { daemon_running: false, module_loaded: true, capture_active: false,
      command_journal_available: true, lifecycle_error: 'unload_failed' },
    commands: { stop: { command_id: 'stop', type: 'firewall_mode', status: 'rejected',
      parameters: { mode: 'stopped' }, result: { reason: 'unload_failed' } } },
  } }))
  await page.goto('/')
  const panel = page.getByRole('region', { name: 'Режим Firewall' })
  await panel.getByRole('button', { name: 'Сменить режим' }).press('Enter')
  await expect(panel.locator('[aria-pressed=true]')).toHaveCount(0)
  await expect(panel).toContainText('Не удалось выгрузить модуль')
  await expect(panel.getByRole('button', { name: /Защита/ })).toBeDisabled()
  await expect(panel.getByRole('button', { name: /Только мониторинг/ })).toBeDisabled()
  await expect(panel.getByRole('button', { name: /Полная остановка/ })).toBeEnabled()
})
