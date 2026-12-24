import { expect, test, type Page } from '@playwright/test'
import type { Snapshot } from '../src/device'

const snapshot = {
  capture_active: true, captured_packets: '12000', processed_packets: '11998',
  kernel_losses: '2', ring_losses: '0', capture_queue_losses: '0', score_queue_losses: '0', dropped_events: '0',
  score_samples: [
    { detector: 'pst', timestamp_ns: '1700000000000000000', score: 17, threshold: 25, alert: false },
    { detector: 'som', timestamp_ns: '1700000001000000000', score: 42, threshold: 30, alert: true },
  ],
  automatic_rules: [{ rule_id: -1, packets_matched: '4' }],
  command_journal_available: true,
}
const events = [
  { type: 'alert', sequence: '1', alert_id: '13', detector: 'pst', score: 50, threshold: 25 },
  { type: 'alert', sequence: '2', alert_id: '14', detector: 'som', score: 42, threshold: 30, can_correct: true },
  { type: 'rule_linked', sequence: '3', alert_id: '14', rule_id: -1 },
  { type: 'rule_status', sequence: '4', rule_id: -1, status: 'applied' },
].map(event => ({ ...event, boot_id: 'one', observed_at: '2023-11-14T22:13:21Z' }))

async function monitor(page: Page, online = true) {
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online, boot_id: 'one', capabilities: ['commands'], snapshot, events,
  } }))
  await page.goto('/')
}

test('overview separates loss counters and lets the keyboard inspect detector samples', async ({ page }) => {
  await monitor(page)
  await expect(page.getByRole('heading', { name: 'Обзор устройства' })).toBeVisible()
  await page.getByRole('button', { name: 'Потери', exact: true }).press('Enter')
  await expect(page.getByRole('dialog')).toContainText('Ядро')
  await page.keyboard.press('Escape')
  const chart = page.getByRole('slider', { name: 'Оценка детектора' })
  await chart.press('Home')
  await expect(chart).toHaveAttribute('aria-valuetext', /PST.*17.*25/)
  await chart.press('ArrowRight')
  await expect(chart).toHaveAttribute('aria-valuetext', /SOM.*42.*30/)
})

test('stopping the firewall clears the session alert count and keeps the alert journal available', async ({ page }) => {
  const running: Snapshot = { ...snapshot, mode: 'monitoring', daemon_running: true, alerts_total: '17' }
  const stopped: Snapshot = { mode: 'stopped', daemon_running: false, module_loaded: false, capture_active: false }
  let state = { boot_id: 'one', snapshot: running }
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online: true, events, ...state,
  } }))
  await page.goto('/')
  const card = page.getByRole('button', { name: 'Открыть журнал тревог' })
  const total = card.locator('strong')
  await expect(total).toHaveText('17')
  await expect(card).toHaveAccessibleDescription('Тревоги за сеанс 17')

  state = { boot_id: 'standby', snapshot: stopped }
  await page.getByRole('button', { name: 'Обновить данные' }).click()
  await expect(total).toHaveText('—')
  await page.reload()
  await expect(total).toHaveText('—')
  await card.press('Enter')
  await expect(page.getByText('Найдено 2', { exact: true })).toBeVisible()

  state = { boot_id: 'two', snapshot: { ...running, alerts_total: '0' } }
  await page.getByRole('button', { name: 'Обзор', exact: true }).click()
  await page.getByRole('button', { name: 'Обновить данные' }).click()
  await expect(total).toHaveText('0')
})

test('filters alerts and follows a linked rule on a narrow screen without allowing offline correction', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 })
  await monitor(page, false)
  await expect(page.getByText(/Показано последнее состояние/)).toBeVisible()
  await page.getByRole('button', { name: 'Все тревоги' }).press('Enter')
  await page.getByRole('combobox', { name: 'Детектор', exact: true }).selectOption('som')
  await expect(page.getByRole('row')).toHaveCount(2)
  await expect(page.getByRole('button', { name: 'Ложная тревога' })).toBeDisabled()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await page.getByRole('button', { name: 'Правило -1', exact: true }).press('Enter')
  await expect(page.locator('#automatic-rule--1')).toBeFocused()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
})

test('experiment scenarios explain the expected input and preserve navigation on mobile', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 780 })
  await page.route('**/api/experiments', route => route.fulfill({ json: [] }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Меню' }).press('Enter')
  await page.getByRole('button', { name: 'Эксперименты' }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Новый эксперимент' })).toBeVisible()
  await page.getByLabel('Сценарий').selectOption('dataset')
  await expect(page.getByText(/манифест/i)).toBeVisible()
  await expect(page.getByLabel('Датасет', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Запустить эксперимент' })).toBeDisabled()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 375)
})

test('report selection focuses the original observation and returns to its row', async ({ page }) => {
  const job = { id: 'report', status: 'complete', options: { mode: 'import' },
    created_at: '2023-11-14T22:13:21Z', artifacts: [{ path: 'scores.jsonl', size: 100 }] }
  await page.route('**/api/experiments', route => route.fulfill({ json: [job] }))
  await page.route('**/api/experiments/report', route => route.fulfill({ json: job }))
  await page.route('**/api/experiments/report/rows?*', route => route.fulfill({ json: {
    rows: [{ line: 1, value: { ...snapshot.score_samples[1], observation_id: 17 } }], more: false,
  } }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Эксперименты' }).click()
  await page.getByRole('button', { name: /Импорт готовых отчётов/ }).press('Enter')
  const row = page.getByRole('button', { name: 'Оценка 17', exact: true })
  await row.press('Enter')
  await expect(page.getByRole('heading', { name: 'Исходная оценка 17' })).toBeFocused()
  await page.getByRole('button', { name: 'К строке 1' }).press('Enter')
  await expect(row).toBeFocused()
})

test('command history keeps delivery separate from confirmation and explains rejection', async ({ page }) => {
  const commands = Object.fromEntries(['delivered', 'applied', 'rejected'].map(status => [status, {
    command_id: 'id-' + status, type: 'policy_create', status, created_at: '2023-11-14T22:13:21Z',
    detail: status === 'rejected' ? 'Версия изменилась' : '',
  }]))
  await page.route('**/api/devices/lab', route => route.fulfill({ json: { device_id: 'lab', online: true, commands } }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
  await page.getByRole('button', { name: 'Журнал команд' }).press('Enter')
  const status = page.getByRole('combobox', { name: 'Статус команды' })
  await status.selectOption('delivered')
  await expect(page.getByRole('row')).toHaveCount(2)
  await expect(page.getByRole('row').last()).toContainText('Отправлено')
  await status.selectOption('rejected')
  await expect(page.getByRole('row').last()).toContainText('Версия изменилась')
})

test('mobile policy shows the rule actions and focuses the editor for that rule', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 })
  const rule = { rule_id: 7, direction: 1, verdict: 0, priority: 10, source: '192.0.2.9', protocol: 1 }
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online: true, capabilities: ['commands'],
    snapshot: { ...snapshot, policy: { version: 'test', desired: [rule] } },
  } }))
  await page.goto('/')
  await page.getByRole('button', { name: 'Меню' }).press('Enter')
  await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
  const edit = page.getByRole('button', { name: 'Изменить 7' })
  await expect(edit).toBeInViewport()
  await edit.press('Enter')
  await expect(page.getByRole('combobox', { name: 'Направление' })).toBeFocused()
  await expect(page.getByLabel('Источник (IPv4 или DNS)', { exact: true })).toHaveValue(rule.source)
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
})
