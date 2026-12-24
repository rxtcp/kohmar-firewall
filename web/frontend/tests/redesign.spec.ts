import { expect, test } from '@playwright/test'

test('the workspace groups device actions and marks an offline snapshot', async ({ page }) => {
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online: false, last_contact: '2026-10-01T10:00:00Z',
    snapshot: { mode: 'monitoring', capture_active: true },
  } }))
  await page.goto('/')
  const navigation = page.getByRole('navigation', { name: 'Разделы', exact: true })
  await expect(navigation.getByRole('button')).toHaveText([
    'Обзор', 'Тревоги', 'Управление', 'Модели', 'Аналитика', 'Эксперименты',
  ])
  await expect(page.getByRole('region', { name: 'Режим Firewall' })).toContainText('Только мониторинг')
  await expect(page.getByText('Последний известный снимок', { exact: true })).toBeVisible()
  await navigation.getByRole('button', { name: 'Управление' }).press('Enter')
  await page.getByRole('button', { name: 'Журнал команд', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Команды устройства' })).toBeVisible()
  await navigation.getByRole('button', { name: 'Модели' }).press('Enter')
  await expect(page.getByRole('button', { name: 'Карта SOM', exact: true })).toBeVisible()
})

test('returning to a device ignores a snapshot from the previous selection', async ({ page }) => {
  await page.route('**/api/session', async route => {
    const response = await route.fetch()
    await route.fulfill({ json: { ...await response.json(), devices: ['lab', 'second'] } })
  })
  let releaseOld!: () => void
  let releaseCurrent!: () => void
  const old = new Promise<void>(resolve => { releaseOld = resolve })
  const current = new Promise<void>(resolve => { releaseCurrent = resolve })
  let requests = 0
  await page.route('**/api/devices/lab', async route => {
    const first = ++requests === 1
    await (first ? old : current)
    await route.fulfill({ json: {
      device_id: 'lab', online: true,
      snapshot: { mode: first ? 'protection' : 'monitoring' },
    } })
  })
  const initialRequest = page.waitForRequest('**/api/devices/lab')
  await page.goto('/')
  await initialRequest
  const device = page.getByLabel('Устройство')
  await device.selectOption('second')
  await device.selectOption('lab')
  const returnedRequest = page.waitForRequest('**/api/devices/lab')
  releaseOld()
  await returnedRequest
  const mode = page.getByRole('region', { name: 'Режим Firewall' })
  try {
    await expect(mode).toHaveCount(0)
  } finally {
    releaseCurrent()
  }
  await expect(mode).toContainText('Только мониторинг')
})

test('alert details return to the selected row and traffic marks missing measurements', async ({ page }) => {
  const time = Date.parse('2026-10-01T10:00:00Z')
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', online: true, boot_id: 'lab-session', snapshot: { mode: 'monitoring' },
    events: [{ type: 'alert', sequence: '1', alert_id: '14', boot_id: 'lab-session',
      detector: 'som', score: 78, threshold: 21, features: { packets: 20 } }],
  } }))
  await page.route('**/api/devices/lab/history?*', route => route.fulfill({ json: { points: [
    { time, allowed_pps: 8, blocked_pps: 0 },
    { time: time + 1200000, cpu_percent: 44 },
    { time: time + 2400000, allowed_pps: 10, blocked_pps: 2 },
  ] } }))
  await page.setViewportSize({ width: 360, height: 800 })
  await page.goto('/')
  await page.getByRole('button', { name: 'Все тревоги', exact: true }).press('Enter')
  const alert = page.getByRole('button', { name: '#14', exact: true })
  await alert.press('Enter')
  const details = page.getByRole('region', { name: 'Тревога #14' })
  await expect(details.getByRole('heading')).toBeFocused()
  await expect(details).toContainText('Оценка 78')
  await expect(details).toContainText('Порог 21')
  await details.getByRole('button', { name: 'Закрыть' }).press('Enter')
  await expect(alert).toBeFocused()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await page.getByRole('button', { name: 'Меню' }).press('Enter')
  await page.getByRole('button', { name: 'Аналитика', exact: true }).press('Enter')
  const slider = page.getByRole('slider', { name: 'История трафика' })
  await slider.press('Home')
  await expect(slider).toHaveAttribute('aria-valuetext', /Заблокировано 0 пак\/с/)
  await expect(page.getByText('Разрыв линии · нет данных')).toBeVisible()
})

test('recording is a separate model task and follows an observed command state', async ({ page }) => {
  const snapshot = {
    mode: 'monitoring', command_journal_available: true,
    training: { tcp_recording: false, som_recording: false, saving: false },
  }
  const operations: string[] = []
  await page.route('**/api/devices/lab', route => route.fulfill({ json: {
    device_id: 'lab', boot_id: 'boot', online: true, capabilities: ['commands'], snapshot,
  } }))
  await page.route('**/api/devices/lab/commands', route => {
    const type = route.request().postDataJSON().type
    operations.push(type)
    snapshot.training.tcp_recording = type === 'tcp_start'
    return route.fulfill({ json: {} })
  })
  await page.goto('/')
  await page.getByRole('button', { name: 'Модели', exact: true }).click()
  await page.getByRole('button', { name: 'Открыть запись' }).click()
  await page.getByRole('button', { name: 'Начать PST' }).click()
  await expect(page.getByText('PST записывает последовательности.')).toBeVisible()
  await page.getByRole('button', { name: 'Сохранить PST' }).click()
  await expect(page.getByText('PST записывает последовательности.')).toBeHidden({ timeout: 12_000 })
  await page.getByRole('button', { name: 'Отменить запись' }).click()
  await expect.poll(() => operations).toEqual(['tcp_start', 'tcp_stop', 'training_cancel'])
})
