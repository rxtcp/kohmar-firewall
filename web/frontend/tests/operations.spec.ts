import { expect, test, type Page } from '@playwright/test'

const traffic = { in_bps: 1250000, out_bps: 15400, in_pps: 220, out_pps: 20, allowed_pps: 198,
  blocked_pps: 22, allowed: '200', blocked: '22' }
const snapshot = {
  capture_active: true, daemon_running: true, module_loaded: true, command_journal_available: true, mode: 'protection',
  filter: { enabled: true, configured: true, policy_ready: true, hooks_active: true },
  metrics: { uptime_seconds: 3661, memory_total_kib: '1000', memory_used_kib: '680', cpu_percent: 36, traffic },
  policy: { version: 'v', confirmed: [], desired: [] }, automatic_rules: [], score_samples: [],
}
async function live(page: Page) {
  await page.route('**/api/devices/lab', route => route.fulfill({ json: { device_id: 'lab', boot_id: 'abc',
    online: true, capabilities: ['commands','firewall_mode','lifecycle','mode_guard'], snapshot } }))
  await page.route('**/api/devices/lab/history?*', route => route.fulfill({ json: { points: [
    { ...traffic, time: Date.now()-3000 }, { ...traffic, time: Date.now() },
  ], audit: [] } }))
  await page.goto('/')
}
test('real traffic, period selector and keyboard navigation into component diagnostics', async ({page}) => {
  await live(page)
  await expect(page.getByRole('button', { name: /Результат/ })).toContainText('22')
  await page.getByRole('button', {name: /Фильтр ядра/}).press('Enter')
  await expect(page.getByRole('button',{name: 'Открыть правила'})).toBeEnabled()
  await page.getByRole('button',{name: '1 час', exact: true}).press('Enter')
  await expect(page.getByRole('slider',{name:'История трафика'})).toBeVisible()
  await page.getByRole('button',{name:'Компоненты',exact:true}).click()
  await page.getByText('Netfilter',{exact:true}).first().click()
  await expect(page.getByText(/Перехватчики активны/)).toBeVisible()
})
test('timed pause submits the selected interval and reason',async ({page})=>{
  await live(page)
  await page.route('**/api/devices/lab/commands', route=>route.fulfill({json:{}}))
  await page.getByRole('button', { name: 'Сменить режим' }).click()
  await page.getByLabel('Причина переключения').fill('Диагностика')
  await page.getByRole('button',{name:/Только мониторинг/}).click()
  await page.getByLabel('Срок мониторинга').selectOption('300')
  const sent = page.waitForRequest('**/api/devices/lab/commands')
  await page.getByRole('button',{name:'Перейти к мониторингу'}).click()
  expect((await sent).postDataJSON().parameters).toMatchObject({duration_seconds:300,reason:'Диагностика',boot_id:'abc'})
})

test('packet preview follows active subnet, checks overlap and sends one reorder command', async ({page}) => {
  const rules = [{rule_id: 7,direction:1,source:'192.0.2.0/24',priority:1,protocol:1,verdict:0},
    {rule_id: 8,direction:1,priority:2,protocol:0,verdict:1}]
  await page.route('**/api/devices/lab', route=>route.fulfill({ json:{device_id:'lab',boot_id:'abc',online:true,
    capabilities:['commands','policy_networks'],snapshot:{...snapshot,policy:{version:'v',confirmed:rules,desired:rules}}} }))
  await page.route('**/api/devices/lab/commands',route=>route.fulfill({json:{}}))
  await page.goto('/')
  await page.getByRole('button',{name:'Управление',exact:true}).click()
  const panel = page.locator('.scroll').filter({hasText:'Желаемые правила'})
  expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true)
  await page.getByLabel('Источник (IPv4 или DNS)',{exact:true}).fill('192.0.2.45')
  await expect(page.getByText(/Пересечение с правилом 8/)).toBeVisible()
  await page.getByText('Проверить пакет',{exact:true}).click()
  await page.getByLabel('IP отправителя').fill('192.0.2.8')
  await page.getByLabel('IP получателя').fill('10.0.0.1')
  await expect(page.getByText('Блокировать · правило 7')).toBeVisible()
  await page.getByLabel('IP отправителя').fill('192.0.3.8')
  await expect(page.getByText('Разрешить · правило 8')).toBeVisible()
  const sent = page.waitForRequest('**/api/devices/lab/commands')
  await page.getByRole('button',{name:'Поднять правило 8'}).press('Enter')
  expect((await sent).postDataJSON()).toMatchObject({type:'policy_reorder',parameters:{version:'v',order:[8,7]}})
})

test('keyboard alert review is bound to the exact boot and exports aggregated history', async ({page})=>{
  const event = {type:'alert',boot_id:'abc',alert_id:'14',sequence:'2',detector:'som',score:85,threshold:70,
    target:{source:'192.0.2.1',destination:'192.0.2.3',direction:1,protocol:2,verdict:0},features:{winner:6,packets:72}}
  await page.route('**/api/devices/lab',route=>route.fulfill({json:{device_id:'lab',boot_id:'abc',online:true,
    snapshot,events:[event],capabilities:['commands','alert_review']}}))
  await page.route('**/api/devices/lab/commands',route=>route.fulfill({json:{}}))
  await page.route('**/api/devices/lab/history?*',route=>route.fulfill({json:{points:[{...traffic,time:Date.now(),alerts:5,samples:12}]}}))
  await page.goto('/')
  await page.getByRole('button',{name:'#14'}).press('Enter')
  await expect(page.getByRole('dialog')).toContainText('Номер ячейки SOM')
  const sent=page.waitForRequest('**/api/devices/lab/commands')
  await page.getByRole('button',{name:'Подтвердить тревогу'}).press('Enter')
  expect((await sent).postDataJSON()).toMatchObject({type:'confirm_alert',parameters:{boot_id:'abc',alert_id:'14'}})
  await page.getByRole('button',{name:'Аналитика'}).click()
  await page.getByRole('button',{name:'7 дней'}).click()
  await expect(page.getByText('Получено тревог · 5')).toBeVisible()
  const download=page.waitForEvent('download')
  await page.getByRole('button',{name:'Скачать CSV'}).press('Enter')
  expect((await download).suggestedFilename()).toBe('lab-10080min.csv')
})

test('dashboard opens the authorized event stream and avoids polling between events',async ({page})=>{
  const response = page.waitForResponse('**/api/devices/lab/stream')
  await page.goto('/')
  expect((await response).headers()['content-type']).toContain('text/event-stream')
  await expect(page.getByTitle('События от сервера')).toBeVisible()
})
