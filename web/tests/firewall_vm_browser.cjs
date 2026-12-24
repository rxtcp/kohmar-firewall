/* Drive the browser against a disposable guest. The guest receipt is independent of the web server. */
const { readFileSync, writeFileSync, renameSync, existsSync, rmSync } = require('node:fs')
const { resolve } = require('node:path')
const { randomUUID } = require('node:crypto')
const { chromium, expect } = require('../frontend/node_modules/@playwright/test')

const [baseURL, deviceId, guestDir, evidence] = process.argv.slice(2)
const modes = { monitoring: 'Только мониторинг', protection: 'Защита', stopped: 'Полная остановка' }
const records = []
let sequence = 0

async function guest(operation) {
  const identifier = String(++sequence).padStart(3, '0')
  const file = resolve(guestDir, `request-${identifier}.json`)
  writeFileSync(file + '.tmp', JSON.stringify(operation))
  renameSync(file + '.tmp', file)
  const reply = resolve(guestDir, `response-${identifier}.json`)
  await expect.poll(() => existsSync(reply), { timeout: 10000 }).toBe(true)
  return JSON.parse(readFileSync(reply, 'utf8'))
}

async function command(page, type, submit) {
  const response = page.waitForResponse(item => item.url().endsWith(`/api/devices/${deviceId}/commands`)
    && item.request().method() === 'POST' && item.request().postDataJSON()?.type === type)
  const start = Date.now()
  await submit()
  const result = await response
  expect(result.ok()).toBe(true)
  return { start, ...await result.json() }
}

async function device(context) {
  const response = await context.request.get('/api/devices/' + deviceId)
  expect(response.ok()).toBe(true)
  return response.json()
}

async function applied(context, commandId) {
  await expect.poll(async () => (await device(context)).commands?.[commandId]?.status,
    { timeout: 40000, intervals: [150, 300, 600] }).toBe('applied')
  return device(context)
}

async function openModes(page) {
  const panel = page.getByRole('region', { name: 'Режим Firewall' })
  const open = panel.getByRole('button', { name: 'Сменить режим', exact: true })
  if (await open.isVisible()) await open.press('Enter')
  return panel
}

async function enterMode(page, context, from, to) {
  const panel = await openModes(page)
  const active = panel.locator('[aria-pressed=true]')
  await expect(active).toContainText(modes[from])
  if (to === 'protection')
    await panel.getByLabel(/Пробное включение защиты/).uncheck()
  const submitted = await command(page, 'firewall_mode', async () => {
    await panel.getByRole('button', { name: new RegExp(modes[to]) }).press('Enter')
    if (to === 'stopped') await page.getByRole('button', { name: 'Остановить полностью' }).press('Enter')
    if (to === 'monitoring' && from === 'protection')
      await page.getByRole('button', { name: 'Перейти к мониторингу' }).press('Enter')
  })
  const state = await applied(context, submitted.command_id)
  const observed = Date.now()
  await expect(active).toContainText(modes[to], { timeout: 15000 })
  return { from, to, command: state.commands[submitted.command_id], boot_id: state.boot_id,
    reported: state.snapshot, start: submitted.start, api_visible: observed, browser_visible: Date.now() }
}

function verifyDelivery(sample, mode, rule) {
  const { before, after, received } = sample
  expect(received[1]).toHaveLength(3)
  expect(received[0]).toHaveLength(mode === 'protection' ? 0 : 3)
  expect(before.persisted).toContainEqual([rule.rule_id, rule.destination_port])
  if (mode === 'stopped') {
    expect(before.module || after.module || before.pids.length > 0 || after.pids.length > 0).toBe(false)
    return
  }
  expect(before.module && after.module).toBe(true)
  expect(before.pids).toHaveLength(1)
  expect(after.pids).toEqual(before.pids)
  const saved = state => state.rules.find(row => row[0] === rule.rule_id && row[5] === rule.destination_port)
  expect(saved(before)).toBeDefined()
  expect(saved(after)).toBeDefined()
  expect(before.flags[0] && before.flags[1] && before.flags[2]).toBe(mode === 'protection' ? 1 : 0)
  expect(after.traffic.traffic_in_packets - before.traffic.traffic_in_packets).toBeGreaterThanOrEqual(6)
  expect(after.traffic.traffic_blocked - before.traffic.traffic_blocked).toBe(mode === 'protection' ? 3 : 0)
  if (mode === 'protection') expect(saved(after)[9] - saved(before)[9]).toBe(3)
}

async function trialRollback(page, context, from, rule, trace) {
  const control = resolve(guestDir, 'disconnect')
  const panel = await openModes(page)
  const active = panel.locator('[aria-pressed=true]')
  await expect(active).toContainText(modes[from])
  await panel.getByLabel(/Пробное включение защиты/).check()
  const submitted = await command(page, 'firewall_mode', () => panel.getByRole('button', { name: /Защита/ }).press('Enter'))
  const id = submitted.command_id
  const ackLines = () => readFileSync(trace, 'utf8').split('\n')
    .filter(line => line.split(' result_ack=')[1]?.includes(id))
  let protectedAt
  await expect.poll(async () => {
    const state = (await guest('snapshot')).before
    if (state.flags?.slice(0, 3).every(flag => flag === 1)) protectedAt = state
    return !!protectedAt
  }, { timeout: 35000, intervals: [90, 150, 250] }).toBe(true)
  writeFileSync(control, '')
  const faultAt = Date.now()
  const receipt = { action: 'trial-rollback', from, command_id: id, protectedAt, faultAt }
  records.push(receipt)
  try {
    expect(ackLines()).toHaveLength(0)
    const during = await guest('packets')
    verifyDelivery(during, 'protection', rule)
    receipt.disconnected_packets = during
    await expect.poll(async () => {
      const state = (await guest('snapshot')).before
      if (from === 'stopped' ? !state.module && state.pids.length === 0 : state.flags?.[1] === 0)
        receipt.restoredAt = state
      return !!receipt.restoredAt
    }, { timeout: 47000, intervals: [200, 400, 800] }).toBe(true)
    receipt.rollback_ns = receipt.restoredAt.at_ns - protectedAt.at_ns
    expect(receipt.rollback_ns).toBeGreaterThan(22000000000)
    expect(receipt.rollback_ns).toBeLessThan(45000000000)
    expect(ackLines()).toHaveLength(0)
    if (from === 'monitoring') expect(receipt.restoredAt.pids).toEqual(protectedAt.pids)
  } finally { rmSync(control, { force: true }) }
  await expect.poll(async () => (await device(context)).online, { timeout: 20000 }).toBe(true)
  await expect(active).toContainText(modes[from], { timeout: 20000 })
  receipt.browser_visible = Date.now()
  await expect.poll(async () => (await device(context)).commands?.[id]?.status,
    { timeout: 15000 }).toBe('rejected')
  receipt.result = (await device(context)).commands[id].result
  expect(receipt.result.reason).toBe('trial_rolled_back')
  receipt.reconnected = await guest('snapshot')
  if (from === 'stopped') expect(receipt.reconnected.before.module).toBe(false)
  else expect(receipt.reconnected.before.pids).toEqual(protectedAt.pids)
  await page.screenshot({ path: resolve(evidence, `trial-rollback-${from}.png`), fullPage: true })
}

async function versionChecks(context, initial, rule, previous) {
  const session = await (await context.request.get('/api/session')).json()
  const headers = { [session.csrf_header]: session.csrf }
  const url = '/api/devices/' + deviceId + '/commands'
  const before = await guest('snapshot')
  const repeated = await context.request.post(url, { headers, data: {
    command_id: previous.command_id, type: previous.type, parameters: previous.parameters,
  } })
  expect(repeated.ok()).toBe(true)
  expect(await repeated.json()).toMatchObject({ command_id: previous.command_id, status: 'applied' })
  const staleBoot = await context.request.post(url, { headers, data: {
    command_id: randomUUID(), type: 'firewall_mode', parameters: { mode: 'protection', boot_id: initial.boot_id },
  } })
  expect(staleBoot.status()).toBe(409)
  const staleRule = randomUUID()
  const request = await context.request.post(url, { headers, data: {
    command_id: staleRule, type: 'policy_remove', parameters: { rule_id: rule.rule_id, version: initial.snapshot.policy.version },
  } })
  expect(request.ok()).toBe(true)
  await expect.poll(async () => (await device(context)).commands?.[staleRule]?.status, { timeout: 20000 }).toBe('rejected')
  const after = await guest('snapshot')
  expect(after.before.rules).toEqual(before.before.rules)
  expect(after.before.persisted).toEqual(before.before.persisted)
  expect(after.before.flags).toEqual(before.before.flags)
  records.push({ action: 'stale-and-repeat', repeated: previous.command_id, stale_boot_http: staleBoot.status(),
    stale_policy: (await device(context)).commands[staleRule], before: before.before, after: after.before })
}

async function timedMonitoring(page, context) {
  const panel = await openModes(page)
  for (const [seconds, restart] of [[300, false], [1800, true]]) {
    records.push(await enterMode(page, context, 'monitoring', 'protection'))
    const timer = await command(page, 'firewall_mode', async () => {
      await panel.getByRole('button', { name: /Только мониторинг/ }).press('Enter')
      await page.getByLabel('Срок мониторинга').selectOption(String(seconds))
      await page.getByRole('button', { name: 'Перейти к мониторингу' }).press('Enter')
    })
    const state = await applied(context, timer.command_id)
    expect(state.snapshot.mode_guard).toMatchObject({ phase: 'monitoring', restore_mode: 'protection' })
    expect(state.snapshot.mode_guard.seconds_left).toBeGreaterThan(seconds - 10)
    const entry = { action: 'timed-monitoring', seconds, timer: state.snapshot.mode_guard,
      command_id: timer.command_id, first_boot: state.boot_id }
    if (restart) {
      await enterMode(page, context, 'monitoring', 'stopped')
      const resumed = await enterMode(page, context, 'stopped', 'monitoring')
      expect(resumed.boot_id).not.toBe(state.boot_id)
      expect(resumed.reported.mode_guard?.phase).toBeUndefined()
      entry.after_restart = resumed
    } else {
      const canceled = await enterMode(page, context, 'monitoring', 'protection')
      expect(canceled.reported.mode_guard?.phase).toBeUndefined()
      entry.after_cancel = canceled
      await enterMode(page, context, 'protection', 'monitoring')
    }
    records.push(entry)
    await page.screenshot({ path: resolve(evidence, `timed-monitoring-${seconds}.png`), fullPage: true })
  }
}

async function run() {
  const browser = await chromium.launch({ executablePath: process.env.KOHMAR_CHROMIUM || '/usr/bin/chromium' })
  try {
    const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true })
    await expect.poll(() => existsSync(resolve(guestDir, 'fixture.json')), { timeout: 105000 }).toBe(true)
    const fixture = JSON.parse(readFileSync(resolve(guestDir, 'fixture.json'), 'utf8'))
    await expect.poll(async () => (await device(context)).snapshot?.mode, { timeout: 35000 }).toBe('monitoring')
    const initial = await device(context)
    const page = await context.newPage()
    await page.goto('/')
    await expect(page.getByRole('combobox', { name: 'Устройство' })).toHaveValue(deviceId)
    await page.getByRole('button', { name: 'Эксперименты', exact: true }).press('Enter')
    await expect(page.getByRole('heading', { name: 'Эксперименты', exact: true })).toBeVisible()
    if (process.env.KOHMAR_TEST_STAND_APPROVED === 'true') {
      await page.getByRole('button', { name: 'Стенд Firewall', exact: true }).press('Enter')
      await expect(page.getByRole('heading', { name: 'Стенд Firewall', exact: true })).toBeVisible()
      const stand = await (await context.request.get('/api/devices/' + deviceId + '/firewall-stand')).json()
      expect(stand).toMatchObject({ device_id: deviceId, trusted: true, ready: true, mode: 'monitoring' })
      await expect(page.getByText(stand.stand, { exact: true })).toBeVisible()
      await expect(page.getByText(stand.build_sha256, { exact: true })).toBeVisible()
      await page.screenshot({ path: resolve(evidence, 'stand.png'), fullPage: true })
      await page.getByRole('button', { name: 'Открыть управление Firewall' }).press('Enter')
    }
    await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
    const editor = page.locator('form.editor')
    await editor.getByLabel('Протокол').selectOption({ label: 'UDP' })
    await editor.getByLabel('Порт назначения').fill(String(fixture.ports[0]))
    const created = await command(page, 'policy_create', () => editor.getByRole('button', { name: 'Создать правило' }).press('Enter'))
    const afterCreate = await applied(context, created.command_id)
    const rule = afterCreate.snapshot.policy.desired.find(row => row.destination_port === fixture.ports[0])
    expect(rule).toBeDefined()
    await expect.poll(async () => (await device(context)).snapshot.policy.confirmed?.some(row => row.rule_id === rule.rule_id),
      { timeout: 20000 }).toBe(true)
    const added = await guest('snapshot')
    expect(added.before.persisted).toEqual([[rule.rule_id, fixture.ports[0]]])
    expect(added.before.rules.map(row => [row[0], row[5]])).toEqual(added.before.persisted)
    records.push({ action: 'create', fixture, rule, boot_id: initial.boot_id, command: afterCreate.commands[created.command_id],
      policy_version: afterCreate.snapshot.policy.version, kernel: added })
    await page.getByRole('button', { name: 'Обзор', exact: true }).press('Enter')
    let from = 'monitoring'
    const boots = new Set([initial.boot_id])
    for (const to of ['protection', 'monitoring', 'stopped', 'protection', 'stopped', 'monitoring']) {
      const step = await enterMode(page, context, from, to)
      records.push(step)
      if (from === 'stopped') {
        expect(boots.has(step.boot_id)).toBe(false)
        boots.add(step.boot_id)
      }
      step.kernel = await guest('packets')
      verifyDelivery(step.kernel, to, rule)
      await page.screenshot({ path: resolve(evidence, `mode-${from}-${to}.png`), fullPage: true })
      if (to === 'stopped') {
        expect(step.reported.capture_active).toBe(false)
        await page.reload()
        await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
        await page.getByRole('button', { name: 'Журнал команд', exact: true }).press('Enter')
        await expect(page.getByRole('heading', { name: 'Команды устройства', exact: true })).toBeVisible()
        expect((await device(context)).commands[step.command.command_id].status).toBe('applied')
        await page.getByRole('button', { name: 'Обзор', exact: true }).press('Enter')
      }
      from = to
    }
    if (process.env.KOHMAR_TEST_STAND_FAULTS === 'true') {
      const trace = process.env.KOHMAR_TEST_STAND_LOG
      if (!trace) throw new Error('The Firewall lab trace is required to verify the missing result acknowledgement')
      await versionChecks(context, initial, rule, records.find(row => row.to === 'protection').command)
      await trialRollback(page, context, 'monitoring', rule, trace)
      records.push(await enterMode(page, context, 'monitoring', 'stopped'))
      await trialRollback(page, context, 'stopped', rule, trace)
      records.push(await enterMode(page, context, 'stopped', 'monitoring'))
      await timedMonitoring(page, context)
    }
    await page.getByRole('button', { name: 'Управление', exact: true }).press('Enter')
    const removed = await command(page, 'policy_remove', () => page.getByRole('button', { name: `Удалить ${rule.rule_id}`, exact: true }).press('Enter'))
    const afterRemove = await applied(context, removed.command_id)
    records.push({ action: 'remove', command: afterRemove.commands[removed.command_id], kernel: await guest('snapshot') })
    expect(records.at(-1).kernel.before.persisted).toEqual([])
    expect(records.at(-1).kernel.before.rules).toEqual([])
  } finally {
    writeFileSync(resolve(evidence, 'mode-transitions.json'), JSON.stringify(records, null, 2))
    writeFileSync(resolve(guestDir, 'stop'), '')
    await browser.close()
  }
}

if (!baseURL || !deviceId || !guestDir || !evidence) throw new Error('Pass the server URL, device ID, guest control directory and evidence directory')
run().catch(error => { console.error(error); process.exitCode = 1 })
