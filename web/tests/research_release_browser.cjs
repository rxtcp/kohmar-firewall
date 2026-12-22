const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { mkdirSync, writeFileSync } = require('node:fs')
const { resolve } = require('node:path')
const { chromium, expect } = require('../frontend/node_modules/@playwright/test')

const root = '/api/experiments/interaction'
const evidence = resolve(process.env.KOHMAR_RELEASE_EVIDENCE)
const container = process.env.KOHMAR_RELEASE_TEST_CONTAINER

function record(name, value) {
  writeFileSync(resolve(evidence, name + '.json'), JSON.stringify(value, null, 2))
}

async function open(page) {
  await page.goto('/')
  await page.getByRole('button', { name: 'Эксперименты', exact: true }).press('Enter')
  await page.getByRole('button', { name: 'Java и C++', exact: true }).press('Enter')
  await expect(page.getByText('Агенты готовы', { exact: true })).toBeVisible({ timeout: 150000 })
}

async function launch(page) {
  await expect(page.getByRole('heading', { name: 'План проверен' })).toBeVisible({ timeout: 45000 })
  await page.getByRole('button', { name: 'Запустить исследование', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible({ timeout: 45000 })
  const id = new URL(page.url()).searchParams.get('study')
  assert.match(id, /^[0-9a-f-]{36}$/)
  return id
}

async function done(page, id) {
  await expect(page.locator('#study-card').locator('..').getByText('Завершено', { exact: true }))
    .toBeVisible({ timeout: 150000 })
  return data(page.context().request, root + '/studies/' + id + '/runs')
}

async function data(api, path) {
  const response = await api.get(path)
  assert.equal(response.status(), 200, await response.text())
  return response.json()
}

async function imported(page, file) {
  const summary = page.getByText('Импорт архива исследования', { exact: true })
  if (!await page.getByLabel('Архив ZIP').isVisible()) await summary.press('Enter')
  await page.getByLabel('Архив ZIP').setInputFiles(file)
  await page.getByRole('button', { name: 'Импортировать архив', exact: true }).press('Enter')
  const result = page.getByRole('region', { name: 'Импортированное исследование' })
  await expect(result).toBeVisible({ timeout: 45000 })
  await result.getByRole('button', { name: 'Проверить план воспроизведения', exact: true }).press('Enter')
  return launch(page)
}

function logical(runs) {
  return runs.map(run => {
    const [active] = run.attempts.filter(attempt => attempt.selected)
    assert.ok(active)
    const { metrics } = active
    assert.equal(metrics.report.valid, true)
    const { planned, delivered, acknowledged, duplicates, corruption } = metrics.report
    return { input: metrics.inputs_sha256, planned, delivered, acknowledged, duplicates, corruption }
  })
}

async function main() {
  mkdirSync(evidence, { recursive: true })
  const browser = await chromium.launch({ executablePath: process.env.KOHMAR_CHROMIUM })
  const config = { baseURL: process.env.KOHMAR_RELEASE_URL, ignoreHTTPSErrors: true }
  const owner = await browser.newContext(config)
  const second = await browser.newContext({
    ...config, extraHTTPHeaders: { Authorization: 'Basic ' + Buffer.from('second:fixture-password').toString('base64') },
  })
  try {
    const page = await owner.newPage()
    const tab = await owner.newPage()
    const other = await second.newPage()
    await open(page)
    await open(other)
    assert.equal((await data(other.context().request, '/api/session')).user, 'second')
    for (const [label, value] of [['Повторы', '2'], ['Прогрев, с', '0'], ['Измерение, с', '10'],
      ['Ожидание подтверждений, с', '4'], ['Пауза после прогона, с', '0']]) {
      await page.getByLabel(label, { exact: true }).fill(value)
    }
    await page.getByRole('button', { name: 'Проверить план', exact: true }).press('Enter')
    await expect(page.getByRole('heading', { name: 'План проверен' })).toBeVisible({ timeout: 45000 })
    await page.screenshot({ path: resolve(evidence, 'preview.png'), fullPage: true })
    const id = await launch(page)
    const path = root + '/studies/' + id
    const api = owner.request
    try {
      await expect.poll(async () => (await data(api, path)).phase, { timeout: 45000 }).toBe('measuring')
    } catch (failure) {
      record('startup-failure', { study: await data(api, path), runs: await data(api, path + '/runs') })
      throw failure
    }
    assert.match(container, /^[a-f0-9]{64}$/)
    execFileSync('docker', ['stop', '--time', '45', container])
    execFileSync('docker', ['start', container])
    await expect.poll(async () => {
      const response = await api.get(path, { timeout: 2000 }).catch(() => undefined)
      return response?.ok() && (await response.json()).status
    }, { timeout: 90000, intervals: [300, 1000] }).toBe('interrupted')
    await tab.goto('/?study=' + id)
    await expect(tab.locator('#study-card').locator('..').getByText('Прервано', { exact: true }))
      .toBeVisible({ timeout: 45000 })
    assert.equal((await second.request.get(path)).status(), 404)
    assert.equal((await second.request.get(path + '/archive')).status(), 404)
    await tab.screenshot({ path: resolve(evidence, 'interrupted-second-tab.png'), fullPage: true })
    const interrupted = await data(api, path + '/runs')
    assert.equal(interrupted[0].attempts[0].phase, 'interrupted')
    await tab.getByRole('button', { name: 'Продолжить', exact: true }).press('Enter')
    const runs = await done(tab, id)
    assert.equal(runs[0].attempts.length, 2)
    assert.deepEqual(runs[0].attempts[0], interrupted[0].attempts[0])

    await tab.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
    const control = await launch(tab)
    const controlRuns = await done(tab, control)
    assert.deepEqual(logical(runs), logical(controlRuns))
    const history = tab.getByRole('region', { name: 'История исследований' })
    for (const selected of [id, control]) {
      await history.getByRole('checkbox', { name: 'Сравнить исследование ' + selected.slice(-8) }).press('Space')
    }
    await tab.getByRole('combobox', { name: 'Контрольное исследование' }).selectOption(id)
    await tab.getByRole('button', { name: 'Сопоставить исследования', exact: true }).press('Enter')
    await expect(tab.getByRole('table', { name: 'Различия условий' })).toBeVisible()
    await tab.screenshot({ path: resolve(evidence, 'comparison.png'), fullPage: true })
    await history.getByRole('button', { name: new RegExp(id.slice(-8)) }).press('Enter')
    await done(tab, id)

    const download = tab.waitForEvent('download')
    await tab.getByRole('link', { name: 'Скачать архив исследования', exact: true }).press('Enter')
    const archive = resolve(evidence, 'clean-browser.zip')
    await (await download).saveAs(archive)
    const repeated = await imported(tab, archive)
    assert.notEqual(repeated, id)
    const repeatRuns = await done(tab, repeated)
    assert.deepEqual(logical(runs), logical(repeatRuns))

    const sample = resolve(__dirname, '../../benchmark/fixtures/demo-v1.zip')
    const sampleRun = await imported(other, sample)
    const sampleRuns = await done(other, sampleRun)
    assert.equal((await api.get(root + '/studies/' + sampleRun)).status(), 404)
    const [sampleResult] = logical(sampleRuns)
    assert.equal(sampleRuns.length, 1)
    assert.equal(sampleResult.input, 'd04d063a293156089efa871d39f0c6e1797655f4fe9970dd435caa9a728319ec')
    for (const field of ['planned', 'delivered', 'acknowledged']) assert.equal(sampleResult[field], '20')
    assert.equal(sampleResult.duplicates, '0')
    await other.screenshot({ path: resolve(evidence, 'second-owner-sample.png'), fullPage: true })
    record('browser', { id, control, repeated, sampleRun, interrupted, runs, controlRuns, repeatRuns, sampleRuns })
  } finally { await browser.close() }
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})
