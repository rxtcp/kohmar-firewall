import { expect, test, type APIRequestContext, type Locator, type Page } from '@playwright/test'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { compareDatasets, readDatasetReport } from '../src/datasetComparison'
import { pairedInterval, type Slices } from '../src/datasetDepth'

function report(dataset = 'ciciot2023', candidate = false) {
  const tp = candidate ? 3 : 2
  const fp = candidate ? 1 : 2
  const fn = candidate ? 1 : 2
  const tn = candidate ? 5 : 4
  const isCic = dataset !== 'iot23'
  const metrics = {
    unit: isCic ? 'original scenario (any alert across capture chunks)' : 'uniquely matched IPv4 TCP flow (maximum score)',
    confusion: { TP: tp, FP: fp, FN: fn, TN: tn },
    eligible: 10, scored: 9, unknown: 2, inapplicable: 1, eligible_without_score: 1,
    precision: { value: tp / (tp + fp), reason: null },
    recall: { value: tp / (tp + fn), reason: null },
    f1: { value: 2 * tp / (2 * tp + fp + fn), reason: null },
    benign_exposure_ns: '3600000000000',
    benign_alerts: candidate ? 3 : isCic ? 6 : 8,
    false_alerts_per_hour: { value: candidate ? 3 : isCic ? 6 : 8, reason: null },
    latency: { median_ns: null, reason: 'no matched non-EOF alarm after a confirmed start' },
    threshold: candidate ? 2 : 1,
  }
  const cohort = (isCic ? 'a' : 'b').repeat(64)
  return {
    dataset, version: dataset === 'local-example' ? '1' : isCic ? '2023' : '2', split: 'test', label_format: isCic ? 'scenario' : 'zeek',
    captures: [{}, {}], input: { accepted: 900, records: 1000 },
    ...(isCic ? { coverage_by_class: { benign: { groups: 5 }, malicious: { groups: 5 } } } : { matching: { packets: { matched: 800 } } }),
    detectors: { pst: metrics, som: { ...metrics, unit: isCic ? metrics.unit : 'clean ADS window' } },
    comparison: {
      format_version: 1, method: 'dataset-evaluation-v1',
      false_alerts_method: 'wholly-benign-captures-including-eof-v1',
      configuration: { revision: 'd39c7430c357' as string | null, revision_status: 'known', feature_version: 1,
        evaluator_sha256: '1'.repeat(64), evaluator_status: 'known',
        parameters: { alpha: 1, beta: 2 }, thresholds: { pst: metrics.threshold, som: metrics.threshold },
        profile_sha256: [(candidate ? 'd' : 'c').repeat(64)] },
      cohort: { planned: 2, evaluated: 2, status: 'complete', planned_sha256: cohort, evaluated_sha256: cohort },
      units: {
        pst: { type: isCic ? 'scenario' : 'flow', count: 10, sha256: cohort, eligibility: isCic ? 'scenario-tcp-v1' : 'zeek-unique-tcp-flow-v1' },
        som: { type: isCic ? 'scenario' : 'window', count: 10, sha256: cohort, eligibility: isCic ? 'scenario-ipv4-v1' : 'zeek-clean-window-v1' },
      },
    },
  }
}

function compare(first: unknown, second: unknown, mode: 'datasets' | 'configuration' = 'datasets') {
  return compareDatasets(readDatasetReport(first), readDatasetReport(second), 'pst', mode)
}

test('one configuration exposes observations with incompatible F1 units and a common alert rate', () => {
  const left = report()
  const right = report('iot23')
  right.comparison.configuration.parameters = { beta: 2, alpha: 1 }
  const result = compare(left, right)
  expect(result.f1).toEqual({ delta: null, reason: 'different_units' })
  expect(result.false_alerts_per_hour).toEqual({ delta: 2, reason: null })
  right.comparison.configuration.revision = 'abcdef123456'
  expect(compare(left, right).false_alerts_per_hour.reason).toBe('different_configuration')
  right.comparison.configuration.revision = left.comparison.configuration.revision
  right.comparison.false_alerts_method = 'unrecognized'
  expect(compare(left, right).false_alerts_per_hour.reason).toBe('different_alert_method')
})

test('container reports use matching evaluator fingerprints when git revision is unavailable', () => {
  const left = report()
  const right = report('iot23')
  for (const source of [left, right]) {
    source.comparison.configuration.revision = null
    source.comparison.configuration.revision_status = 'unknown'
  }
  expect(compare(left, right).false_alerts_per_hour).toEqual({ delta: 2, reason: null })
  right.comparison.configuration.evaluator_sha256 = '2'.repeat(64)
  expect(compare(left, right).false_alerts_per_hour.reason).toBe('different_configuration')
  right.comparison.configuration.evaluator_status = 'mixed'
  const unknown = { ...right.comparison.configuration, evaluator_sha256: null }
  expect(compare(left, { ...right, comparison: { ...right.comparison, configuration: unknown } })
    .false_alerts_per_hour.reason).toBe('unknown_revision')
})

test('control and candidate compare only verified matching inputs, labels and units', () => {
  const left = report()
  const right = report('ciciot2023', true)
  expect(compare(left, right, 'configuration')).toMatchObject({
    f1: { delta: 25, reason: null }, false_alerts_per_hour: { delta: -3, reason: null },
  })
  right.comparison.units.pst.sha256 = 'f'.repeat(64)
  expect(compare(left, right, 'configuration').f1.reason).toBe('different_units')
  expect(compare(left, right, 'configuration').false_alerts_per_hour.delta).toBe(-3)
  right.split = 'validation'
  expect(compare(left, right, 'configuration').f1.reason).toBe('different_dataset')
  right.split = 'test'
  right.comparison.cohort.planned_sha256 = right.comparison.cohort.evaluated_sha256 = 'e'.repeat(64)
  expect(compare(left, right, 'configuration').f1.reason).toBe('different_cohort')
})

test('missing, zero and undefined metrics and incompatible metadata keep distinct states', () => {
  const source = report()
  const partial = report('iot23')
  partial.comparison.cohort = { ...partial.comparison.cohort, planned: 3, status: 'partial', planned_sha256: 'e'.repeat(64) }
  expect(compare(source, partial).false_alerts_per_hour.reason).toBe('partial_cohort')
  const { comparison, ...legacy } = report('iot23')
  expect(readDatasetReport(legacy).detectors.pst.metrics.f1.value).toBe(0.5)
  expect(compare(source, legacy).false_alerts_per_hour.reason).toBe('missing_metadata')
  expect(compare(source, { ...legacy, comparison: { format_version: 7 } }).false_alerts_per_hour.reason)
    .toBe('unsupported_metadata')
  expect(compare(source, { ...legacy, comparison: { ...comparison, format_version: 1, cohort: {} } }).false_alerts_per_hour.reason)
    .toBe('invalid_metadata')

  const { f1, ...withoutF1 } = source.detectors.pst
  expect(readDatasetReport({ ...source, detectors: { ...source.detectors, pst: withoutF1 } })
    .detectors.pst.metrics.f1.value).toBeUndefined()
  source.detectors.pst.benign_alerts = 0
  source.detectors.pst.false_alerts_per_hour = { value: 0, reason: null }
  expect(readDatasetReport(source).detectors.pst.metrics.false_alerts_per_hour.value).toBe(0)
  source.detectors.pst.benign_exposure_ns = '0'
  const noExposure = { ...source.detectors.pst, false_alerts_per_hour: { value: null, reason: 'no exposure' } }
  expect(readDatasetReport({ ...source, detectors: { ...source.detectors, pst: noExposure } })
    .detectors.pst.metrics.false_alerts_per_hour.value).toBeNull()
  expect(() => readDatasetReport({ ...source, detectors: {} })).toThrow()
  expect(() => readDatasetReport(source)).toThrow()
})

test('quality and alert deltas independently require the applicable method and exposure', () => {
  const control = report()
  const candidate = report('ciciot2023', true)
  candidate.comparison.method = 'another-quality-method'
  expect(compare(control, candidate, 'configuration')).toMatchObject({
    f1: { reason: 'different_method' }, false_alerts_per_hour: { delta: -3 },
  })
  candidate.comparison.method = control.comparison.method
  candidate.detectors.pst.benign_exposure_ns = '7200000000000'
  candidate.detectors.pst.false_alerts_per_hour = { value: 1.5, reason: null }
  expect(compare(control, candidate, 'configuration')).toMatchObject({
    f1: { delta: 25 }, false_alerts_per_hour: { reason: 'different_exposure' },
  })
  const other = report('iot23')
  other.split = 'validation'
  expect(compare(control, other).false_alerts_per_hour.reason).toBe('different_split')
})

async function csrf(request: APIRequestContext) {
  const session = await (await request.get('/api/session')).json()
  return { [session.csrf_header]: session.csrf }
}

async function submit(request: APIRequestContext, options: object, files: Record<string, Blob>) {
  const multipart = new FormData()
  multipart.set('options', JSON.stringify(options))
  for (const [path, content] of Object.entries(files)) {
    multipart.append('path', path)
    multipart.append('file', content, path)
  }
  const result = await request.post('/api/experiments', { headers: await csrf(request), multipart })
  expect(result.ok(), await result.text()).toBe(true)
  const { id } = await result.json()
  await expect.poll(async () => (await (await request.get('/api/experiments/' + id)).json()).status)
    .toBe('complete')
  return id as string
}

function importReports(request: APIRequestContext, files: Record<string, unknown>) {
  return submit(request, { mode: 'import' }, Object.fromEntries(Object.entries(files)
    .map(([path, value]) => [path, new Blob([JSON.stringify(value)], { type: 'application/json' })])))
}

async function open(page: Page) {
  await page.goto('/')
  await page.getByRole('button', { name: 'Эксперименты', exact: true }).press('Enter')
  await page.getByRole('button', { name: 'Сравнение отчётов', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Сравнение отчётов', exact: true })).toBeFocused()
}

function slot(pair: Locator, name: string) { return pair.getByRole('group', { name, exact: true }) }
async function select(pair: Locator, name: string, id: string) {
  await slot(pair, name).getByLabel('Задание').selectOption(id)
}

function matrixReport(dataset: string, candidate: boolean, [tp, fp, fn]: number[], alerts: number, hours = 2) {
  const source = report(dataset, candidate)
  Object.assign(source.detectors.pst, {
    confusion: { TP: tp, FP: fp, FN: fn, TN: 16 - tp - fp - fn },
    eligible: 16, scored: 15,
    precision: { value: tp / (tp + fp), reason: null }, recall: { value: tp / (tp + fn), reason: null },
    f1: { value: 2 * tp / (2 * tp + fp + fn), reason: null },
    benign_exposure_ns: String(BigInt(hours) * 3_600_000_000_000n), benign_alerts: alerts,
    false_alerts_per_hour: { value: alerts / hours, reason: null },
  })
  source.comparison.units.pst.count = 16
  return source
}

function matrixCell(row: Locator, name: string) {
  return row.getByRole('cell', { name, exact: true })
}

async function chooseMatrixReport(row: Locator, column: string, job: string, artifact: string) {
  const cell = matrixCell(row, column)
  await cell.locator('summary').first().press('Enter')
  await cell.getByLabel('Задание').selectOption(job)
  await cell.getByLabel('Артефакт').selectOption(artifact)
  await expect(cell.getByText(artifact, { exact: true }).and(cell.locator('code')).filter({ visible: true })).toBeVisible()
  await cell.locator('summary').first().press('Enter')
}

test('matrix compares three datasets and two candidates and opens the exact source', async ({ page }) => {
  test.setTimeout(60_000)
  await page.setViewportSize({ width: 1440, height: 1000 })
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check({ timeout: 5000 })
  const changed = matrixReport('iot23', true, [2, 2, 4], 0)
  changed.comparison.cohort.planned_sha256 = changed.comparison.cohort.evaluated_sha256 = 'f'.repeat(64)
  const { comparison, ...legacy } = matrixReport('local-example', true, [6, 1, 2], 0, 1)
  expect(comparison.format_version).toBe(1)
  const job = await importReports(page.request, {
    'cic-control.json': matrixReport('ciciot2023', false, [4, 4, 4], 6),
    'cic-a.json': matrixReport('ciciot2023', true, [6, 2, 2], 3),
    'cic-b.json': matrixReport('ciciot2023', true, [6, 1, 2], 0),
    'iot-control.json': matrixReport('iot23', false, [3, 1, 3], 8),
    'iot-a.json': matrixReport('iot23', true, [2, 2, 4], 10),
    'iot-b.json': changed,
    'local-control.json': matrixReport('local-example', false, [4, 4, 4], 0, 1),
    'local-old.json': legacy,
  })
  const matrix = page.getByRole('region', { name: 'Матрица отчётов' })
  await matrix.getByRole('button', { name: 'Добавить датасет' }).click()
  await matrix.getByRole('button', { name: 'Добавить датасет' }).click()
  await matrix.getByRole('button', { name: 'Добавить кандидата' }).click()
  const cic = matrix.getByRole('row', { name: /^Строка 1/ })
  const iot = matrix.getByRole('row', { name: /^Строка 2/ })
  const local = matrix.getByRole('row', { name: /^Строка 3/ })
  await chooseMatrixReport(cic, 'Контроль', job, 'cic-control.json')
  await chooseMatrixReport(cic, 'Кандидат 1', job, 'cic-a.json')
  await chooseMatrixReport(cic, 'Кандидат 2', job, 'cic-b.json')
  await chooseMatrixReport(iot, 'Контроль', job, 'iot-control.json')
  await chooseMatrixReport(iot, 'Кандидат 1', job, 'iot-a.json')
  await chooseMatrixReport(iot, 'Кандидат 2', job, 'iot-b.json')
  await chooseMatrixReport(local, 'Контроль', job, 'local-control.json')
  await chooseMatrixReport(local, 'Кандидат 2', job, 'local-old.json')
  const tableRegion = matrix.getByRole('region', { name: 'Таблица матрицы' })
  expect(await tableRegion.evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(2)
  await expect(matrixCell(cic, 'Кандидат 1')).toContainText('+25 п. п.')
  await expect(matrixCell(cic, 'Кандидат 1')).toContainText('−1,5 тревоги/ч')
  await expect(matrixCell(cic, 'Кандидат 2')).toContainText('+30 п. п.')
  await expect(matrixCell(cic, 'Кандидат 2')).toContainText('−3 тревоги/ч')
  await expect(matrixCell(iot, 'Кандидат 1')).toContainText('−20 п. п.')
  await expect(matrixCell(iot, 'Кандидат 2')).toContainText('0 тревоги/ч')
  await expect(matrixCell(iot, 'Кандидат 2').getByText(/Состав захватов, группы или разметка различаются/)).toBeVisible()
  await expect(matrixCell(local, 'Кандидат 2').getByText(/В старом отчёте отсутствуют сведения/).filter({ visible: true })).toBeVisible()
  await chooseMatrixReport(cic, 'Контроль', job, 'cic-a.json')
  await expect(matrixCell(cic, 'Кандидат 1')).toContainText('0 п. п.')
  await expect(matrixCell(cic, 'Кандидат 2')).toContainText('+5 п. п.')
  await expect(matrixCell(iot, 'Кандидат 1')).toContainText('−20 п. п.')
  await chooseMatrixReport(cic, 'Контроль', job, 'cic-control.json')
  const quality = matrix.getByRole('region', { name: 'F1 внутри датасета' })
  const qualityBar = quality.getByRole('button', { name: /Кандидат 2.*80\s?%/ })
  await qualityBar.focus()
  await expect(quality.getByRole('tooltip')).toContainText('TP · 6')
  await qualityBar.press('Escape')
  const rates = matrix.getByRole('group', { name: 'Ложные тревоги между датасетами', exact: true })
  await rates.getByLabel('Отчёт A').selectOption({ label: 'Строка 1 · CICIoT2023 · Контроль' })
  await rates.getByLabel('Отчёт B').selectOption({ label: 'Строка 2 · IoT-23 · Контроль' })
  await expect(rates.getByText('+1 тревоги/ч', { exact: true })).toBeVisible()
  const bar = rates.getByRole('button', { name: /CICIoT2023.*3 тревоги/ })
  await bar.focus()
  await expect(rates.getByRole('tooltip')).toContainText('Тревоги · 6')
  await bar.press('Escape')
  const evidence = process.env.KOHMAR_DATASET_EVIDENCE
  if (evidence) {
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: join(evidence, 'matrix.png'), fullPage: true })
    await matrixCell(iot, 'Кандидат 2').screenshot({ path: join(evidence, 'matrix-refusal.png') })
  }
  await page.getByRole('radio', { name: 'PST', exact: true }).focus()
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('radio', { name: 'SOM', exact: true })).toBeChecked()
  await expect(matrixCell(cic, 'Кандидат 2')).toContainText('+25 п. п.')
  await iot.getByRole('button', { name: 'Удалить строку 2', exact: true }).click()
  await expect(matrixCell(local, 'Контроль')).toContainText('local-control.json')
  await expect(matrixCell(cic, 'Кандидат 2')).toContainText('cic-b.json')
  await page.setViewportSize({ width: 360, height: 800 })
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  if (evidence) {
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: join(evidence, 'matrix-mobile.png'), fullPage: true })
  }
  await matrixCell(local, 'Кандидат 2').getByText('Исходный отчёт', { exact: true }).press('Enter')
  await matrixCell(local, 'Кандидат 2').getByRole('button', { name: 'Открыть источник' }).press('Enter')
  await expect(page.getByLabel('Просмотр отчёта')).toHaveValue('local-old.json')
})

test('matrix keeps other results when source requests fail or finish late without a device', async ({ page }) => {
  test.setTimeout(60_000)
  const current = await importReports(page.request, { 'control.json': report() })
  const candidate = await importReports(page.request, { 'candidate.json': report('ciciot2023', true) })
  const partial = report('ciciot2023', true)
  partial.comparison.cohort = { ...partial.comparison.cohort, planned: 3, status: 'partial', planned_sha256: 'e'.repeat(64) }
  const alternate = await importReports(page.request, { 'partial.json': partial })
  const wrongSplit = { ...report('ciciot2023', true), split: 'validation' }
  const mismatched = await importReports(page.request, { 'other-split.json': wrongSplit })
  await page.route('**/api/session', async route => {
    const response = await route.fetch()
    await route.fulfill({ json: { ...await response.json(), devices: [] } })
  })
  const writes: string[] = []
  page.on('request', request => {
    if (request.method() === 'POST' && /\/api\/(experiments$|devices\/[^/]+\/commands$)/.test(request.url())) writes.push(request.url())
  })
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
  const matrix = page.getByRole('region', { name: 'Матрица отчётов' })
  await matrix.getByRole('button', { name: 'Добавить кандидата' }).click()
  const row = matrix.getByRole('row', { name: /^Строка 1/ })
  await chooseMatrixReport(row, 'Контроль', current, 'control.json')
  await chooseMatrixReport(row, 'Кандидат 1', alternate, 'partial.json')
  await expect(matrixCell(row, 'Кандидат 1')).toContainText('часть запланированных захватов')
  await chooseMatrixReport(row, 'Кандидат 1', mismatched, 'other-split.json')
  await expect(matrixCell(row, 'Кандидат 1')).toContainText('Датасет, его версия, выборка или формат разметки различаются.')
  await chooseMatrixReport(row, 'Кандидат 2', candidate, 'candidate.json')
  await expect(matrixCell(row, 'Кандидат 2')).toContainText('+25 п. п.')
  const first = matrixCell(row, 'Кандидат 1')
  await first.locator('summary').first().press('Enter')
  const denied = '**/api/experiments/' + alternate + '/report?*'
  for (const status of [403, 404]) {
    await page.route(denied, route => route.fulfill({ status }), { times: 1 })
    await first.getByLabel('Задание').selectOption(alternate)
    await expect(first.getByRole('alert')).toHaveText('Задание или отчёт недоступны.')
    await first.getByLabel('Задание').selectOption(mismatched)
    await expect(first).toContainText('other-split.json')
  }
  let release = () => {}
  const held = new Promise<void>(resolve => { release = resolve })
  await page.route(denied, async route => {
    await held
    await route.continue().catch(() => undefined)
  }, { times: 1 })
  try {
    const pending = page.waitForRequest(denied)
    await first.getByLabel('Задание').selectOption(alternate)
    await pending
    await expect(first.getByRole('status')).toContainText('Загружаем отчёт')
    await first.getByLabel('Задание').selectOption(candidate)
    await expect(first).toContainText('+25 п. п.')
  } finally { release() }
  await matrix.getByRole('button', { name: 'Удалить кандидата 1' }).click()
  await expect(matrixCell(row, 'Кандидат 2')).toContainText('+25 п. п.')
  expect((await page.request.delete('/api/experiments/' + current, { headers: await csrf(page.request) })).ok()).toBe(true)
  await expect(matrixCell(row, 'Кандидат 2')).toContainText('Выберите контроль в этой строке')
  await expect(matrixCell(row, 'Контроль').getByText('Исходный отчёт', { exact: true })).toHaveCount(0)
  expect(writes).toEqual([])
})

test('imported comparison uses both modes, labels units and opens the exact source at narrow widths', async ({ page }) => {
  const cic = await importReports(page.request, { 'metrics.json': report(), 'selected-cic.json': report() })
  const iotReport = report('iot23')
  iotReport.detectors.pst.benign_exposure_ns = '7200000000000'
  iotReport.detectors.pst.benign_alerts = 16
  iotReport.detectors.som.benign_alerts = 0
  iotReport.detectors.som.false_alerts_per_hour = { value: 0, reason: null }
  const iot = await importReports(page.request, { 'iot.json': iotReport })
  const cicCandidate = await importReports(page.request, { 'cic-candidate.json': report('ciciot2023', true) })
  const iotVariant = report('iot23', true)
  Object.assign(iotVariant.detectors.pst, {
    confusion: { TP: 1, FP: 1, FN: 3, TN: 5 },
    precision: { value: .5, reason: null }, recall: { value: .25, reason: null },
    f1: { value: 1 / 3, reason: null },
    benign_exposure_ns: '7200000000000', benign_alerts: 14, false_alerts_per_hour: { value: 7, reason: null },
  })
  const iotCandidate = await importReports(page.request, { 'iot-candidate.json': iotVariant })
  await page.setViewportSize({ width: 1280, height: 900 })
  await open(page)
  const datasets = page.getByRole('region', { name: 'Два датасета', exact: true })
  await select(datasets, 'A', cic)
  await slot(datasets, 'A').getByLabel('Артефакт').selectOption('selected-cic.json')
  await select(datasets, 'B', iot)
  await expect(datasets.getByRole('row', { name: /^F1/ })).toContainText('Разные единицы оценки')
  await expect(datasets.getByRole('row', { name: /^F1/ })).toContainText('50 %')
  const rates = datasets.getByRole('group', { name: 'Ложные тревоги в час', exact: true })
  await expect(rates.getByText('+2 тревоги/ч')).toBeVisible()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 1280)
  const evidence = process.env.KOHMAR_DATASET_EVIDENCE
  if (evidence) await page.screenshot({ path: join(evidence, 'datasets.png'), fullPage: true })
  const cicBar = rates.getByRole('button', { name: /CICIoT2023.*6 тревоги/ })
  await cicBar.hover()
  await expect(rates.getByRole('tooltip')).toHaveText(/Тревоги · 6.*Длительность · 3\s?600 с/)
  await page.getByRole('radio', { name: 'PST', exact: true }).focus()
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('radio', { name: 'SOM', exact: true })).toBeChecked()
  const zeroBar = rates.getByRole('button', { name: /IoT-23.*0 тревоги/ })
  await zeroBar.focus()
  await expect(rates.getByRole('tooltip')).toContainText('Тревоги · 0')
  await zeroBar.press('Escape')
  await expect(rates.getByRole('tooltip')).toHaveCount(0)
  await expect(rates.getByText('−6 тревоги/ч')).toBeVisible()
  await expect(slot(datasets, 'B').getByRole('paragraph').filter({ hasText: 'Полностью размеченное окно ADS одного класса' })).toBeVisible()
  await slot(datasets, 'A').getByText('Исходный отчёт', { exact: true }).press('Enter')
  await slot(datasets, 'B').getByText('Исходный отчёт', { exact: true }).press('Enter')
  await expect(datasets.getByText('Покрытие оценок').first()).toBeVisible()
  await expect(datasets.getByText('Размечено пакетов')).toBeVisible()

  await page.getByRole('radio', { name: 'PST', exact: true }).check()
  await page.getByRole('radio', { name: 'Контроль и кандидат' }).check()
  const first = page.getByRole('region', { name: 'Пара 1', exact: true })
  const second = page.getByRole('region', { name: 'Пара 2', exact: true })
  await select(first, 'Контроль', cic)
  await select(first, 'Кандидат', cicCandidate)
  const firstF1 = first.getByRole('group', { name: 'F1', exact: true })
  await expect(firstF1.getByText('+25 п. п.')).toBeVisible()
  await expect(firstF1.getByRole('button', { name: /Кандидат.*75\s?%/ })).toBeVisible()
  await expect(firstF1.getByText('−3 тревоги/ч', { exact: true })).toBeVisible()
  await first.getByText('Различия конфигураций', { exact: true }).press('Enter')
  await expect(first.getByText('Порог SOM · 1 → 2')).toBeVisible()
  await first.getByText('Различия конфигураций', { exact: true }).press('Enter')
  await select(second, 'Контроль', iot)
  await select(second, 'Кандидат', iotCandidate)
  const secondF1 = second.getByRole('group', { name: 'F1', exact: true })
  await expect(secondF1.getByText('−16,667 п. п.')).toBeVisible()
  await expect(secondF1.getByText('−1 тревоги/ч', { exact: true })).toBeVisible()
  if (evidence) {
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: join(evidence, 'configurations.png'), fullPage: true })
  }

  await page.getByRole('radio', { name: 'Два датасета', exact: true }).check()
  await expect(rates.getByText('+2 тревоги/ч')).toBeVisible()
  await page.setViewportSize({ width: 360, height: 800 })
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await page.getByRole('radio', { name: 'Контроль и кандидат' }).check()
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await slot(second, 'Кандидат').getByText('Исходный отчёт', { exact: true }).press('Enter')
  await slot(second, 'Кандидат').getByRole('button', { name: 'Открыть источник' }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Результат Готово' })).toBeFocused()
  await expect(page.getByLabel('Просмотр отчёта')).toHaveValue('iot-candidate.json')
})

test('a different capture set shows the original values and explains which condition failed', async ({ page }) => {
  const control = await importReports(page.request, { 'control.json': report('iot23') })
  const incompatible = report('iot23', true)
  incompatible.captures.push({})
  incompatible.comparison.cohort.planned = incompatible.comparison.cohort.evaluated = 3
  incompatible.comparison.cohort.planned_sha256 = incompatible.comparison.cohort.evaluated_sha256 = 'f'.repeat(64)
  const candidate = await importReports(page.request, { 'candidate.json': incompatible })
  await open(page)
  await page.getByRole('radio', { name: 'Контроль и кандидат' }).check()
  const pair = page.getByRole('region', { name: 'Пара 1', exact: true })
  await select(pair, 'Контроль', control)
  await select(pair, 'Кандидат', candidate)
  await expect(pair.getByText('Дельты недоступны', { exact: true })).toBeVisible()
  await expect(pair.getByRole('group', { name: 'F1', exact: true })).toHaveCount(0)
  await expect(pair.getByRole('row', { name: /^F1/ })).toContainText(/50\s?%.*75\s?%/)
  const check = pair.getByRole('button', { name: 'Проверить источники', exact: true })
  await check.press('Enter')
  const inspection = pair.getByRole('region', { name: 'Проверка сопоставимости', exact: true })
  await expect(inspection.getByRole('heading')).toBeFocused()
  await expect(inspection.getByText('Совпадает', { exact: true })).toHaveCount(2)
  await expect(inspection.getByText('Различается', { exact: true })).toBeVisible()
  await expect(inspection.getByText('2 захвата', { exact: true })).toBeVisible()
  await expect(inspection.getByText('3 захвата', { exact: true })).toBeVisible()
  await expect(inspection.getByText(/Состав захватов, группы или разметка различаются/)).toBeVisible()
  const evidence = process.env.KOHMAR_DATASET_EVIDENCE
  if (evidence) {
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: join(evidence, 'compatibility.png'), fullPage: true })
  }
  await page.setViewportSize({ width: 360, height: 800 })
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await expect(inspection.getByRole('button', { name: 'Выбрать другой отчёт' })).toBeVisible()
  await inspection.getByRole('button', { name: 'Закрыть проверку' }).press('Enter')
  await expect(check).toBeFocused()
  await check.press('Enter')
  await inspection.getByRole('button', { name: 'Выбрать другой отчёт' }).press('Enter')
  await expect(slot(pair, 'Кандидат').getByLabel('Задание')).toBeFocused()
})

test('reads calculated and legacy reports and checks artifact ownership', async ({ page }) => {
  test.skip(!process.env.KOHMAR_TEST_ADS_EVAL, 'Pass the ads_eval artifact')
  const directory = mkdtempSync(join(tmpdir(), 'kohmar-dataset-proof-'))
  try {
    const pcap = join(directory, 'ordinary.pcap')
    execFileSync('python3', ['-c', [
      'from pathlib import Path',
      'from pcap_fixture import START, SECOND, pcap, udp, ethernet',
      'import sys',
      'pcap(Path(sys.argv[1]), [(START, ethernet(udp())), (START + SECOND, ethernet(udp()))])',
    ].join('\n'), pcap], { env: { ...process.env, PYTHONPATH: resolve('../../tests') } })
    const manifest = { format_version: 1, captures: [{
      id: 'ordinary', dataset: 'local-example', version: '1', group: 'ordinary', split: 'test',
      pcap: 'ordinary.pcap', run: 'score', label_source: 'fixture', label_version: '1', label: 'benign', label_format: 'scenario',
    }] }
    const native = await submit(page.request, { mode: 'dataset', input: 'manifest.json', dataset: 'local-example', split: 'test' },
      { 'manifest.json': new Blob([JSON.stringify(manifest)]), 'ordinary.pcap': new Blob([readFileSync(pcap)]) })
    const artifact = '/api/experiments/' + native + '/report?path=metrics.json'
    const response = await page.request.get(artifact)
    expect(response.ok()).toBe(true)
    const parsed = readDatasetReport(await response.json())
    expect(parsed).toMatchObject({ dataset: 'local-example', metadata: { status: 'verified', cohort: { partial: false, evaluated: 1, planned: 1 } } })
    const headers = { Authorization: 'Basic ' + Buffer.from('observer:fixture-password').toString('base64') }
    expect((await (await page.request.get('/api/session', { headers })).json()).user).toBe('observer')
    expect([403, 404]).toContain((await page.request.get(artifact, { headers })).status())

    const { comparison, ...legacy } = report('iot23')
    expect(comparison.format_version).toBe(1)
    const imported = await importReports(page.request, { 'legacy.json': legacy })
    await open(page)
    const datasets = page.getByRole('region', { name: 'Два датасета' })
    await select(datasets, 'A', native)
    await select(datasets, 'B', imported)
    await expect(datasets.getByRole('heading', { name: 'A · local-example' })).toBeVisible()
    await expect(datasets.getByRole('row', { name: /Ложные тревоги/ })).toContainText('В старом отчёте отсутствуют сведения')
    await slot(datasets, 'A').getByText('Исходный отчёт', { exact: true }).press('Enter')
    await slot(datasets, 'A').getByRole('button', { name: 'Открыть источник' }).press('Enter')
    await expect(page.getByLabel('Просмотр отчёта')).toHaveValue('metrics.json')
    await page.getByRole('button', { name: 'Сравнение отчётов', exact: true }).press('Enter')
    await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
    const row = page.getByRole('region', { name: 'Матрица отчётов' }).getByRole('row', { name: /^Строка 1/ })
    await chooseMatrixReport(row, 'Контроль', native, 'metrics.json')
    await expect(matrixCell(row, 'Контроль')).toContainText('local-example')
  } finally { rmSync(directory, { recursive: true, force: true }) }
})

const pilot = process.env.KOHMAR_MATRIX_PILOT
if (pilot) test('matrix displays the local CICIoT2023 and IoT-23 pilot reports', async ({ page }) => {
  test.setTimeout(60_000)
  await page.setViewportSize({ width: 1440, height: 1000 })
  const files: Record<string, unknown> = {}
  for (const dataset of ['ciciot2023', 'iot23']) {
    for (const profile of ['control', 'candidate']) {
      files[dataset + '-' + profile + '.json'] = JSON.parse(readFileSync(join(pilot, profile, dataset + '.json'), 'utf8'))
    }
  }
  const job = await importReports(page.request, files)
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
  await page.getByRole('radio', { name: 'SOM', exact: true }).check()
  const matrix = page.getByRole('region', { name: 'Матрица отчётов' })
  await matrix.getByRole('button', { name: 'Добавить датасет' }).click()
  const cic = matrix.getByRole('row', { name: /^Строка 1/ })
  const iot = matrix.getByRole('row', { name: /^Строка 2/ })
  await chooseMatrixReport(cic, 'Контроль', job, 'ciciot2023-control.json')
  await chooseMatrixReport(cic, 'Кандидат 1', job, 'ciciot2023-candidate.json')
  await chooseMatrixReport(iot, 'Контроль', job, 'iot23-control.json')
  await chooseMatrixReport(iot, 'Кандидат 1', job, 'iot23-candidate.json')
  const rates = matrix.getByRole('group', { name: 'Ложные тревоги между датасетами', exact: true })
  await rates.getByLabel('Отчёт A').selectOption({ label: 'Строка 1 · CICIoT2023 · Контроль' })
  await rates.getByLabel('Отчёт B').selectOption({ label: 'Строка 2 · IoT-23 · Контроль' })
  await expect(rates.getByText('−16 641,087 тревоги/ч', { exact: true })).toBeVisible()
  await expect(matrixCell(iot, 'Кандидат 1')).toContainText('+0,074 п. п.')
  await expect(matrixCell(cic, 'Кандидат 1')).toContainText('0 п. п.')
  const evidence = process.env.KOHMAR_DATASET_EVIDENCE
  if (evidence) {
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: join(evidence, 'matrix-pilot.png'), fullPage: true })
  }
})

test('invalid, partial and late reports and deleted jobs keep errors and results attached to the right source', async ({ page }) => {
  const malformed = await importReports(page.request, { 'bad.json': { invalid: true } })
  const ready = await importReports(page.request, { 'known.json': report() })
  const incomplete = report('iot23')
  incomplete.comparison.cohort = { ...incomplete.comparison.cohort, planned: 3, status: 'partial', planned_sha256: 'e'.repeat(64) }
  const partial = await importReports(page.request, { 'partial.json': incomplete })
  await open(page)
  const datasets = page.getByRole('region', { name: 'Два датасета' })
  await select(datasets, 'A', malformed)
  await expect(slot(datasets, 'A').getByRole('alert')).toBeVisible()
  await select(datasets, 'A', ready)
  await select(datasets, 'B', partial)
  await expect(datasets.getByRole('row', { name: /Ложные тревоги/ })).toContainText('часть запланированных захватов')
  let release = () => {}
  const held = new Promise<void>(resolve => { release = resolve })
  const delayed = '**/api/experiments/' + malformed + '/report?*'
  await page.route(delayed, async route => {
    await held
    await route.continue().catch(() => undefined)
  }, { times: 1 })
  try {
    const pending = page.waitForRequest(delayed)
    await select(datasets, 'A', malformed)
    await pending
    await select(datasets, 'A', ready)
    await expect(datasets.getByRole('heading', { name: 'A · CICIoT2023' })).toBeVisible()
    release()
    expect((await page.request.delete('/api/experiments/' + ready, { headers: await csrf(page.request) })).ok()).toBe(true)
    await expect(slot(datasets, 'A').getByRole('alert')).toHaveText('Задание недоступно.')
    await expect(datasets.getByRole('heading', { name: 'A · CICIoT2023' })).toHaveCount(0)
    await expect(datasets.getByRole('heading', { name: 'B · IoT-23' })).toBeVisible()
  } finally { release() }
  await page.getByRole('button', { name: 'Java и C++', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Связь Java и C++' })).toBeVisible()
  await page.getByRole('button', { name: 'Обзор', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Обзор устройства' })).toBeVisible()
})

function sliceFixture(summary: ReturnType<typeof report>, length: number, identical = true): Slices {
  const latency = { confirmed: 0, measured: 0, missed: 0, unconfirmed: 0, eof_only: 0, median_ns: null }
  const metrics = { ...summary.detectors.pst, latency, eof_alerts: 0 }
  const ids = Array.from({ length }, (_, index) => `capture-${index + 1}`)
  const captures = ids.map((id, index) => ({ id, group: `group-${index + 1}`, records: 30, accepted: 28,
    duration_ns: '1000000000', alerts: { pst: 2, som: 1 }, detectors: { pst: metrics, som: metrics } }))
  const clusters = captures.map((capture, index) => {
    const member = identical || index === 0 ? metrics : { ...metrics, benign_alerts: 0, benign_exposure_ns: '0',
      confusion: { TP: 0, FP: 0, TN: 0, FN: 0 } }
    return { key: createHash('sha256').update(capture.id).digest('hex'), detectors: { pst: member, som: member } }
  })
  return { format_version: 1, report_sha256: createHash('sha256').update(JSON.stringify(summary)).digest('hex'),
    cohort: summary.comparison.cohort, label_format: summary.label_format, captures,
    groups: captures.map(capture => ({ id: capture.group, detectors: capture.detectors })), clusters }
}

test('paired cluster intervals repeat, preserve sign and refuse too few groups', () => {
  const first = sliceFixture(report(), 12)
  const second = sliceFixture(report('ciciot2023', true), 12)
  expect(pairedInterval(first, second, 'pst', 'f1')).toMatchObject({ bounds: [25, 25], valid: 1, pairs: 12 })
  expect(pairedInterval(second, first, 'pst', 'f1')).toMatchObject({ bounds: [-25, -25] })
  for (const cluster of second.clusters.slice(0, 6))
    cluster.detectors = first.clusters[0].detectors
  const bounds = pairedInterval(first, second, 'pst', 'f1').bounds!
  expect(bounds[1]).toBeGreaterThan(bounds[0])
  expect(pairedInterval(first, second, 'pst', 'f1').bounds).toEqual(bounds)
  expect(pairedInterval(sliceFixture(report(), 2), sliceFixture(report(), 2), 'pst', 'f1')).toMatchObject({ pairs: 2, bounds: null })
  expect(pairedInterval(first, sliceFixture(report('iot23'), 12), 'pst', 'f1').reason).toContain('выборок различаются')
  expect(pairedInterval(first, sliceFixture(report(), 11), 'pst', 'f1').reason).toContain('группы')
})

test('matrix opens checked capture slices and explains a small paired sample at 360 px', async ({ page }, testInfo) => {
  const control = report(), candidate = report('ciciot2023', true)
  const source = await importReports(page.request, { 'metrics.json': control, 'slices.json': sliceFixture(control, 2, false) })
  const compared = await importReports(page.request, { 'metrics.json': candidate, 'slices.json': sliceFixture(candidate, 2, false) })
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
  const row = page.getByRole('row', { name: /Строка 1/ })
  await chooseMatrixReport(row, 'Контроль', source, 'metrics.json')
  await chooseMatrixReport(row, 'Кандидат 1', compared, 'metrics.json')
  const depth = page.locator('details').filter({ has: page.getByText('Разрезы по захватам и доверительные интервалы', { exact: true }) }).last()
  await depth.locator('summary').first().press('Enter')
  await expect(depth.getByText(/Меньше 10 пригодных/).first()).toBeVisible()
  await expect(depth.getByText(/F1 · \+25 п. п./)).toBeVisible()
  await depth.getByLabel('Захват или группа').selectOption('capture/capture-2')
  await expect(depth.getByText(/Пакеты 28 \/ 30/).first()).toBeVisible()
  await page.getByRole('radio', { name: 'SOM', exact: true }).check()
  await expect(depth.getByRole('heading', { name: 'Контроль · SOM' })).toBeVisible()
  await page.setViewportSize({ width: 360, height: 800 })
  await expect(page.locator('body')).toHaveJSProperty('scrollWidth', 360)
  await depth.scrollIntoViewIfNeeded()
  await page.screenshot({ path: testInfo.outputPath('depth-small.png') })
  await depth.getByRole('button', { name: 'Открыть источник' }).first().press('Enter')
  await expect(page.getByLabel('Просмотр отчёта')).toHaveValue('metrics.json')
})

test('matrix distinguishes legacy, unavailable and substituted slices', async ({ page }) => {
  const control = report(), candidate = report('ciciot2023', true)
  const good = await importReports(page.request, { 'metrics.json': control, 'slices.json': sliceFixture(control, 2, false) })
  const altered = await importReports(page.request, { 'metrics.json': candidate, 'slices.json': sliceFixture(control, 2, false) })
  const legacy = await importReports(page.request, { 'metrics.json': candidate })
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
  const row = page.getByRole('row', { name: /Строка 1/ })
  await chooseMatrixReport(row, 'Контроль', good, 'metrics.json')
  await chooseMatrixReport(row, 'Кандидат 1', altered, 'metrics.json')
  await page.getByText('Разрезы по захватам и доверительные интервалы', { exact: true }).press('Enter')
  await expect(page.getByText('Разрезы относятся к другому отчёту.')).toBeVisible()
  await page.route(/\/report\?path=.*slices/, route => route.fulfill({ status: 403, json: {} }))
  await chooseMatrixReport(row, 'Кандидат 1', legacy, 'metrics.json')
  await expect(page.getByText('Разрезы недоступны для этого отчёта.')).toBeVisible()
  await expect(page.getByText('Источник разрезов недоступен.')).toBeVisible()
})

test('exports a verified paired interval for the reports selected in the matrix', async ({ page }, testInfo) => {
  const groups = 12
  function files(candidate: boolean) {
    const summary = report('ciciot2023', candidate)
    const slices = sliceFixture(structuredClone(summary), groups)
    summary.captures = slices.captures
    Object.assign(summary.comparison.cohort, { planned: groups, evaluated: groups })
    for (const detector of ['pst', 'som'] as const) {
      const metrics = summary.detectors[detector]
      const { TP, FP, TN, FN } = metrics.confusion
      metrics.confusion = { TP: TP * groups, FP: FP * groups, TN: TN * groups, FN: FN * groups }
      for (const count of ['eligible', 'scored', 'unknown', 'inapplicable', 'eligible_without_score', 'benign_alerts'] as const)
        metrics[count] *= groups
      metrics.benign_exposure_ns = String(BigInt(metrics.benign_exposure_ns) * BigInt(groups))
      summary.comparison.units[detector].count = metrics.eligible
    }
    slices.cohort = summary.comparison.cohort
    slices.report_sha256 = createHash('sha256').update(JSON.stringify(summary)).digest('hex')
    return { 'metrics.json': summary, 'slices.json': slices }
  }
  const jobs: string[] = []
  try {
    const control = files(false), candidate = files(true)
    const source = await importReports(page.request, control)
    jobs.push(source)
    const compared = await importReports(page.request, candidate)
    jobs.push(compared)
    await open(page)
    await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
    const row = page.getByRole('row', { name: /Строка 1/ })
    await chooseMatrixReport(row, 'Контроль', source, 'metrics.json')
    await chooseMatrixReport(row, 'Кандидат 1', compared, 'metrics.json')
    await page.getByText('Разрезы по захватам и доверительные интервалы', { exact: true }).press('Enter')
    await expect(page.getByText(/F1 · \+25 п\. п\..*95 % \[25; 25\]/)).toBeVisible()
    const saved = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Скачать расчёт интервалов' }).press('Enter')
    const download = await saved
    expect(download.suggestedFilename()).toBe('intervals.json')
    const path = testInfo.outputPath('intervals.json')
    await download.saveAs(path)
    const result = JSON.parse(readFileSync(path, 'utf8'))
    expect(result).toMatchObject({
      detector: 'pst', confidence: 0.95,
      sources: [{ job: source, report_sha256: control['slices.json'].report_sha256 },
        { job: compared, report_sha256: candidate['slices.json'].report_sha256 }],
      metrics: expect.arrayContaining([{ key: 'f1', delta: expect.any(Object),
        interval: expect.objectContaining({ bounds: [25, 25], pairs: 12 }) }]),
    })
  } finally {
    const headers = await csrf(page.request)
    for (const id of jobs) {
      const result = await page.request.delete('/api/experiments/' + id, { headers })
      expect(result.ok()).toBe(true)
    }
  }
})

test('threshold study displays the frozen validation graph and test independently', async ({ page }, testInfo) => {
  const a = report(), b = report('ciciot2023', true)
  const point = (source: ReturnType<typeof report>, threshold: number) => ({
    ...source.detectors.pst, f1: source.detectors.pst.f1.value, precision: 0.75, recall: 0.75,
    false_alerts_per_hour: source.detectors.pst.false_alerts_per_hour.value, threshold,
  })
  const control = point(a, 20), candidate = point(b, 30)
  const job = await importReports(page.request, { 'depth-study.json': {
    format_version: 1, kind: 'threshold', detector: 'pst', source: 'ciciot2023', target: 'iot23',
    validation: 'iot23', baseline: 20, selected: 30, max_rate: 6, grid: [control, candidate],
    test: { control, candidate, f1_delta_pp: 25, control_report: 'control/metrics.json', candidate_report: 'candidate/metrics.json' },
  }, 'control/metrics.json': a, 'candidate/metrics.json': b })
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
  await page.getByText('Перенос профилей и подбор порогов', { exact: true }).press('Enter')
  await page.getByLabel('Импортированное задание').selectOption(job)
  await expect(page.getByRole('button', { name: /Порог 30 · выбран/ })).toBeVisible()
  await expect(page.getByRole('heading', { name: /Итоговый тест/ })).toBeVisible()
  await page.getByRole('button', { name: 'Открыть тестовую пару' }).click()
  await expect(page.getByRole('heading', { name: 'Кандидат · PST' })).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('threshold.png') })
})

test('transfer study loads the pair for the selected target and opens its exact sources', async ({ page }, testInfo) => {
  const a = report(), b = report('ciciot2023', true)
  const readPoint = (source: ReturnType<typeof report>) => ({
    ...source.detectors.pst, f1: source.detectors.pst.f1.value, precision: 0.75, recall: 0.75,
    false_alerts_per_hour: source.detectors.pst.false_alerts_per_hour.value,
  })
  const pair = { control: readPoint(a), candidate: readPoint(b), f1_delta_pp: 25 }
  const first = { source: 'iot23', target: 'ciciot2023', groups: 2, detectors: { pst: pair, som: pair },
    control_report: 'a/control/metrics.json', candidate_report: 'a/candidate/metrics.json' }
  const second = { ...first, source: 'ciciot2023', target: 'iot23',
    control_report: 'b/control/metrics.json', candidate_report: 'b/candidate/metrics.json' }
  const job = await importReports(page.request, { 'depth-study.json': {
    format_version: 1, kind: 'transfer', comparisons: [first, second],
  }, 'a/control/metrics.json': a, 'a/candidate/metrics.json': b,
  'b/control/metrics.json': report('iot23'), 'b/candidate/metrics.json': report('iot23', true) })
  await open(page)
  await page.getByRole('radio', { name: 'Матрица', exact: true }).check()
  await page.getByText('Перенос профилей и подбор порогов', { exact: true }).press('Enter')
  await page.getByLabel('Импортированное задание').selectOption(job)
  await expect(page.getByRole('heading', { name: 'Перенос профилей · PST' })).toBeVisible()
  await page.getByRole('button', { name: /Открыть пару на IoT-23/ }).click()
  await expect(page.getByRole('heading', { name: 'Кандидат · PST' })).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('transfer.png') })
  await page.getByRole('button', { name: 'Открыть источник' }).last().press('Enter')
  await expect(page.getByLabel('Просмотр отчёта')).toHaveValue('b/candidate/metrics.json')
  await page.getByRole('button', { name: 'Перенос и пороги', exact: true }).press('Enter')
  await page.getByRole('combobox', { name: 'Детектор', exact: true }).selectOption('som')
  await page.getByRole('combobox', { name: 'Импортированное задание', exact: true }).selectOption(job)
  await expect(page.getByRole('heading', { name: 'Перенос профилей · SOM' })).toBeVisible()
})
