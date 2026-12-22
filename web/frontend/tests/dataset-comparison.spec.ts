import { expect, test, type APIRequestContext, type Locator, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { compareDatasets, readDatasetReport } from '../src/datasetComparison'

function report(dataset = 'ciciot2023', candidate = false) {
  const tp = candidate ? 3 : 2
  const fp = candidate ? 1 : 2
  const fn = candidate ? 1 : 2
  const tn = candidate ? 5 : 4
  const isCic = dataset === 'ciciot2023'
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
    dataset, version: isCic ? '2023' : '2', split: 'test', label_format: isCic ? 'scenario' : 'zeek',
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
      id: 'ordinary', dataset: 'ciciot2023', version: '2023', group: 'ordinary', split: 'test',
      pcap: 'ordinary.pcap', run: 'score', label_source: 'fixture', label_version: '1', label: 'benign',
    }] }
    const native = await submit(page.request, { mode: 'dataset', input: 'manifest.json', dataset: 'ciciot2023', split: 'test' },
      { 'manifest.json': new Blob([JSON.stringify(manifest)]), 'ordinary.pcap': new Blob([readFileSync(pcap)]) })
    const artifact = '/api/experiments/' + native + '/report?path=metrics.json'
    const response = await page.request.get(artifact)
    expect(response.ok()).toBe(true)
    const parsed = readDatasetReport(await response.json())
    expect(parsed.metadata).toMatchObject({ status: 'verified', cohort: { partial: false, evaluated: 1, planned: 1 } })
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
    await expect(datasets.getByRole('heading', { name: 'A · CICIoT2023' })).toBeVisible()
    await expect(datasets.getByRole('row', { name: /Ложные тревоги/ })).toContainText('В старом отчёте отсутствуют сведения')
    await slot(datasets, 'A').getByText('Исходный отчёт', { exact: true }).press('Enter')
    await slot(datasets, 'A').getByRole('button', { name: 'Открыть источник' }).press('Enter')
    await expect(page.getByLabel('Просмотр отчёта')).toHaveValue('metrics.json')
  } finally { rmSync(directory, { recursive: true, force: true }) }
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
