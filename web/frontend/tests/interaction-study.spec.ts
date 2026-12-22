import type { CodecReport } from '../src/studies/studies'
import { expect, test, type APIRequestContext, type Browser, type Page } from '@playwright/test'
import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'

const root = '/api/experiments/interaction'
const evidence = process.env.KOHMAR_UI_EVIDENCE
const build = process.env.KOHMAR_TEST_INTERACTION_BUILD
const natsProfile = process.env.KOHMAR_TEST_NATS_PROFILE ?? 'nats-core'
const fixturePort = process.env.KOHMAR_TEST_STUDY_PORT ?? '9444'
const baseURL = 'https://127.0.0.1:' + fixturePort
function save(name: string, value: unknown) {
  if (evidence) {
    mkdirSync(evidence, { recursive: true })
    writeFileSync(resolve(evidence, name + '.json'), JSON.stringify(value, null, 2))
  }
}

async function shot(page: Page, name: string) {
  await page.evaluate(() => window.scrollTo(0, 0))
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  if (evidence) await page.screenshot({ path: resolve(evidence, name + '.png'), fullPage: true })
}

async function fixture(browser: Browser, agents: boolean, isolated = false, withDevice = false, endurance = false) {
  const dir = mkdtempSync(resolve(tmpdir(), 'kohmar-ui-'))
  const directory = isolated ? resolve(dir, 'agents') : build
  const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true })
  let server: ChildProcess
  async function stop() {
    if (!server || server.exitCode !== null || server.signalCode !== null) return
    await new Promise<void>(done => {
      server.once('exit', () => done())
      server.kill()
    })
  }
  async function start(narrow = false) {
    const fd = openSync(resolve(dir, 'server.log'), 'a')
    try {
      const cpus = readFileSync('/proc/self/status', 'utf8').match(/Cpus_allowed_list:\s*(\d+)/)![1]
      const command = narrow ? ['taskset', '-c', cpus, 'python3'] : ['python3']
      server = spawn(command[0], [...command.slice(1), '../tests/serve_fixture.py'], { stdio: ['ignore', fd, fd], env: {
        ...process.env, KOHMAR_WEB_FIXTURE_DIR: dir, KOHMAR_WEB_FIXTURE_PORT: fixturePort,
        KOHMAR_INTERACTION_USERS: 'fixture', KOHMAR_INTERACTION_ROOT: resolve('../..'),
        KOHMAR_INTERACTION_ENDURANCE: String(endurance),
        KOHMAR_INTERACTION_CPU_PROFILE: narrow ? 'single' : 'local',
        KOHMAR_TEST_NO_DEVICES: withDevice ? '' : '1', KOHMAR_INTERACTION_BUILD: agents ? directory : '',
      } })
    } finally { closeSync(fd) }
    await expect.poll(async () => (await context.request.get('/api/session', { timeout: 1500 }).catch(() => undefined))?.status(),
      { timeout: 65000, intervals: [300, 800, 1200] }).toBe(200)
    expect((await (await context.request.get('/api/session')).json()).devices).toHaveLength(withDevice ? 1 : 0)
  }
  async function close() {
    try { await context.close() }
    finally {
      await stop()
      rmSync(dir, { recursive: true, force: true })
    }
  }
  function cpu() {
    const fields = readFileSync('/proc/' + server.pid + '/stat', 'utf8').split(') ')[1].split(' ')
    return Number(fields[11]) + Number(fields[12])
  }
  try {
    if (isolated && build && directory) {
      mkdirSync(directory)
      for (const name of ['benchmark_agent', 'benchmark_agent_pb', 'benchmark_agent_grpc'])
        copyFileSync(resolve(build, name), resolve(directory, name))
      for (const name of ['libbenchmark_ipc_ring.so', 'libbenchmark_native.so', 'benchmark_agent_mqtt', 'mqtt-broker'])
        if (existsSync(resolve(build, name))) copyFileSync(resolve(build, name), resolve(directory, name))
    }
    await start()
  } catch (error) { await close(); throw error }
  return { context, stop, start, cpu, close, dir, pid: () => server.pid }
}

async function open(page: Page) {
  await page.goto('/')
  await page.getByRole('button', { name: 'Эксперименты', exact: true }).press('Enter')
  await page.getByRole('button', { name: 'Java и C++', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Связь Java и C++' })).toBeVisible()
}

test('study entry preserves file modes and explains unavailable agents', async ({ browser }) => {
  test.setTimeout(90000)
  const host = await fixture(browser, false)
  try {
    const page = await host.context.newPage()
    await open(page)
    await expect(page.getByText('Агенты недоступны', { exact: true })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Проверить план' })).toBeDisabled()
    await shot(page, 'unavailable')
    await page.getByRole('button', { name: 'Сериализация', exact: true }).press('Enter')
    await expect(page.getByText(/Кодек недоступен/)).toBeVisible()
    await expect(page.getByRole('button', { name: 'Проверить план' })).toBeDisabled()
    await expect(page.getByLabel('Формат данных').locator('option[value="K02"]')).toHaveJSProperty('disabled', true)
    await expect(page.getByText(/libprotobuf/)).toBeVisible()
    await expect(page.getByLabel('Формат данных').locator('option[value="paired"]')).toHaveJSProperty('disabled', true)
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const headers = { [session.csrf_header]: session.csrf }
    const { codecs } = await (await api.get(root + '/capabilities')).json()
    expect(codecs.paired.available).toBe(false)
    for (const formats of [[codecs.formats[0]], [codecs.formats[1]], codecs.formats]) {
      const data = structuredClone(codecs.example)
      data.variants = formats.map(({ id, codec }: { id: string, codec: string }) =>
        ({ adapter: id, codec, profile: 'materialized-v1' }))
      const preview = await (await api.post(root + '/preview', { data, headers })).json()
      expect(preview.available).toBe(false)
      const draft = await (await api.post(root + '/studies', { data,
        headers: { ...headers, 'Idempotency-Key': crypto.randomUUID() } })).json()
      const response = await api.post(root + '/studies/' + draft.id + '/start', { headers: {
        ...headers, 'Idempotency-Key': crypto.randomUUID(), 'If-Match': String(draft.version), 'X-Plan-SHA256': preview.plan_sha256,
      } })
      expect(response.status()).toBe(503)
      expect(await response.json()).toMatchObject({ reason: 'unavailable', field: 'stand_profile' })
    }
    await shot(page, 'no-codec')
    await page.getByRole('button', { name: 'Файловые эксперименты' }).press('Enter')
    await expect(page.getByLabel('Сценарий').locator('option')).toHaveCount(4)
  } finally { await host.close() }
})

if (build) test('catalog lists each transport family and workload scenario once', async ({ browser }) => {
  test.setTimeout(120000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    await open(page)
    const expected = (prefix: string, count: number) => Array.from({ length: count },
      (_, index) => prefix + String(index + 1).padStart(2, '0'))
    const transportIds = expected('T', 22)
    const scenarioIds = expected('S', 10)
    const response = await host.context.request.get(root + '/capabilities')
    expect(response.ok()).toBe(true)
    const catalog = await response.json()
    expect(catalog.variants.map((variant: { adapter: string }) => variant.adapter)).toEqual(transportIds)
    expect(catalog.scenario_catalog.scenarios.map((scenario: { id: string }) => scenario.id)).toEqual(scenarioIds)
    expect(catalog.codecs.formats.map((format: { id: string }) => format.id)).toEqual(expected('K', 7))
    for (const variant of catalog.variants) {
      const native = ['T08', 'T09', 'T11'].includes(variant.adapter)
      expect(variant).toMatchObject({ level: native ? 'native' : 'transport', ack: native ? 'local' : 'handler',
        directions: native ? ['java_native'] : ['cpp_to_java', 'java_to_cpp'] })
      expect(variant.profiles.length).toBeGreaterThan(0)
    }
    const adapters = page.getByLabel('Адаптер')
    const workloads = page.getByLabel('Сценарий нагрузки')
    await expect(adapters).toBeVisible({ timeout: 60000 })
    await expect(workloads).toBeVisible()
    const optionValues = (options: Element[]) => options.map(option => (option as HTMLOptionElement).value)
    expect((await adapters.locator('option').evaluateAll(optionValues)).filter(id => /^T\d{2}$/.test(id))).toEqual(transportIds)
    expect((await workloads.locator('option').evaluateAll(optionValues)).filter(Boolean)).toEqual(scenarioIds)
    const nats = catalog.variants.find((variant: { adapter: string }) => variant.adapter === 'T22')
    expect(nats).toMatchObject({ profiles: ['nats-core', 'nats-jetstream'], nodes: false, security: 'mtls13' })
    if (nats.available) {
      await adapters.selectOption('T22')
      await expect(page.getByLabel('Размещение').locator('option[value="two_hosts"]')).toHaveCount(0)
      expect(await page.getByLabel('Профиль обмена').locator('option').evaluateAll(optionValues))
        .toEqual(['nats-core', 'nats-jetstream', 'both'])
    }
    save('catalog', { variants: catalog.variants, scenarios: scenarioIds, codecs: catalog.codecs.formats })
  } finally { await host.close() }
})

async function launch(page: Page, twice = false) {
  await page.getByRole('button', { name: 'Проверить план' }).press('Enter')
  await expect(page.getByRole('heading', { name: 'План проверен' })).toBeFocused({ timeout: 25000 })
  const run = page.getByRole('button', { name: 'Запустить исследование' })
  if (twice) await run.evaluate((button: HTMLButtonElement) => { button.click(); button.click() })
  else await run.press('Enter')
  await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible({ timeout: 25000 })
  return new URL(page.url()).searchParams.get('study')!
}

async function complete(page: Page, timeout = 95000) {
  await expect(page.locator('#study-card').locator('..').getByText('Завершено')).toBeVisible({ timeout })
}

async function openRun(page: Page, ordinal: number) {
  const summary = page.locator('details > summary').filter({ hasText: new RegExp('^Прогон ' + ordinal + ' ·') })
  await expect(summary).toBeVisible()
  if (!await summary.locator('..').evaluate((entry: HTMLDetailsElement) => entry.open))
    await summary.press('Enter')
  return page.getByRole('region', { name: 'Прогон ' + ordinal, exact: true })
}

async function shortPlan(page: Page) {
  await expect(page.getByLabel('Повторы', { exact: true })).toBeVisible({ timeout: 40000 })
  await openTransportDetails(page)
  for (const [label, value] of [['Повторы', '1'], ['Прогрев, с', '0'], ['Измерение, с', '2'],
    ['Ожидание подтверждений, с', '4'], ['Пауза после прогона, с', '0']])
    await page.getByLabel(label, { exact: true }).fill(value)
}

async function openTransportDetails(page: Page) {
  const summary = page.getByText('Дополнительные параметры', { exact: true })
  await expect(summary).toBeVisible()
  if (!await summary.locator('..').evaluate((entry: HTMLDetailsElement) => entry.open))
    await summary.press('Enter')
}

if (build) test('compares two selected studies with an explicit keyboard-selected control', async ({ browser }) => {
  test.setTimeout(90000)
  const host = await fixture(browser, true)
  try {
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const { example } = await (await api.get(root + '/capabilities')).json()
    const ids: string[] = []
    for (const request of [example, { ...example, workload: { ...example.workload, seed: '43' } }]) {
      const response = await api.post(root + '/studies', {
        headers: { [session.csrf_header]: session.csrf, 'Idempotency-Key': crypto.randomUUID() }, data: request,
      })
      expect(response.ok()).toBe(true)
      ids.push((await response.json()).id)
    }
    const page = await host.context.newPage()
    await open(page)
    const history = page.getByRole('region', { name: 'История исследований' })
    for (const id of ids) await history.getByRole('checkbox', { name: 'Сравнить исследование ' + id.slice(-8) }).press('Space')
    await page.getByRole('combobox', { name: 'Контрольное исследование' }).selectOption(ids[0])
    await page.getByRole('button', { name: 'Сопоставить исследования', exact: true }).press('Enter')
    const conditions = page.getByRole('table', { name: 'Различия условий' })
    await expect(conditions.getByRole('row', { name: '/workload/seed 42 43' })).toBeVisible()
    await expect(page.getByText('Нет принятых прогонов для сравнения.')).toBeVisible()
    await shot(page, 'study-comparison-empty')
  } finally { await host.close() }
})

if (build) test('opens the two primary observations with the same receipt timestamp by keyboard and pointer', async ({ browser }) => {
  test.setTimeout(150000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    page.setDefaultTimeout(15000)
    await open(page)
    await shortPlan(page)
    await launch(page)
    await complete(page)
    await page.getByText('График и строки наблюдений', { exact: true }).press('Enter')
    await page.getByRole('combobox', { name: 'Источник', exact: true }).selectOption('receiver')
    const first = page.getByRole('button', { name: 'Открыть строку 1, событие 1-1', exact: true })
    const second = page.getByRole('button', { name: 'Открыть строку 2, событие 1-2', exact: true })
    await first.waitFor()
    const timestamp = await first.locator('xpath=ancestor::tr').getByRole('cell').first().textContent()
    expect(timestamp).toMatch(/^\d+$/)
    await expect(second.locator('xpath=ancestor::tr').getByRole('cell').first()).toHaveText(timestamp ?? '')
    await first.press('Enter')
    const source = page.getByRole('region', { name: 'Исходное наблюдение' })
    await expect(source.locator('pre')).toContainText('"correlation_id": "1-1"')
    await second.click()
    await expect(source.locator('pre')).toContainText('"correlation_id": "1-2"')
    await shot(page, 'observation-row-identity')
    await page.getByRole('button', { name: 'Весь прогон', exact: true }).press('Enter')
    await expect(page.getByText('Экстремумы прогона и пропуски · 20 строк', { exact: true })).toBeVisible()
    const graph = page.getByRole('combobox', { name: 'Вид графика', exact: true })
    await graph.selectOption('histogram')
    await expect(page.getByRole('table', { name: 'Корзины гистограммы · нс' })).toBeVisible()
    await graph.selectOption('ecdf')
    await expect(page.getByRole('table', { name: 'Эмпирическая функция распределения · нс' }).getByText('100.00', { exact: true })).toBeVisible()
    await graph.selectOption('box')
    await expect(page.getByRole('table', { name: 'Минимум, квартили и максимум · нс' })).toBeVisible()
  } finally { await host.close() }
})

if (build) test('downloads and imports a portable study then resolves its plan on the local stand', async ({ browser }) => {
  test.setTimeout(180000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    page.setDefaultTimeout(20000)
    await open(page)
    await shortPlan(page)
    const id = await launch(page)
    await complete(page)
    const received = page.waitForEvent('download')
    await page.getByRole('link', { name: 'Скачать архив исследования', exact: true }).press('Enter')
    const archive = await received
    expect(await archive.failure()).toBeNull()
    const localFile = await archive.path()
    if (evidence) {
      mkdirSync(evidence, { recursive: true })
      await archive.saveAs(resolve(evidence, 'browser-portable-study.zip'))
    }
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    expect((await api.delete(root + '/studies/' + id, { headers: { [session.csrf_header]: session.csrf } })).ok()).toBe(true)
    await page.getByText('Импорт архива исследования', { exact: true }).press('Enter')
    await page.getByLabel('Архив ZIP').setInputFiles(localFile)
    await page.getByRole('button', { name: 'Импортировать архив', exact: true }).press('Enter')
    const imported = page.getByRole('region', { name: 'Импортированное исследование' })
    await expect(imported).toContainText(id)
    await expect(imported).toContainText('принято прогонов 1 из 1')
    await page.setViewportSize({ width: 360, height: 800 })
    await shot(page, 'archive-import-360')
    await page.setViewportSize({ width: 1280, height: 800 })
    await imported.getByRole('button', { name: 'Проверить план воспроизведения', exact: true }).press('Enter')
    await expect(page.getByRole('heading', { name: 'План проверен' })).toBeVisible()
    await shot(page, 'archive-replay-1280')
  } finally { await host.close() }
})

if (build) test('idle scenario reports background exchanges and zero logical events', async ({ browser }) => {
  test.setTimeout(150000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Сценарий нагрузки').selectOption('S01')
    await page.getByLabel('Профиль обмена').selectOption('controlled')
    await page.getByLabel('Измерение, с', { exact: true }).fill('3')
    const id = await launch(page)
    await complete(page)
    const url = root + '/studies/' + id
    const api = host.context.request
    const result = await (await api.get(url + '/runs')).json()
    const [attempt] = result[0].attempts
    expect(attempt.selected).toBe(true)
    expect(attempt.metrics.report).toMatchObject({ planned: '0', delivered: '0', acknowledged: '0', lossPercent: null })
    expect(attempt.metrics.idle.background_exchanges).toBeGreaterThan(0)
    expect(attempt.metrics.idle.nodes.java.rss_peak_bytes).toBeGreaterThan(0)
    await expect(page.getByText('Фоновые обмены', { exact: true }).locator('..').locator('dd'))
      .toHaveText(String(attempt.metrics.idle.background_exchanges))
    await saveAttempt(api, url, attempt.files, evidence && resolve(evidence, 'S01-idle'))
  } finally { await host.close() }
})

for (const adapter of build ? ['T01', ...(process.env.KOHMAR_TEST_UDS_JSON ? ['T12'] : []),
  ...(process.env.KOHMAR_TEST_GRPC_UDS ? ['T13'] : []), ...(process.env.KOHMAR_TEST_LONG_POLL ? ['T14'] : []),
  ...(process.env.KOHMAR_TEST_SSE_REST ? ['T15'] : []), ...(process.env.KOHMAR_TEST_TCP ? ['T16'] : []), ...(process.env.KOHMAR_TEST_GRPC_UNARY ? ['T17'] : []), ...(process.env.KOHMAR_TEST_ZMQ ? ['T18'] : []), ...(process.env.KOHMAR_TEST_QUIC ? ['T19'] : []), ...(process.env.KOHMAR_TEST_RABBIT ? ['T20'] : []), ...(process.env.KOHMAR_TEST_KAFKA ? ['T21'] : []), ...(process.env.KOHMAR_TEST_NATS ? ['T22'] : [])] : [])
  test((adapter === 'T01' ? '' : adapter + ' ') + 'coordinator interruption resumes and reproduces the same fault schedule', async ({ browser }) => {
  test.setTimeout(240000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    const api = host.context.request
    await open(page)
    await shortPlan(page)
    if (adapter !== 'T01') await page.getByLabel('Адаптер').selectOption(adapter)
    const prefix = adapter === 'T01' ? 'S07' : adapter + '-S07'
    await page.getByLabel('Сценарий нагрузки').selectOption('S07')
    if (['T20', 'T21', 'T22'].includes(adapter)) {
      const faults = page.getByLabel('Управляемый останов')
      await expect(faults.locator('option[value="stop_broker_before"]')).toBeAttached()
      await expect(faults.locator('option[value="stop_broker_after"]')).toBeAttached()
    }
    await page.getByLabel('Управляемый останов').selectOption('stop_coordinator_after')
    await page.getByLabel('Профиль обмена').selectOption(adapter === 'T22' ? natsProfile : adapter === 'T21' ? 'kafka-ordered' : adapter === 'T20' ? 'rabbit-durable' : adapter === 'T14' ? 'long-poll' : adapter === 'T15' ? 'sse-rest' : adapter === 'T17' ? 'unary-reuse' : ['T01', 'T16', 'T18', 'T19'].includes(adapter) ? 'controlled' : 'local')
    await page.getByLabel('Прогрев, с', { exact: true }).fill('2')
    await page.getByLabel('Скорость, событий/с').fill('8')
    const completed = []
    for (let copy = 0; copy < 2; copy++) {
      let id: string
      if (copy === 0) id = await launch(page)
      else {
        await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
        await expect(page.getByText('Проверенные условия совпадают')).toBeVisible()
        await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
        await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible()
        id = new URL(page.url()).searchParams.get('study')!
      }
      const url = root + '/studies/' + id
      await expect(page.locator('#study-card').locator('..').getByText('Прервано')).toBeVisible({ timeout: 35000 })
      if (adapter !== 'T01') await expect(page.getByText('Причина · interrupted', { exact: true })).toBeVisible()
      await shot(page, prefix + '-interrupted-' + copy)
      await page.getByRole('button', { name: 'Продолжить', exact: true }).press('Enter')
      try {
        await complete(page)
      } catch (reason) {
        const status = await (await api.get(url)).json()
        const runs = await (await api.get(url + '/runs')).json()
        save(prefix + '-recovery-failed-' + copy, { status, runs })
        for (const run of runs) {
          for (const attempt of run.attempts) {
            await saveAttempt(api, url, attempt.files, evidence && resolve(evidence, prefix + '-recovery-' + copy, attempt.id))
          }
        }
        throw reason
      }
      const [run] = await (await api.get(url + '/runs')).json()
      expect(run.attempts).toHaveLength(2)
      const [interrupted, accepted] = run.attempts
      expect(interrupted.phase).toBe('interrupted')
      expect(accepted.selected).toBe(true)
      expect(accepted.metrics.report).toMatchObject({ planned: '16', acknowledged: '16', duplicates: '0' })
      const faultFile = interrupted.files.find((file: { name: string }) => file.name === 'fault.json')
      const fault = await (await api.get(url + '/artifacts/' + faultFile.id)).json()
      expect(fault).toMatchObject({ target: 'coordinator', phase: 'after', planned_ns: 2_000_000_000 })
      expect(fault.confirmed).toBeGreaterThan(0)
      expect(fault.deviation_ns).toBe(fault.actual_ns - fault.planned_ns)
      const planFile = accepted.files.find((file: { name: string }) => file.name === 'plan.json')
      const plan = await (await api.get(url + '/artifacts/' + planFile.id)).json()
      const { inputs_sha256, schedule_sha256 } = plan.manifest.runs[plan.repeat]
      completed.push({ id, fault, inputs_sha256, schedule_sha256 })
      await saveAttempt(api, url, interrupted.files, evidence && resolve(evidence, prefix + '-' + copy, 'interrupted'))
      await saveAttempt(api, url, accepted.files, evidence && resolve(evidence, prefix + '-' + copy, 'accepted'))
    }
    expect(completed[1]).toMatchObject({ inputs_sha256: completed[0].inputs_sha256, schedule_sha256: completed[0].schedule_sha256 })
    expect(completed[1].fault.stand_monotonic_ns).toBeGreaterThan(completed[0].fault.stand_monotonic_ns)
    save(prefix + '-comparison', completed)
  } finally { await host.close() }
})

if (build) test('scale and duration pilot expose verified counts and resource blocks', async ({ browser }) => {
  test.setTimeout(180000)
  const host = await fixture(browser, true)
  const api = host.context.request
  try {
    const page = await host.context.newPage()
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Сценарий нагрузки').selectOption('S09')
    await page.getByLabel('Профиль обмена').selectOption('controlled')
    await page.getByLabel('Имитируемые устройства').fill('10')
    await page.getByLabel('Шкала скорости').selectOption('per_device')
    await page.getByLabel('Скорость, событий/с').fill('1')
    let id = await launch(page)
    await complete(page)
    let url = root + '/studies/' + id
    const [scale] = await (await api.get(url + '/runs')).json()
    expect(scale.attempts[0].metrics.scale).toMatchObject({ logical_sources: 10, observed_sources: 10, offered_rate: 10 })
    await expect(page.getByText('Логические источники', { exact: true }).locator('..').locator('dd')).toHaveText('10')
    await shot(page, 'S09-sources')
    await saveAttempt(api, url, scale.attempts[0].files, evidence && resolve(evidence, 'S09-sources'))
    await page.getByRole('button', { name: 'Новое исследование' }).press('Enter')
    await shortPlan(page)
    await page.getByLabel('Сценарий нагрузки').selectOption('S10')
    await expect(page.getByText(/Серии на 24 и 72 часа требуют исследовательского стенда/)).toBeVisible()
    await page.getByLabel('Профиль обмена').selectOption('controlled')
    await page.getByLabel('Скорость, событий/с').fill('25')
    await page.getByLabel('Измерение, с', { exact: true }).fill('6')
    id = await launch(page)
    await complete(page)
    url = root + '/studies/' + id
    const [duration] = await (await api.get(url + '/runs')).json()
    expect(duration.attempts[0].metrics.endurance.blocks).toBeGreaterThan(2)
    expect(duration.attempts[0].files.some((file: { name: string }) => file.name === 'resource-index.json')).toBe(true)
    await expect(page.getByText('Блоки журнала ресурсов', { exact: true }).locator('..').locator('dd'))
      .toHaveText(String(duration.attempts[0].metrics.endurance.blocks))
    await shot(page, 'S10-resource-blocks')
    await saveAttempt(api, url, duration.attempts[0].files, evidence && resolve(evidence, 'S10-resource-blocks'))
  } finally { await host.close() }
})

if (build) test('endurance profile launches a real 24-hour plan and can be cancelled', async ({ browser }) => {
  test.setTimeout(240000)
  const host = await fixture(browser, true, false, false, true)
  const api = host.context.request
  try {
    const page = await host.context.newPage()
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Сценарий нагрузки').selectOption('S10')
    await page.getByLabel('Профиль длительности').selectOption('24h')
    await page.getByLabel('Профиль обмена').selectOption('poll-v1')
    await expect(page.getByLabel('Измерение, с', { exact: true })).toHaveValue('86400')
    const url = root + '/studies/' + await launch(page)
    await expect.poll(async () => Number((await (await api.get(url)).json()).acknowledged ?? 0),
      { timeout: 145000 }).toBeGreaterThan(0)
    const before = await (await api.get(url)).json()
    expect(before.request.timing.measure_s).toBe(86400)
    const session = await (await api.get('/api/session')).json()
    const stopped = await api.post(url + '/cancel', { headers: {
      [session.csrf_header]: session.csrf, 'Idempotency-Key': crypto.randomUUID(),
    } })
    expect(stopped.ok()).toBe(true)
    await expect.poll(async () => (await (await api.get(url)).json()).status, { timeout: 35000 }).toBe('cancelled')
    const [run] = await (await api.get(url + '/runs')).json()
    expect(run.attempts[0].phase).toBe('cancelled')
    expect(run.attempts[0].files.some((file: { name: string }) => file.name === 'resource-index.json')).toBe(true)
  } finally { await host.close() }
})

if (build) test('T01 example, live updates, reconnect, downloads and selection races', async ({ browser }) => {
  test.setTimeout(240000)
  const host = await fixture(browser, true)
  const log: string[] = []
  try {
    const page = await host.context.newPage()
    page.on('request', req => {
      const url = new URL(req.url())
      if (url.pathname.startsWith(root)) log.push(req.method() + ' ' + url.pathname)
    })
    await open(page)
    await expect(page.getByText('Нет сохранённых исследований.')).toBeVisible({ timeout: 25000 })
    await expect(page.getByRole('heading', { name: 'Схема обмена' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Запустить исследование' })).toBeDisabled()
    await shot(page, 'form-1280')
    await openTransportDetails(page)
    const seed = page.getByLabel('Seed данных')
    await seed.fill('18446744073709551616')
    await page.getByRole('button', { name: 'Проверить план' }).press('Enter')
    await expect(seed).toBeFocused()
    await expect(seed).toHaveAttribute('aria-invalid', 'true')
    await expect(page.getByRole('alert')).toBeVisible()
    await shot(page, 'field-error')
    await seed.fill('42')
    await page.setViewportSize({ width: 360, height: 800 })
    await shot(page, 'form-360')
    const id = await launch(page, true)
    expect(log.filter(entry => entry.endsWith('/start'))).toHaveLength(1)
    await expect(page.getByText('События SSE')).toBeVisible()
    await expect.poll(async () => Number(await page.getByText('Подтверждено в прогоне').locator('..').locator('dd').innerText()),
      { timeout: 28000 }).toBeGreaterThan(0)
    const chart = page.getByRole('img', { name: 'Подтверждения по времени' })
    await expect(chart).toBeVisible()
    const points = await chart.locator('polyline').getAttribute('points')
    await expect(chart.locator('polyline')).not.toHaveAttribute('points', points!)
    const sample = page.getByRole('slider', { name: 'Снимок для просмотра' })
    await sample.press('Home')
    await expect(sample).toHaveValue('0')
    await expect(sample).toHaveAttribute('aria-valuetext', /подтверждено \d/)
    await shot(page, 'progress-360')
    await page.setViewportSize({ width: 1280, height: 900 })
    const phaseNodes = page.locator('.steps li > span')
    await expect(phaseNodes).toHaveCount(4)
    const stepPositions = await phaseNodes.evaluateAll(steps => steps.map(step => step.getBoundingClientRect().top))
    expect(new Set(stepPositions).size).toBe(1)
    await shot(page, 'progress-1280')
    await page.setViewportSize({ width: 360, height: 800 })
    await host.context.setOffline(true)
    await expect(page.getByText('Резервный опрос')).toBeVisible({ timeout: 8000 })
    await host.context.setOffline(false)
    await expect(page.getByText('События SSE')).toBeVisible({ timeout: 10000 })
    await complete(page)
    expect(log.filter(entry => entry.endsWith('/stream')).length).toBeGreaterThanOrEqual(2)
    for (const index of [1, 2]) {
      const run = await openRun(page, index)
      await expect(run.getByText('Доставлено уникальных').locator('..').locator('dd')).toHaveText('100')
      await expect(run.getByText('Подтверждено', { exact: true }).locator('..').locator('dd')).toHaveText('100')
      await run.getByText(/Первичные данные и отчёты/).press('Enter')
      for (const role of ['cpp', 'java']) {
        const [file] = await Promise.all([page.waitForEvent('download'),
          run.getByRole('button', { name: 'Скачать ' + role + '/block-0.jsonl' }).press('Enter')])
        const rows = readFileSync(await file.path(), 'utf8').trim().split('\n').map(line => JSON.parse(line))
        const measured = rows.filter(row => row.phase === 'measure')
        expect(measured).toHaveLength(100)
        expect(new Set(measured.map(row => row.correlation_id)).size).toBe(100)
        if (role === 'cpp') expect(measured.filter(row => row.ack_received_ns)).toHaveLength(100)
        save('run-' + index + '-' + role, rows)
      }
    }
    await shot(page, 'results-360')
    await page.setViewportSize({ width: 1280, height: 900 })
    await shot(page, 'results-1280')
    await page.getByRole('button', { name: 'Новое исследование' }).press('Enter')
    const stopped = await launch(page)
    await expect(page.getByText('Измерение', { exact: true })).toBeVisible({ timeout: 25000 })
    const stop = page.getByRole('button', { name: 'Остановить исследование', exact: true })
    await stop.press('Enter')
    await expect(page.getByRole('button', { name: 'Продолжить выполнение' })).toBeFocused()
    await page.keyboard.press('Escape')
    await expect(stop).toBeFocused()
    await stop.press('Enter')
    await page.getByRole('button', { name: 'Подтвердить остановку' }).press('Enter')
    await expect(page.locator('#study-card').locator('..').getByText('Отменено')).toBeVisible({ timeout: 20000 })
    let release!: () => void
    const blocked = new Promise<void>(resolve => { release = resolve })
    await page.route('**/studies/' + id, async route => {
      const response = await route.fetch()
      await blocked
      await route.fulfill({ response })
    }, { times: 1 })
    const history = page.getByRole('region', { name: 'История исследований' })
    const pending = page.waitForRequest('**/studies/' + id)
    await history.getByRole('button', { name: new RegExp(id.slice(-8)) }).click()
    await pending
    await history.getByRole('button', { name: new RegExp(stopped.slice(-8)) }).click()
    await expect(page.getByText(stopped, { exact: true })).toBeVisible()
    const late = page.waitForResponse('**/studies/' + id)
    release()
    await late
    await expect(page.getByText(stopped, { exact: true })).toBeVisible()
    await page.close()
    await host.stop()
    await host.start()
    const reopened = await host.context.newPage()
    await reopened.goto('/?study=' + id)
    await expect(reopened).toHaveURL(new RegExp('study=' + id + '$'))
    await complete(reopened)
    await expect(reopened.locator('details > summary').filter({ hasText: /^Прогон \d ·/ })).toHaveCount(2)
  } finally {
    save('requests', log)
    await host.close()
  }
})

if (build) test('result charts use verified repeats and drill into a variant at the same workload', async ({ browser }) => {
  test.setTimeout(120000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Профиль обмена').selectOption('both')
    await page.getByLabel('Размер события, байт').fill('256, 512')
    const id = await launch(page)
    await complete(page)

    const endpoint = root + '/studies/' + id
    const api = host.context.request
    const response = await api.get(endpoint + '/variants')
    expect(response.ok()).toBe(true)
    const variants = await response.json()
    expect(variants).toHaveLength(4)
    const first = variants.find((item: { bytes: number }) => item.bytes === 256)
    const filtered = await (await api.get(endpoint + '/runs?variant=' + first.id)).json()
    expect(filtered).toHaveLength(1)
    const selected = filtered[0].attempts.find((attempt: { selected: boolean }) => attempt.selected)
    expect(first).toMatchObject({ accepted: 1, total: 1, p99_ns: Number(selected.metrics.report.rtt.p99),
      useful_rate: selected.metrics.report.usefulRate })

    const load = page.getByRole('combobox', { name: 'Нагрузка' })
    const size = await load.getByRole('option', { name: /^256 байт ·/ }).getAttribute('value')
    await load.selectOption(size!)
    const table = page.getByRole('heading', { name: 'Сводка по вариантам' }).locator('..').getByRole('table')
    await expect(table.locator('tbody tr')).toHaveCount(2)
    const control = page.getByRole('combobox', { name: 'Контроль', exact: true })
    const candidate = page.getByRole('combobox', { name: 'Кандидат', exact: true })
    await expect(control.locator('option')).toHaveCount(2)
    const baseline = await control.inputValue()
    const alternative = await candidate.inputValue()
    await control.selectOption(alternative)
    await expect(candidate).toHaveValue(baseline)
    const tracks = page.getByRole('heading', { name: 'Задержка p99', exact: true }).locator('..').locator('.bar-track')
    const widths = await tracks.evaluateAll(items => items.map(item => item.getBoundingClientRect().width))
    expect(widths).toHaveLength(2)
    expect(widths[0]).toBeCloseTo(widths[1])
    const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })
    const row = table.getByRole('row').filter({ hasText: first.variant.profile })
    await expect(row).toContainText(number.format(first.p99_ns / 1e6))
    await expect(row).toContainText(number.format(first.useful_rate))
    await table.getByRole('button', { name: /Задержка p99/ }).press('Enter')
    await expect(table.getByRole('columnheader', { name: /Задержка p99/ })).toHaveAttribute('aria-sort', 'ascending')
    await row.getByRole('button').press('Enter')
    await expect(page.locator('details > summary').filter({ hasText: /^Прогон \d ·/ })).toHaveCount(1)
    const run = await openRun(page, filtered[0].ordinal + 1)
    await expect(run.getByText('p99 RTT, нс')).toBeVisible()
    await expect(run.getByText(/Первичные данные и отчёты/)).toBeVisible()
    await page.getByRole('button', { name: 'Все прогоны' }).press('Enter')
    await expect(page.locator('details > summary').filter({ hasText: /^Прогон \d ·/ })).toHaveCount(4)
    await shot(page, 'variants')
  } finally { await host.close() }
})

if (build) test('same short input completes with open and closed tabs', async ({ browser }) => {
  test.setTimeout(180000)
  const host = await fixture(browser, true)
  const samples = []
  const hz = Number(execFileSync('getconf', ['CLK_TCK'], { encoding: 'utf8' }))
  try {
    for (const visible of [true, false]) {
      const page = await host.context.newPage()
      await open(page)
      await shortPlan(page)
      const id = await launch(page)
      const calls: string[] = []
      if (!visible) await page.close()
      else page.on('request', request => calls.push(new URL(request.url()).pathname))
      const start = Date.now()
      const before = host.cpu()
      let reads = 0
      const endpoint = root + '/studies/' + id
      await expect.poll(async () => {
        reads++
        return (await (await host.context.request.get(endpoint)).json()).status
      }, { timeout: 50000, intervals: [1000] }).toBe('complete')
      const ticks = host.cpu() - before
      const ms = Date.now() - start
      const run = (await (await host.context.request.get(endpoint + '/runs')).json())[0]
      const metrics = run.attempts[0].metrics
      expect(metrics.report.acknowledged).toBe('20')
      samples.push({ visible, ms, serverTicks: ticks, hz, apiReads: reads, browserRequests: calls,
        inputs: metrics.inputs_sha256, plan: metrics.plan_sha256, report: metrics.report })
      const view = visible ? page : await host.context.newPage()
      if (!visible) await view.goto('/?study=' + id)
      await complete(view)
      await expect(view.getByRole('region', { name: 'Прогон 1' }).getByText('Подтверждено').locator('..').locator('dd')).toHaveText('20')
      await view.close()
    }
    expect(samples[0].inputs).toBe(samples[1].inputs)
    expect(samples[0].plan).toBe(samples[1].plan)
    expect(samples[0].browserRequests.length).toBeGreaterThan(0)
    expect(samples[1].browserRequests).toHaveLength(0)
    save('tab-load', samples)
  } finally { await host.close() }
})

if (build) test('a saved study opens while the stand is checking installed agents', async ({ browser }) => {
  test.setTimeout(120000)
  const host = await fixture(browser, true)
  let releaseCatalog = () => {}
  const pendingCatalog = new Promise<void>(resolve => { releaseCatalog = resolve })
  try {
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const example = JSON.parse(readFileSync('../../contracts/benchmark/v1/request.json', 'utf8'))
    const creation = await api.post(root + '/studies', { data: example, headers: {
      [session.csrf_header]: session.csrf, 'Idempotency-Key': crypto.randomUUID(),
    } })
    expect(creation.status()).toBe(200)
    const study = await creation.json()
    const page = await host.context.newPage()
    const catalogUrl = '**/api/experiments/interaction/capabilities'
    let requested = false
    await page.route(catalogUrl, async route => {
      requested = true
      await pendingCatalog
      await route.continue()
    })
    await page.goto('/?study=' + study.id, { waitUntil: 'domcontentloaded' })
    await expect.poll(() => requested, { timeout: 15000 }).toBe(true)
    await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible({ timeout: 10000 })
    await expect(page.locator('#study-card').locator('..').getByText('Черновик')).toBeVisible()
    releaseCatalog()
    await expect(page.getByText('Агенты готовы', { exact: true })).toBeVisible({ timeout: 60000 })
  } finally {
    releaseCatalog()
    await host.close()
  }
})

if (build) test('matrix pauses and resumes twelve runs after shutdown during attempt six', async ({ browser }) => {
  test.setTimeout(360000)
  const host = await fixture(browser, true)
  const control = host.context.request
  try {
    let page = await host.context.newPage()
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Прогрев, с', { exact: true }).fill('2')
    await page.getByLabel('Измерение, с', { exact: true }).fill('1')
    await page.getByLabel('Ожидание подтверждений, с').fill('3')
    await page.getByLabel('Повторы', { exact: true }).fill('3')
    await page.getByLabel('Размер события, байт').fill('256, 512')
    await page.getByLabel('Скорость, событий/с').fill('5, 10')
    await page.getByRole('button', { name: 'Проверить план' }).press('Enter')
    await expect(page.getByRole('region', { name: 'Предварительный план' }).getByText('12', { exact: true })).toBeVisible()
    await shot(page, 'matrix-preview')
    await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
    await expect(page.getByText('Подготовка', { exact: true })).toBeVisible({ timeout: 10000 })
    const id = new URL(page.url()).searchParams.get('study')!
    const url = root + '/studies/' + id
    const card = async () => (await control.get(url)).json()
    const attempts = async () => (await control.get(url + '/runs')).json()
    await page.getByRole('button', { name: 'Приостановить' }).press('Enter')
    await expect.poll(async () => (await card()).status, { timeout: 75000, intervals: [1000] }).toBe('paused')
    await expect(page.getByRole('button', { name: 'Продолжить', exact: true })).toBeVisible()
    expect((await card()).accepted).toBe(1)
    await page.getByRole('button', { name: 'Продолжить', exact: true }).press('Enter')
    await expect.poll(async () => (await card()).accepted, { timeout: 75000, intervals: [1000] }).toBe(4)
    await page.close()
    await expect.poll(async () => {
      const current = await card()
      return current.ordinal === 5 && current.phase === 'measuring' && current.accepted === 5
    }, { timeout: 30000, intervals: [180] }).toBe(true)
    const first = await attempts()
    await host.stop()
    await host.start()
    page = await host.context.newPage()
    await page.goto('/?study=' + id)
    await expect(page.locator('#study-card').locator('..').getByText('Прервано')).toBeVisible({ timeout: 15000 })
    const interrupted = await attempts()
    expect(interrupted.slice(0, 5)).toEqual(first.slice(0, 5))
    expect(interrupted[5].attempts[0].phase).toBe('interrupted')
    await shot(page, 'interrupted')
    await page.getByRole('button', { name: 'Продолжить', exact: true }).press('Enter')
    await expect.poll(async () => (await card()).status, { timeout: 105000, intervals: [1200] }).toBe('complete')
    await expect(page.locator('#study-card').locator('..').getByText('Завершено')).toBeVisible({ timeout: 12000 })
    const done = await attempts()
    const final = await card()
    save('matrix-summary', { done, final })
    expect(final.summary).toEqual({ runs: 12, accepted: 12, acknowledged: '90' })
    expect(done).toHaveLength(12)
    expect(done.slice(0, 5)).toEqual(first.slice(0, 5))
    expect(done.flatMap((run: { attempts: unknown[] }) => run.attempts)).toHaveLength(13)
    for (const run of done) {
      expect(run.attempts.filter((a: { selected: boolean }) => a.selected)).toHaveLength(1)
    }
    expect(done[5].attempts[0]).toEqual(interrupted[5].attempts[0])
    expect(done[5].attempts[1].id).not.toBe(done[5].attempts[0].id)
    const hashes = []
    for (const attempt of done[5].attempts) {
      const plan = attempt.files.find((file: { name: string }) => file.name === 'plan.json')
      const body = await (await control.get(url + '/artifacts/' + plan.id)).json()
      hashes.push(body.manifest.runs[body.repeat].inputs_sha256)
    }
    expect(hashes[0]).toBe(hashes[1])
    save('matrix', { first, interrupted, done, final, hashes })
    await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
    await expect(page.getByText('Проверенные условия совпадают')).toBeVisible()
    await page.getByRole('region', { name: 'История исследований' }).getByRole('button', { name: new RegExp(id.slice(-8)) }).press('Enter')
    await page.getByRole('button', { name: 'Создать на основе' }).press('Enter')
    await page.getByLabel('Seed данных').fill('43')
    await page.setViewportSize({ width: 360, height: 800 })
    await page.getByRole('button', { name: 'Проверить план' }).press('Enter')
    await expect(page.getByText('Условия изменились')).toBeVisible()
    await expect(page.getByRole('cell', { name: '43', exact: true })).toBeVisible()
    await shot(page, 'derived-360')
    await page.close()
    await host.stop()
    await host.start(true)
    page = await host.context.newPage()
    await page.goto('/?study=' + id)
    await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
    // The restarted fixture probes the installed adapters while pinned to one CPU.
    await expect(page.getByText('Условия изменились')).toBeVisible({ timeout: 30000 })
    await expect(page.getByRole('cell', { name: 'single', exact: true })).toBeVisible()
    await shot(page, 'cpu-difference')
    expect((await card()).proof).toEqual(final.proof)
  } finally { await host.close() }
})

async function saveAttempt(api: APIRequestContext, url: string, files: { id: string, name: string }[], folder?: string) {
  for (const file of files) {
    expect(file.name).toMatch(/^(?:(?:cpp|java)\/)?[a-z0-9.-]+$/)
    const response = await api.get(url + '/artifacts/' + file.id)
    expect(response.status()).toBe(200)
    if (folder) {
      const location = resolve(folder, file.name)
      mkdirSync(resolve(location, '..'), { recursive: true })
      writeFileSync(location, await response.body())
    }
    await response.dispose()
  }
}

async function checkCodecReport(page: Page, report: CodecReport) {
  const format = new Intl.NumberFormat('ru-RU', { maximumSignificantDigits: 5 })
  const display = (value: number | null) => value == null ? 'Нет данных' : format.format(value)
  const run = page.getByRole('region', { name: 'Прогон 1', exact: true })
  for (const [language, name] of [['java', 'Java'], ['cpp', 'C++']]) {
    const section = run.getByRole('heading', { name, exact: true }).locator('..')
    await expect(section.getByText('От запуска процесса до готовности', { exact: false }))
      .toContainText(display(Number(report.process_ready_ns[language])))
    const rows = report.operations.filter(row => row.language === language)
    for (const [i, row] of rows.entries()) {
      const values = [display(Number(row.cold_ns)), display(row.ns_per_object), display(row.objects_per_second),
        display(row.allocated_bytes)]
      if (row.operation !== 'loop') values.push(String(row.encoded_bytes), display(row.ratio_json) + ' ×')
      await expect(section.locator('dl').nth(i).locator('dd')).toHaveText(values)
    }
  }
  await expect(run.getByText(/Счётчик выделений недоступен/)).toBeVisible()
  await expect(run.getByText(/Независимых повторов принято 1 из 1/)).toBeVisible()
}

if (build && process.env.KOHMAR_TEST_ALL_CODECS) test('all seven codecs share one corpus and a verified schedule', async ({ browser }) => {
  test.setTimeout(250000)
  const host = await fixture(browser, true)
  const temporary = mkdtempSync(resolve(tmpdir(), 'kohmar-codec-series-'))
  try {
    const page = await host.context.newPage()
    await open(page)
    await page.getByRole('button', { name: 'Сериализация', exact: true }).press('Enter')
    const format = page.getByLabel('Формат данных')
    const ids = ['K01', 'K02', 'K03', 'K04', 'K05', 'K06', 'K07']
    for (const id of ids) await expect(format.locator(`option[value="${id}"]`)).toBeEnabled()
    await format.selectOption('all')
    await page.getByLabel('Повторы', { exact: true }).fill('2')
    const id = await launch(page)
    await complete(page, 180000)
    const api = host.context.request
    const url = root + '/studies/' + id
    const runs = await (await api.get(url + '/runs')).json()
    expect(runs).toHaveLength(14)
    const directories = []
    for (const run of runs) {
      const [attempt] = run.attempts.filter((entry: { selected: boolean }) => entry.selected)
      const directory = resolve(evidence ?? temporary, 'all-live', attempt.id)
      await saveAttempt(api, url, attempt.files, directory)
      directories.push(directory)
    }
    for (const name of ids) await expect(page.getByText(new RegExp(`^${name} · Медиана`))).toHaveCount(2)
    await expect(page.getByText('Чтение полей', { exact: true })).toHaveCount(8)
    const checked = JSON.parse(execFileSync('python3', ['../../tools/check_codecs.py', '--all', ...directories], { encoding: 'utf8' }))
    expect(checked).toHaveLength(2)
    for (const pair of checked) {
      expect(pair).toMatchObject({ corpus: 'alert', payload_bytes: 256, independent_repeats: 2 })
      expect(Object.keys(pair.formats)).toEqual(ids)
      for (const name of ids) {
        const rows: CodecReport['operations'] = pair.formats[name]
        expect(rows.filter(row => row.operation === 'encode')).toHaveLength(2)
        expect(new Set(rows.map(row => row.encoded_bytes)).size).toBe(1)
        expect(rows).toHaveLength(name === 'K05' || name === 'K06' ? 12 : 8)
      }
    }
    save('all-formats-verified', checked)
    save('all-format-runs', { study: id, runs })
    await shot(page, 'all-formats')
  } finally {
    rmSync(temporary, { recursive: true, force: true })
    await host.close()
  }
})

const testedCodecs = process.env.KOHMAR_TEST_PROTOBUF ? ['K01', 'K02'] : ['K01']
if (process.env.KOHMAR_TEST_MSGPACK) testedCodecs.push('K03')
if (process.env.KOHMAR_TEST_CBOR) testedCodecs.push('K04')
if (process.env.KOHMAR_TEST_FLATBUFFERS) testedCodecs.push('K05')
if (process.env.KOHMAR_TEST_CAPNP) testedCodecs.push('K06')
if (process.env.KOHMAR_TEST_BINARY) testedCodecs.push('K07')
if (process.env.KOHMAR_TEST_CODECS) for (const codec of testedCodecs) {
  test(codec + ' codec runs offline, downloads both logs, reproduces and cancels', async ({ browser }) => {
    test.setTimeout(220000)
    const host = await fixture(browser, true)
    const requests: string[] = []
    try {
      const page = await host.context.newPage()
      page.setDefaultTimeout(12000)
      page.on('request', request => {
        const path = new URL(request.url()).pathname
        if (path.startsWith(root)) requests.push(request.method() + ' ' + path)
      })
      await open(page)
      await page.getByRole('button', { name: 'Сериализация', exact: true }).press('Enter', { timeout: 40000 })
      await page.getByLabel('Формат данных').selectOption(codec)
      const sizes = page.getByLabel('Размер содержимого, байт')
      await sizes.fill('64')
      await page.getByRole('button', { name: 'Проверить план' }).press('Enter')
      await expect(sizes).toBeFocused()
      await expect(page.getByRole('alert')).toBeVisible()
      await sizes.fill('256')
      await page.getByLabel('Повторы', { exact: true }).fill('1')
      const first = await launch(page)
      await complete(page)
      const attempts = async (id: string) => (await (await host.context.request.get(root + '/studies/' + id + '/runs')).json())[0].attempts
      const [accepted] = await attempts(first)
      expect(accepted.metrics.report.codec).toBe(codec)
      if (codec === 'K02') expect(accepted.files.map((file: { name: string }) => file.name)).toContain('messages.proto')
      if (codec === 'K07') expect(accepted.files.map((file: { name: string }) => file.name)).toContain('binary-v1.json')
      const inspection = codec === 'K05' || codec === 'K06'
      const operations = inspection ? 6 : 4
      if (inspection) {
        const schema = codec === 'K05' ? 'messages.fbs' : 'messages.capnp'
        expect(accepted.files.map((file: { name: string }) => file.name)).toContain(schema)
        await expect(page.getByText('Проверка буфера', { exact: true })).toHaveCount(2)
        await expect(page.getByText('Чтение полей', { exact: true })).toHaveCount(2)
      }
      expect(accepted.metrics.report.operations).toHaveLength(2 * operations)
      expect(accepted.metrics.report).not.toHaveProperty('rtt')
      await expect(page.getByText('Полный разбор', { exact: true })).toHaveCount(2)
      await expect(page.getByText(/RTT/)).toHaveCount(0)
      expect(accepted.selected).toBe(true)
      await checkCodecReport(page, accepted.metrics.report)
      await shot(page, codec + '-report')
      await page.setViewportSize({ width: 360, height: 900 })
      await shot(page, codec + '-report-360')
      await page.getByText(/Первичные данные и отчёты/).press('Enter')
      for (const file of accepted.files) {
        expect(file.name).toMatch(/^(?:(?:cpp|java)\/)?[a-z0-9.-]+$/)
        // Space out explicit key presses so Chrome can start all downloads in this sequence.
        const [download] = await Promise.all([page.waitForEvent('download'),
          page.getByRole('button', { name: 'Скачать ' + file.name, exact: true }).press('Enter', { delay: 250 })])
        const bytes = readFileSync(await download.path())
        if (file.name.endsWith('block-0.jsonl')) expect(bytes.toString().trim().split('\n')).toHaveLength(10 * operations)
        if (file.name === 'report.json') {
          const report = JSON.parse(bytes.toString())
          expect(report).toEqual(accepted.metrics.report)
          await checkCodecReport(page, report)
        }
        if (file.name === 'before.json') expect(JSON.parse(bytes.toString()).network).toBeNull()
        if (evidence) {
          const destination = resolve(evidence, codec, file.name)
          mkdirSync(resolve(destination, '..'), { recursive: true })
          writeFileSync(destination, bytes)
        }
      }
      if (inspection || codec === 'K07') {
        const [download] = await Promise.all([page.waitForEvent('download'),
          page.getByRole('link', { name: 'Скачать архив исследования', exact: true }).press('Enter')])
        const archive = await download.path()
        const verification = JSON.parse(execFileSync('python3', ['../../tools/check_study_archive.py', archive],
          { encoding: 'utf8' }))
        expect(verification.attempts).toBe(1)
        if (evidence) writeFileSync(resolve(evidence, codec + '-study.zip'), readFileSync(archive))
        save(codec + '-archive-verified', verification)
      }
      await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
      await expect(page.getByText('Проверенные условия совпадают')).toBeVisible()
      await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
      await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible()
      const second = new URL(page.url()).searchParams.get('study')!
      expect(second).not.toBe(first)
      await complete(page)
      const [replay] = await attempts(second)
      expect(replay.metrics.inputs_sha256).toBe(accepted.metrics.inputs_sha256)
      expect(replay.metrics.plan_sha256).toBe(accepted.metrics.plan_sha256)
      await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
      await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
      // SSE may coalesce the entire warm-up. Synchronize only this discarded attempt
      // with the coordinator, and submit both actions through the real keyboard UI.
      await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible()
      const cancelledId = new URL(page.url()).searchParams.get('study')!
      expect([first, second]).not.toContain(cancelledId)
      await page.getByRole('button', { name: 'Остановить исследование', exact: true }).press('Enter')
      await expect.poll(async () => {
        const card = await host.context.request.get(root + '/studies/' + cancelledId)
        return (await card.json()).phase
      }, { timeout: 25000, intervals: [100] }).toBe('warming_up')
      await page.getByRole('button', { name: 'Подтвердить остановку' }).press('Enter')
      await expect(page.locator('#study-card').locator('..').getByText('Отменено')).toBeVisible({ timeout: 25000 })
      const [cancelled] = await attempts(cancelledId)
      expect(cancelled.selected).toBe(false)
      const outcome = cancelled.files.find((file: { name: string }) => file.name === 'result.json')
      const result = await (await host.context.request.get(root + '/studies/' + cancelledId + '/artifacts/' + outcome.id)).json()
      expect(result).toMatchObject({ clean: true, status: 'cancelled', last_phase: 'warming_up' })
      expect(cancelled.metrics).toBeFalsy()
      save(codec + '-runs', { requests, first, second, cancelledId, accepted, replay, cancelled, result })
    } finally { await host.close() }
  })
}

if (process.env.KOHMAR_TEST_CODECS) for (const codec of testedCodecs) {
  test(codec + ' measured corpus covers byte boundaries and structured messages', async ({ browser }) => {
    test.setTimeout(265000)
    const host = await fixture(browser, true)
    const api = host.context.request
    try {
      const session = await (await api.get('/api/session')).json()
      const headers = { [session.csrf_header]: session.csrf }
      const stand = await (await api.get(root + '/capabilities')).json()
      const format = stand.codecs.formats.find((row: { id: string }) => row.id === codec)
      expect(format.available).toBe(true)
      for (const corpus of ['bytes', 'empty', 'snapshot', 'alert', 'command', 'command_result', 'policy', 'som']) {
        const data = structuredClone(stand.codecs.example)
        data.variants[0] = { adapter: codec, codec: format.codec, profile: 'materialized-v1' }
        data.repetitions = 1
        data.workload.corpus = corpus
        const sizes = corpus === 'bytes' ? [64, 256, 1024, 4096, 65536] : [corpus === 'empty' ? 0 : 256]
        if (corpus === 'bytes' || corpus === 'alert') {
          data.workload.payload_bytes = [corpus === 'bytes' ? 65537 : 127]
          const invalid = await api.post(root + '/preview', { data, headers })
          expect(invalid.status()).toBe(400)
          const rejection = await invalid.json()
          expect(rejection.field).toContain('payload_bytes')
          save(codec + '-' + corpus + '-rejected', { data, status: invalid.status(), rejection })
        }
        data.workload.payload_bytes = sizes
        const preview = await (await api.post(root + '/preview', { data, headers })).json()
        expect(preview.runs).toBe(sizes.length)
        const draft = await (await api.post(root + '/studies', { data,
          headers: { ...headers, 'Idempotency-Key': crypto.randomUUID() } })).json()
        const url = root + '/studies/' + draft.id
        const start = await api.post(url + '/start', { headers: { ...headers, 'Idempotency-Key': crypto.randomUUID(),
          'If-Match': String(draft.version), 'X-Plan-SHA256': preview.plan_sha256 } })
        expect(start.status()).toBe(200)
        await expect.poll(async () => (await (await api.get(url)).json()).status,
          { timeout: 95000, intervals: [1000] }).toMatch(/^(complete|failed|interrupted)$/)
        const runs = await (await api.get(url + '/runs')).json()
        expect(runs).toHaveLength(sizes.length)
        for (const [index, run] of runs.entries()) {
          const attempt = run.attempts[0]
          expect(attempt.phase, JSON.stringify(attempt)).toBe('complete')
          expect(attempt.metrics.inputs_sha256).toMatch(/^[a-f0-9]{64}$/)
          expect(run.parameters.workload.corpus).toBe(corpus)
          expect(run.parameters.workload.payload_bytes).toEqual([sizes[index]])
          expect(attempt.metrics.report).toMatchObject({ codec, corpus, payload_bytes: sizes[index] })
          const operations = codec === 'K05' || codec === 'K06' ? 12 : 8
          expect(attempt.metrics.report.operations).toHaveLength(operations)
          expect(attempt.selected).toBe(true)
          await saveAttempt(api, url, attempt.files, evidence && resolve(evidence, 'corpus', codec, corpus + '-' + sizes[index]))
        }
      }
    } finally { await host.close() }
  })
}

const binaryPairs: [string, string, string][] = []
if (process.env.KOHMAR_TEST_MSGPACK) binaryPairs.push(['K03', 'messagepack', 'MessagePack'])
if (process.env.KOHMAR_TEST_CBOR) binaryPairs.push(['K04', 'cbor', 'CBOR'])
if (process.env.KOHMAR_TEST_FLATBUFFERS) binaryPairs.push(['K05', 'flatbuffers', 'FlatBuffers'])
if (process.env.KOHMAR_TEST_CAPNP) binaryPairs.push(['K06', 'capnp', 'Cap’n Proto'])
if (process.env.KOHMAR_TEST_BINARY) binaryPairs.push(['K07', 'binary', 'Binary v1'])
if (build) for (const [candidate, format, title] of binaryPairs)
test(title + ' and JSON verify the same input independently', async ({ browser }) => {
  test.setTimeout(180000)
  const host = await fixture(browser, true)
  try {
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const headers = { [session.csrf_header]: session.csrf }
    const { codecs } = await (await api.get(root + '/capabilities')).json()
    const data = structuredClone(codecs.example)
    data.variants = [
      { adapter: 'K01', codec: 'json', profile: 'materialized-v1' },
      { adapter: candidate, codec: format, profile: 'materialized-v1' },
    ]
    data.repetitions = 2
    const preview = await (await api.post(root + '/preview', { data, headers })).json()
    expect(preview).toMatchObject({ available: true, runs: 4 })
    const draft = await (await api.post(root + '/studies', {
      data, headers: { ...headers, 'Idempotency-Key': crypto.randomUUID() },
    })).json()
    const url = root + '/studies/' + draft.id
    const response = await api.post(url + '/start', { headers: {
      ...headers, 'Idempotency-Key': crypto.randomUUID(), 'If-Match': String(draft.version), 'X-Plan-SHA256': preview.plan_sha256,
    } })
    expect(response.ok()).toBe(true)
    const page = await host.context.newPage()
    await page.goto('/?study=' + draft.id)
    await complete(page)
    const runs = await (await api.get(url + '/runs')).json()
    const temporary = mkdtempSync(resolve(tmpdir(), 'kohmar-codec-pair-'))
    try {
      const directories = []
      for (const run of runs) {
        const [attempt] = run.attempts.filter((entry: { selected: boolean }) => entry.selected)
        const directory = resolve(evidence ?? temporary, candidate + '-pair', attempt.id)
        await saveAttempt(api, url, attempt.files, directory)
        directories.push(directory)
      }
      const checked = JSON.parse(execFileSync('python3', [
        '../../tools/check_codecs.py', '--paired', '--candidate', candidate, ...directories,
      ], { encoding: 'utf8' }))
      expect(checked).toHaveLength(16)
      const sizes = checked.filter((row: { K01: { operation: string } }) => row.K01.operation === 'encode')
      for (const row of sizes) {
        expect(row.independent_repeats).toBe(2)
        if (candidate === 'K05' || candidate === 'K06') expect(row[candidate].encoded_bytes).not.toBe(row.K01.encoded_bytes)
        else expect(row[candidate].encoded_bytes).toBeLessThan(row.K01.encoded_bytes)
      }
      save(candidate + '-pair-verified', checked)
    } finally { rmSync(temporary, { recursive: true, force: true }) }
  } finally { await host.close() }
})

if (process.env.KOHMAR_TEST_PROTOBUF) test('paired formats use the same source with separate reports', async ({ browser }) => {
  test.setTimeout(180000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    await open(page)
    await page.getByRole('button', { name: 'Сериализация', exact: true }).press('Enter')
    await page.getByLabel('Формат данных').selectOption('paired', { timeout: 10000 })
    await page.getByLabel('Повторы', { exact: true }).fill('2')
    const id = await launch(page)
    await page.getByRole('button', { name: 'Результаты', exact: true }).press('Enter')
    const first = await openRun(page, 1)
    const last = await openRun(page, 4)
    await expect(first.getByText('Полный разбор', { exact: true })).toHaveCount(2, { timeout: 50000 })
    await expect(last.getByText(/В очереди/)).toBeVisible()
    await shot(page, 'codec-pair-partial')
    await complete(page)
    await openRun(page, 2)
    await openRun(page, 3)
    const url = root + '/studies/' + id
    const api = host.context.request
    const runs = await (await api.get(url + '/runs')).json()
    expect(runs).toHaveLength(4)
    const directories: string[] = []
    for (const repeat of [0, 1]) {
      const pair = runs.filter((run: { repeat_index: number }) => run.repeat_index === repeat)
      expect(pair).toHaveLength(2)
      const [left, right] = pair.map((run: { attempts: { metrics: unknown }[] }) => run.attempts[0].metrics)
      expect([left.report.codec, right.report.codec].sort()).toEqual(['K01', 'K02'])
      expect(left.inputs_sha256).toBe(right.inputs_sha256)
      expect(left.plan_sha256).not.toBe(right.plan_sha256)
      for (const run of pair) {
        const [attempt] = run.attempts
        expect(attempt.selected).toBe(true)
        const directory = resolve(evidence ?? test.info().outputDir, 'paired', attempt.metrics.report.codec + '-' + repeat)
        await saveAttempt(api, url, attempt.files, directory)
        directories.push(directory)
      }
    }
    await expect(page.getByText('Полный разбор', { exact: true })).toHaveCount(8)
    await expect(page.getByText(/Независимых повторов принято 2 из 2/)).toHaveCount(4)
    const output = execFileSync('python3', ['../../tools/check_codecs.py', '--paired', ...directories])
    const comparisons = JSON.parse(output.toString())
    expect(comparisons).toHaveLength(16)
    for (const row of comparisons) {
      expect(row.independent_repeats).toBe(2)
      expect(row.K01.language).toBe(row.K02.language)
      expect(row.K01.operation).toBe(row.K02.operation)
    }
    await shot(page, 'codec-pair')
    save('codec-pair', runs)
  } finally { await host.close() }
})

const transports = process.env.KOHMAR_TEST_GRPC ? ['T01', 'T02', 'T03', 'T04', 'T05'] : process.env.KOHMAR_TEST_PROTOBUF ? ['T01', 'T02', 'T03', 'T04'] : ['T01', 'T03']
if (process.env.KOHMAR_TEST_UDS) transports.push('T06')
if (process.env.KOHMAR_TEST_UDS_JSON) transports.push('T12')
if (process.env.KOHMAR_TEST_GRPC_UDS) transports.push('T13')
if (process.env.KOHMAR_TEST_LONG_POLL) transports.push('T14')
if (process.env.KOHMAR_TEST_SSE_REST) transports.push('T15')
if (process.env.KOHMAR_TEST_TCP) transports.push('T16')
if (process.env.KOHMAR_TEST_GRPC_UNARY) transports.push('T17')
if (process.env.KOHMAR_TEST_ZMQ) transports.push('T18')
if (process.env.KOHMAR_TEST_QUIC) transports.push('T19')
if (process.env.KOHMAR_TEST_RABBIT) transports.push('T20')
if (process.env.KOHMAR_TEST_KAFKA) transports.push('T21')
if (process.env.KOHMAR_TEST_NATS) transports.push('T22')
if (process.env.KOHMAR_TEST_MMAP) transports.push('T07')
if (process.env.KOHMAR_TEST_MQTT) transports.push('T10')
const placements = process.env.KOHMAR_TEST_NODES ? ['same_host', 'two_hosts'] : ['same_host']
const oneHostTransports = ['T06', 'T07', 'T10', 'T12', 'T13', 'T18', 'T19', 'T20', 'T21', 'T22']
for (const adapter of build ? transports : []) for (const placement of oneHostTransports.includes(adapter) ? ['same_host'] : placements) {
  test(adapter + ' transport commands, replay and cancellation ' + placement, async ({ browser }) => {
    test.setTimeout(180000)
    const host = await fixture(browser, true)
    const requests: string[] = []
    try {
      const page = await host.context.newPage()
      page.setDefaultTimeout(10000)
      page.on('request', request => {
        const path = new URL(request.url()).pathname
        if (path.startsWith(root)) requests.push(request.method() + ' ' + path)
      })
      await open(page)
      await expect(page.getByLabel('Повторы', { exact: true })).toBeVisible({ timeout: 40000 })
      await shortPlan(page)
      await page.getByLabel('Адаптер').selectOption(adapter)
      await page.getByLabel('Направление').selectOption('java_to_cpp')
      await page.getByLabel('Размещение').selectOption(placement)
      const profile = adapter === 'T22' ? natsProfile : adapter === 'T21' ? 'kafka-ordered' : adapter === 'T20' ? 'rabbit-durable' : adapter === 'T10' ? 'mqtt-qos1' : adapter === 'T14' ? 'long-poll' : adapter === 'T15' ? 'sse-rest' : adapter === 'T17' ? 'unary-reuse' : oneHostTransports.includes(adapter) && !['T18', 'T19'].includes(adapter) ? 'local' : 'controlled'
      await page.getByLabel('Профиль обмена').selectOption(profile)
      if (oneHostTransports.includes(adapter)) {
        await expect(page.getByLabel('Размещение').locator('option[value="two_hosts"]')).toHaveCount(0)
        const api = host.context.request
        const session = await (await api.get('/api/session')).json()
        const { example } = await (await api.get(root + '/capabilities')).json()
        const response = await api.post(root + '/preview', {
          headers: { [session.csrf_header]: session.csrf },
          data: { ...example, placement: 'two_hosts', variants: [{ adapter, codec: adapter === 'T12' ? 'json' : 'protobuf', profile }] },
        })
        expect(response.status()).toBe(400)
        expect(await response.json()).toMatchObject({ reason: 'invalid', field: 'placement' })
        if (adapter === 'T22') {
          const paired = await api.post(root + '/preview', {
            headers: { [session.csrf_header]: session.csrf },
            data: { ...example, variants: ['nats-core', 'nats-jetstream'].map(profile => ({ adapter, codec: 'protobuf', profile })) },
          })
          expect(paired.ok(), await paired.text()).toBe(true)
          expect(await paired.json()).toMatchObject({ available: true, combinations: 2, plan: { transports: {
            'nats-core': { nats_delivery: 'core' }, 'nats-jetstream': { nats_delivery: 'jetstream' },
          } } })
        }
      }
      await page.getByLabel('Скорость, событий/с').fill('4')
      await page.getByLabel('Прогрев, с', { exact: true }).fill('2')
      const first = await launch(page)
      const attempts = async (id: string) => (await (await host.context.request.get(root + '/studies/' + id + '/runs')).json())[0].attempts
      if (adapter === 'T10') {
        const api = host.context.request
        const url = root + '/studies/' + first
        await expect.poll(async () => (await (await api.get(url)).json()).status,
          { timeout: 95000, intervals: [300, 800] }).toMatch(/^(complete|failed|interrupted)$/)
        const [attempt] = await attempts(first)
        save('T10-first-attempt', attempt)
        if (!attempt.selected) await saveAttempt(api, url, attempt.files, evidence && resolve(evidence, 'T10-failed'))
        expect(attempt.selected, JSON.stringify(attempt)).toBe(true)
      }
      await complete(page)
      const [accepted] = await attempts(first)
      expect(accepted.metrics).toMatchObject({ adapter, direction: 'java_to_cpp', poll_ms: ['T03', 'T04', 'T05', 'T14', 'T15', 'T16', 'T17', ...oneHostTransports].includes(adapter) ? 0 : 100, commands: 8,
        report: { planned: '8', delivered: '8', acknowledged: '8', duplicates: '0' } })
      if (adapter === 'T10') {
        expect(accepted.metrics.broker).toMatchObject({ qos: 1, placement: 'same_host', persisted_bytes: 0 })
        expect(accepted.files.map((file: { name: string }) => file.name)).toContain('broker.json')
        await expect(page.getByText('Квитанция брокера для запроса, медиана, нс')).toBeVisible()
      }
      if (adapter === 'T14') {
        expect(accepted.metrics.long_poll.hold_ms).toBe(750)
        expect(accepted.metrics.long_poll.command_waits).toBeGreaterThan(0)
        await expect(page.getByText('Предел ожидания, мс', { exact: true }).locator('..').locator('dd')).toHaveText('750')
      }
      await expect(page.getByText('Подтверждено', { exact: true }).locator('..').locator('dd')).toHaveText('8')
      if (adapter === 'T17') {
        expect(accepted.metrics).toMatchObject({ protocol: 'grpc', profile: 'unary-reuse', stream_closed: true })
        await expect(page.getByText('gRPC Unary с mTLS · Protobuf · один канал на серию', { exact: true })).toBeVisible()
      }
      if (adapter === 'T20') {
        expect(accepted.metrics.broker).toMatchObject({ version: '4.0.5', persistence: true, delivery_mode: 2 })
        await expect(page.getByText('RabbitMQ · AMQP 0-9-1 · постоянные очереди · Protobuf', { exact: true })).toBeVisible()
      }
      if (adapter === 'T21') {
        expect(accepted.metrics.broker).toMatchObject({ version: '4.2.0', key: 'lab', partitions: 1, replicas: 1, persistence: true })
        await expect(page.getByText('Kafka · один раздел на поток · Protobuf', { exact: true })).toBeVisible()
      }
      if (adapter === 'T22') {
        expect(accepted.metrics.broker).toMatchObject({ version: '2.10.27', persistence: natsProfile === 'nats-jetstream' })
        const label = natsProfile === 'nats-jetstream' ? 'JetStream · Protobuf' : 'NATS Core · Protobuf'
        await expect(page.getByText(label, { exact: true })).toBeVisible()
      }
      if (adapter === 'T19') {
        expect(accepted.metrics).toMatchObject({ protocol: 'quic', security: 'mtls13', stream_closed: true })
        await expect(page.getByText('QUIC · TLS 1.3 с взаимной аутентификацией · Protobuf', { exact: true })).toBeVisible()
      }
      if (adapter === 'T18') {
        expect(accepted.metrics).toMatchObject({ protocol: 'zmq', security: 'curve', stream_closed: true })
        await expect(page.getByText('ZeroMQ ROUTER/DEALER · CURVE · Protobuf', { exact: true })).toBeVisible()
      }
      if (adapter === 'T16') {
        expect(accepted.metrics).toMatchObject({ protocol: 'tcp', security: 'mtls', stream_closed: true })
        await expect(page.getByText('TCP с mTLS · Protobuf · 4 байта длины', { exact: true })).toBeVisible()
      }
      if (adapter === 'T15') {
        expect(accepted.metrics.sse).toMatchObject({ observed: 8, published: 8, unique: 8, repeats: 0, sessions: 1, results: 8 })
        expect(accepted.metrics.http_requests).toBe(8)
        await expect(page.getByText('Прочитано уведомлений SSE', { exact: true }).locator('..').locator('dd')).toHaveText('8')
      }
      if (oneHostTransports.includes(adapter) || ['T14', 'T15', 'T16', 'T17'].includes(adapter)) {
        await page.setViewportSize({ width: 1280, height: 900 })
        await shot(page, adapter + '-' + placement + '-1280')
      }
      await page.setViewportSize({ width: 360, height: 900 })
      await shot(page, adapter + '-' + placement)
      await page.getByText(/Первичные данные и отчёты/).press('Enter')
      for (const file of accepted.files) {
        expect(file.name).toMatch(/^(?:(?:cpp|java)\/)?[a-z0-9.-]+$/)
        const [download] = await Promise.all([page.waitForEvent('download'),
          page.getByRole('button', { name: 'Скачать ' + file.name, exact: true }).press('Enter', { delay: 250 })])
        const bytes = readFileSync(await download.path())
        if (file.name === 'report.json') expect(JSON.parse(bytes.toString())).toEqual(accepted.metrics.report)
        if (evidence) {
          const destination = resolve(evidence, adapter + '-' + placement, file.name)
          mkdirSync(resolve(destination, '..'), { recursive: true })
          writeFileSync(destination, bytes)
        }
      }
      if (['T12', 'T13', 'T14', 'T15', 'T16', 'T17', 'T18', 'T19', 'T20', 'T21', 'T22'].includes(adapter)) {
        const [download] = await Promise.all([page.waitForEvent('download'),
          page.getByRole('link', { name: 'Скачать архив исследования', exact: true }).press('Enter')])
        const archive = await download.path()
        const verified = JSON.parse(execFileSync('python3', ['../../tools/check_study_archive.py', archive], { encoding: 'utf8' }))
        expect(verified.attempts).toBe(1)
        if (evidence) writeFileSync(resolve(evidence, adapter + '-study.zip'), readFileSync(archive))
        save(adapter + '-archive-verified', verified)
      }
      async function replay() {
        await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
        await expect(page.getByText('Проверенные условия совпадают')).toBeVisible({ timeout: 25000 })
        await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
        await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible()
        return new URL(page.url()).searchParams.get('study')!
      }
      const second = await replay()
      expect(second).not.toBe(first)
      await complete(page)
      const [repeated] = await attempts(second)
      expect(repeated.metrics.inputs_sha256).toBe(accepted.metrics.inputs_sha256)
      expect(repeated.metrics.plan_sha256).toBe(accepted.metrics.plan_sha256)
      const cancelledId = await replay()
      expect([first, second]).not.toContain(cancelledId)
      await page.getByRole('button', { name: 'Остановить исследование', exact: true }).press('Enter')
      await expect.poll(async () => (await (await host.context.request.get(root + '/studies/' + cancelledId)).json()).phase,
        { timeout: 25000, intervals: [100] }).toBe('warming_up')
      const [active] = await attempts(cancelledId)
      const staging = resolve(host.dir, 'data/interaction/staging', active.id)
      writeFileSync(resolve(staging, 'disconnect'), '', { flag: 'wx' })
      await expect.poll(() => existsSync(resolve(staging, 'disconnected')), { timeout: 3500 }).toBe(true)
      expect((await host.context.request.get(root + '/studies/' + cancelledId)).ok()).toBe(true)
      await page.getByRole('button', { name: 'Подтвердить остановку' }).press('Enter')
      await expect(page.locator('#study-card').locator('..').getByText('Отменено')).toBeVisible({ timeout: 25000 })
      const [cancelled] = await attempts(cancelledId)
      const outcome = cancelled.files.find((file: { name: string }) => file.name === 'result.json')
      const result = await (await host.context.request.get(root + '/studies/' + cancelledId + '/artifacts/' + outcome.id)).json()
      expect(result).toMatchObject({ clean: true, status: 'cancelled' })
      save(adapter + '-' + placement, { requests, first, second, cancelledId, accepted, repeated, cancelled, result })
    } finally { await host.close() }
  })
}

if (build)
for (const [protocol, selection] of [...(process.env.KOHMAR_TEST_PROTOBUF ? [['HTTPS', 'T01+T02'], ['WSS', 'T03+T04']] : []),
  ...(process.env.KOHMAR_TEST_UDS_JSON && process.env.KOHMAR_TEST_UDS ? [['UDS', 'T06+T12']] : []),
  ...(process.env.KOHMAR_TEST_GRPC_UDS && process.env.KOHMAR_TEST_GRPC ? [['gRPC', 'T05+T13']] : []),
  ...(process.env.KOHMAR_TEST_LONG_POLL ? [['Long polling', 'T01+T14']] : []),
  ...(process.env.KOHMAR_TEST_SSE_REST ? [['SSE', 'T14+T15']] : []),
  ...(process.env.KOHMAR_TEST_TCP && process.env.KOHMAR_TEST_PROTOBUF ? [['TCP', 'T04+T16']] : []),
  ...(process.env.KOHMAR_TEST_GRPC_UNARY && process.env.KOHMAR_TEST_GRPC ? [['Unary RPC', 'T05+T17']] : []),
]) test(protocol + (protocol === 'gRPC' ? ' path' : protocol === 'Long polling' ? ' request' : ' format') + ' pair shares inputs and handler boundary', async ({ browser }) => {
  test.setTimeout(180000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    page.setDefaultTimeout(12000)
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Адаптер').selectOption(selection)
    await page.getByLabel('Повторы', { exact: true }).fill('2')
    let first: string
    if (protocol === 'UDS') {
      await page.getByRole('button', { name: 'Проверить план' }).press('Enter')
      const preview = page.getByRole('region', { name: 'Предварительный план' })
      await expect(preview.getByText('Два процесса на одном хосте', { exact: false })).toBeVisible()
      for (const [adapter, codec] of [['T06', 'protobuf'], ['T12', 'json']])
        await expect(preview.getByText(new RegExp(`${adapter} / ${codec} / local · UDS.*префикс 4 байта`))).toBeVisible()
      await preview.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
      await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible()
      first = new URL(page.url()).searchParams.get('study')!
    } else first = await launch(page)
    await complete(page)
    const runs = await (await host.context.request.get(root + '/studies/' + first + '/runs')).json()
    expect(runs).toHaveLength(4)
    for (const repeat of [0, 1]) {
      const pair = runs.filter((run: { repeat_index: number }) => run.repeat_index === repeat)
      expect(pair).toHaveLength(2)
      const [a, b] = pair.map((run: { attempts: { metrics: unknown }[] }) => run.attempts[0].metrics)
      expect([a.adapter, b.adapter].sort()).toEqual(selection.split('+'))
      expect(a.inputs_sha256).toBe(b.inputs_sha256)
      expect(a.poll_ms).toBe(b.poll_ms)
      for (const metrics of [a, b]) {
        expect(metrics.ack).toBe('handler')
        expect(metrics.report.acknowledged).toBe('20')
        if (protocol === 'gRPC') expect(metrics.protocol).toBe('grpc')
      }
    }
    await shot(page, protocol.toLowerCase() + '-pair')
    save(protocol.toLowerCase() + '-pair', runs)
  } finally { await host.close() }
})

if (build && process.env.KOHMAR_TEST_GRPC) test('all five transports share logical inputs and application delivery', async ({ browser }) => {
  test.setTimeout(240000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    page.setDefaultTimeout(20000)
    await open(page)
    await shortPlan(page)
    await page.getByLabel('Адаптер').selectOption('T01+T02+T03+T04+T05')
    await page.getByLabel('Прогрев, с', { exact: true }).fill('2')
    const id = await launch(page)
    const api = host.context.request
    const url = root + '/studies/' + id
    await expect.poll(async () => (await (await api.get(url)).json()).status,
      { timeout: 175000, intervals: [1000] }).toMatch(/^(complete|failed|interrupted)$/)
    const runs = await (await api.get(url + '/runs')).json()
    save('all-transports', runs)
    expect(runs).toHaveLength(5)
    const selected = []
    for (const run of runs) {
      const accepted = run.attempts.filter((a: { selected: boolean }) => a.selected)
      expect(accepted, JSON.stringify(run.attempts)).toHaveLength(1)
      const attempt = accepted[0]
      expect(attempt.metrics.report).toMatchObject({ planned: '20', delivered: '20', acknowledged: '20', duplicates: '0' })
      expect(attempt.metrics.ack).toBe('handler')
      selected.push(attempt.metrics)
      await saveAttempt(api, url, attempt.files, evidence && resolve(evidence, 'matrix', attempt.metrics.adapter))
    }
    expect(selected.map(m => m.adapter).sort()).toEqual(['T01', 'T02', 'T03', 'T04', 'T05'])
    expect(new Set(selected.map(m => m.inputs_sha256)).size).toBe(1)
    await shot(page, 'all-transports')
  } finally { await host.close() }
})

if (build && process.env.KOHMAR_TEST_GRPC) test('transport start rechecks executable availability after preview', async ({ browser }) => {
  test.setTimeout(240000)
  const host = await fixture(browser, true, true)
  try {
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const headers = { [session.csrf_header]: session.csrf }
    const { example, variants } = await (await api.get(root + '/capabilities')).json()
    const results = []
    const adapters = [...transports, ...(process.env.KOHMAR_TEST_NATIVE ? ['T08'] : []),
      ...(process.env.KOHMAR_TEST_FFM ? ['T09'] : [])]
    for (const adapter of adapters) {
      const item = variants.find((v: { adapter: string }) => v.adapter === adapter)
      expect(item.available).toBe(true)
      const profile = item.profiles.includes('controlled') ? 'controlled' : item.profiles[0]
      const data = { ...example, variants: [{ adapter, codec: item.codec, profile }] }
      if (item.codec === 'bytes') {
        data.placement = 'in_process'
        data.workload = { ...data.workload, direction: 'java_native', corpus: 'bytes' }
      }
      const preview = await (await api.post(root + '/preview', { data, headers })).json()
      expect(preview.available).toBe(true)
      const draft = await (await api.post(root + '/studies', { data,
        headers: { ...headers, 'Idempotency-Key': crypto.randomUUID() } })).json()
      const dependencies: Record<string, string> = {
        T05: 'benchmark_agent_grpc', T13: 'benchmark_agent_grpc', T07: 'libbenchmark_ipc_ring.so', T10: 'mqtt-broker',
        T08: 'libbenchmark_native.so', T09: 'libbenchmark_native.so',
      }
      const name = dependencies[adapter] ?? (item.codec === 'protobuf' ? 'benchmark_agent_pb' : 'benchmark_agent')
      const file = resolve(host.dir, 'agents', name)
      renameSync(file, file + '.disabled')
      try {
        const response = await api.post(root + '/studies/' + draft.id + '/start', { headers: {
          ...headers, 'Idempotency-Key': crypto.randomUUID(), 'If-Match': String(draft.version), 'X-Plan-SHA256': preview.plan_sha256,
        } })
        const rejection = await response.json()
        expect(rejection).toMatchObject({ reason: 'unavailable', field: 'stand_profile' })
        expect(response.status()).toBe(503)
        const study = await (await api.get(root + '/studies/' + draft.id)).json()
        expect(study.status).toBe('draft')
        results.push({ adapter, id: draft.id, status: response.status(), reason: rejection.reason, plan: preview.plan_sha256 })
        if (adapter === 'T05') {
          const page = await host.context.newPage()
          await open(page)
          const choices = page.getByLabel('Адаптер')
          await expect(choices.locator('option[value="T05"]')).toHaveJSProperty('disabled', true, { timeout: 40000 })
          if (process.env.KOHMAR_TEST_GRPC_UDS)
            await expect(choices.locator('option[value="T13"]')).toHaveJSProperty('disabled', true)
          await expect(choices.locator('option[value="T04"]')).toHaveJSProperty('disabled', false)
          await shot(page, 'missing-grpc')
        }
      } finally { renameSync(file + '.disabled', file) }
    }
    save('missing-executables', results)
  } finally { await host.close() }
})

for (const adapter of build ? [
  ...(process.env.KOHMAR_TEST_NATIVE ? ['T08'] : []), ...(process.env.KOHMAR_TEST_FFM ? ['T09'] : []),
  ...(process.env.KOHMAR_TEST_JNA ? ['T11'] : []),
] : []) test(adapter + ' uses only the agent JVM and publishes call metrics', async ({ browser }) => {
  test.setTimeout(220000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    page.setDefaultTimeout(25000)
    await open(page)
    await expect(page.getByLabel('Повторы', { exact: true })).toBeVisible({ timeout: 40000 })
    await shortPlan(page)
    await page.getByLabel('Адаптер').selectOption(adapter)
    await expect(page.getByLabel('Размещение')).toHaveValue('in_process')
    await expect(page.getByLabel('Размещение').locator('option')).toHaveCount(1)
    await page.getByLabel('Прогрев, с', { exact: true }).fill(adapter === 'T11' ? '8' : '3')
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const { example, variants } = await (await api.get(root + '/capabilities')).json()
    expect(variants.find((variant: { adapter: string }) => variant.adapter === adapter)).toMatchObject({
      client: 'java', callee: 'cpp', ack: 'local', level: 'native', nodes: false,
    })
    const rejected = await api.post(root + '/preview', {
      headers: { [session.csrf_header]: session.csrf },
      data: { ...example, placement: 'two_hosts', variants: [{ adapter, codec: 'bytes', profile: 'local' }] },
    })
    expect(rejected.status()).toBe(400)
    expect(await rejected.json()).toMatchObject({ field: 'placement' })
    const first = await launch(page)
    await complete(page)
    const url = root + '/studies/' + first
    const runs = await (await api.get(url + '/runs')).json()
    const [accepted] = runs[0].attempts
    expect(accepted.metrics).toMatchObject({ level: 'native', ack: 'local', report: { acknowledged: '20', ackLevel: 'local' } })
    await expect(page.getByText('Медиана RTT, нс')).toHaveCount(0)
    await expect(page.getByText('Медиана вызова, нс')).toHaveCount(4)
    await page.setViewportSize({ width: 1280, height: 900 })
    await shot(page, adapter + '-1280')
    await page.setViewportSize({ width: 360, height: 900 })
    await shot(page, adapter + '-360')
    await saveAttempt(api, url, accepted.files, evidence && resolve(evidence, adapter))
    if (adapter === 'T11') {
      const [download] = await Promise.all([page.waitForEvent('download'),
        page.getByRole('link', { name: 'Скачать архив исследования', exact: true }).press('Enter')])
      const archive = await download.path()
      const verified = JSON.parse(execFileSync('python3', ['../../tools/check_study_archive.py', archive], { encoding: 'utf8' }))
      expect(verified.attempts).toBe(1)
      if (evidence) writeFileSync(resolve(evidence, 'T11-study.zip'), readFileSync(archive))
      save('T11-archive-verified', verified)
    }
    await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
    await expect(page.getByText('Проверенные условия совпадают')).toBeVisible({ timeout: 20000 })
    await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
    await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible({ timeout: 25000 })
    await complete(page)
    const repeatedId = new URL(page.url()).searchParams.get('study')
    const [repeated] = await (await api.get(root + '/studies/' + repeatedId + '/runs')).json()
    expect(repeatedId).not.toBe(first)
    expect(repeated.attempts[0].metrics.inputs_sha256).toBe(accepted.metrics.inputs_sha256)
    await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
    await expect(page.getByText('Проверенные условия совпадают')).toBeVisible({ timeout: 20000 })
    await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
    await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible({ timeout: 25000 })
    await page.getByRole('button', { name: 'Остановить исследование', exact: true }).press('Enter')
    await expect(page.getByRole('button', { name: 'Продолжить выполнение' })).toBeFocused()
    const cancelling = root + '/studies/' + new URL(page.url()).searchParams.get('study')
    if (adapter === 'T11')
      await expect.poll(async () => (await (await api.get(cancelling)).json()).phase,
        { timeout: 35000, intervals: [100] }).toBe('warming_up')
    await page.getByRole('button', { name: 'Подтвердить остановку' }).press('Enter')
    await expect(page.locator('#study-card').locator('..').getByText('Отменено')).toBeVisible({ timeout: 25000 })
    if (adapter === 'T11') {
      const [attempt] = (await (await api.get(cancelling + '/runs')).json())[0].attempts
      const outcome = attempt.files.find((file: { name: string }) => file.name === 'result.json')
      const result = await (await api.get(cancelling + '/artifacts/' + outcome.id)).json()
      expect(result).toMatchObject({ status: 'cancelled', clean: true })
      save('T11-cancelled', result)
    }
  } finally { await host.close() }
})

if (build && process.env.KOHMAR_TEST_JNA) test('T11 rejects transport workload scenarios before starting', async ({ browser }) => {
  test.setTimeout(120000)
  const host = await fixture(browser, true)
  try {
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const headers = { [session.csrf_header]: session.csrf }
    const cases = JSON.parse(readFileSync('../../contracts/benchmark/v1/cases.json', 'utf8'))
    const results = []
    for (let number = 1; number <= 10; number++) {
      const id = 'S' + String(number).padStart(2, '0')
      const control = cases.find((entry: { kind: string, value?: { scenario?: { id: string } }, error?: string }) =>
        entry.kind === 'request' && !entry.error && entry.value?.scenario?.id === id)
      expect(control, id).toBeDefined()
      const response = await api.post(root + '/preview', { headers, data: {
        ...control.value, placement: 'in_process', variants: [{ adapter: 'T11', codec: 'bytes', profile: 'local' }],
      } })
      expect(response.status(), id).toBe(400)
      const rejection = await response.json()
      expect(rejection.reason).toBe('invalid')
      results.push({ scenario: id, status: response.status(), rejection })
    }
    save('T11-scenario-rejections', results)
  } finally { await host.close() }
})

if (build && process.env.KOHMAR_TEST_JNA_DISABLED) test('T11 remains unavailable when the agent has no JNA runtime', async ({ browser }) => {
  test.setTimeout(120000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    await open(page)
    const adapters = page.getByLabel('Адаптер')
    await expect(adapters.locator('option[value="T11"]')).toHaveJSProperty('disabled', true, { timeout: 60000 })
    await expect(adapters.locator('option[value="T08"]')).toHaveJSProperty('disabled', false)
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const { example } = await (await api.get(root + '/capabilities')).json()
    const headers = { [session.csrf_header]: session.csrf }
    const data = { ...example, placement: 'in_process', variants: [{ adapter: 'T11', codec: 'bytes', profile: 'local' }],
      workload: { ...example.workload, direction: 'java_native', corpus: 'bytes' } }
    const preview = await (await api.post(root + '/preview', { headers, data })).json()
    expect(preview.available).toBe(false)
    const draft = await (await api.post(root + '/studies', { data, headers: { ...headers, 'Idempotency-Key': crypto.randomUUID() } })).json()
    const start = await api.post(root + '/studies/' + draft.id + '/start', { headers: {
      ...headers, 'If-Match': String(draft.version), 'X-Plan-SHA256': preview.plan_sha256, 'Idempotency-Key': crypto.randomUUID(),
    } })
    expect(start.status()).toBe(503)
    const rejection = await start.json()
    expect(rejection).toMatchObject({ reason: 'unavailable', field: 'stand_profile' })
    save('T11-dependency-disabled', { status: start.status(), rejection })
  } finally { await host.close() }
})

const localGroups = [
  ...(process.env.KOHMAR_TEST_UDS && process.env.KOHMAR_TEST_MMAP && process.env.KOHMAR_TEST_NATIVE && process.env.KOHMAR_TEST_FFM
    ? [['T04+T06+T07', 'same_host', 'handler'], ['T08+T09', 'in_process', 'local']] : []),
  ...(process.env.KOHMAR_TEST_JNA ? [['T08+T09+T11', 'in_process', 'local']] : []),
]

for (const [adapter, dependency, profile] of [
  ...(build && process.env.KOHMAR_TEST_TCP_DISABLED ? [['T16', 'Protobuf', 'controlled']] : []),
  ...(build && process.env.KOHMAR_TEST_GRPC_UNARY_DISABLED ? [['T17', 'gRPC', 'unary-reuse']] : []),
  ...(build && process.env.KOHMAR_TEST_ZMQ_DISABLED ? [['T18', 'ZeroMQ', 'controlled']] : []),
  ...(build && process.env.KOHMAR_TEST_QUIC_DISABLED ? [['T19', 'QUIC', 'controlled']] : []),
  ...(build && process.env.KOHMAR_TEST_RABBIT_DISABLED ? [['T20', 'RabbitMQ', 'rabbit-durable']] : []),
  ...(build && process.env.KOHMAR_TEST_KAFKA_DISABLED ? [['T21', 'Kafka', 'kafka-ordered']] : []),
  ...(build && process.env.KOHMAR_TEST_NATS_DISABLED ? [['T22', 'NATS', natsProfile]] : []),
]) test(adapter + ' remains unavailable without the ' + dependency + ' agent', async ({ browser }) => {
  test.setTimeout(120000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    await open(page)
    const adapters = page.getByLabel('Адаптер')
    await expect(adapters.locator(`option[value="${adapter}"]`)).toHaveJSProperty('disabled', true, { timeout: 60000 })
    await expect(adapters.locator('option[value="T01"]')).toHaveJSProperty('disabled', false)
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const { example } = await (await api.get(root + '/capabilities')).json()
    const headers = { [session.csrf_header]: session.csrf }
    const data = { ...example, variants: [{ adapter, codec: 'protobuf', profile }] }
    const preview = await (await api.post(root + '/preview', { headers, data })).json()
    expect(preview.available).toBe(false)
    const draft = await (await api.post(root + '/studies', { data, headers: { ...headers, 'Idempotency-Key': crypto.randomUUID() } })).json()
    const start = await api.post(root + '/studies/' + draft.id + '/start', { headers: {
      ...headers, 'If-Match': String(draft.version), 'X-Plan-SHA256': preview.plan_sha256, 'Idempotency-Key': crypto.randomUUID(),
    } })
    expect(start.status()).toBe(503)
    const rejection = await start.json()
    expect(rejection).toMatchObject({ reason: 'unavailable', field: 'stand_profile' })
    save(adapter + '-dependency-disabled', { status: start.status(), rejection })
  } finally { await host.close() }
})

if (build && localGroups.length)
test('local comparisons keep handler delivery and native calls separate', async ({ browser }) => {
  test.setTimeout(240000)
  const host = await fixture(browser, true)
  try {
    const page = await host.context.newPage()
    page.setDefaultTimeout(25000)
    const api = host.context.request
    const session = await (await api.get('/api/session')).json()
    const { example } = await (await api.get(root + '/capabilities')).json()
    const rejected = await api.post(root + '/preview', {
      headers: { [session.csrf_header]: session.csrf },
      data: { ...example, variants: [
        { adapter: 'T04', codec: 'protobuf', profile: 'controlled' },
        { adapter: 'T08', codec: 'bytes', profile: 'local' },
      ] },
    })
    expect(rejected.status()).toBe(400)
    const reason = await rejected.json()
    expect(reason).toMatchObject({ field: 'placement' })

    for (const [selection, placement, boundary] of localGroups) {
      await open(page)
      await shortPlan(page)
      await page.getByLabel('Прогрев, с', { exact: true }).fill('3')
      await page.getByLabel('Адаптер').selectOption(selection)
      await expect(page.getByLabel('Размещение')).toHaveValue(placement)
      await expect(page.getByLabel('Размещение').locator('option')).toHaveCount(1)
      const id = await launch(page)
      await complete(page)
      const runs: { attempts: { selected: boolean, metrics: {
        adapter: string, inputs_sha256: string
      } }[] }[] = await (await api.get(root + '/studies/' + id + '/runs')).json()
      const results = runs.map(run => run.attempts.find(attempt => attempt.selected)?.metrics)
      expect(results.map(result => result?.adapter).sort()).toEqual(selection.split('+'))
      expect(new Set(results.map(result => result?.inputs_sha256)).size).toBe(1)
      for (const result of results) expect(result).toMatchObject({ ack: boundary, report: { acknowledged: '20' } })
      await expect(page.getByText('Медиана RTT, нс')).toHaveCount(boundary === 'handler' ? 3 : 0)
      await expect(page.getByText('Медиана вызова, нс')).toHaveCount(boundary === 'local' ? 4 * results.length : 0)
      const name = selection.includes('T11') ? 'comparison-jna' : 'comparison-' + boundary
      await shot(page, name)
      save(name, { reason, runs })
    }
  } finally { await host.close() }
})

function runtime(pid?: number) {
  if (pid === undefined) return null
  try {
    const base = '/proc/' + pid
    const status = readFileSync(base + '/status', 'utf8')
    const files = readdirSync(base + '/fd')
    const sockets = files.filter(entry => {
      try { return readlinkSync(base + '/fd/' + entry).startsWith('socket:[') } catch { return false }
    })
    return { descriptors: files.length, sockets: sockets.length, threads: Number(status.match(/^Threads:\s*(\d+)/m)?.[1]),
      rss_bytes: Number(status.match(/^VmRSS:\s*(\d+)/m)?.[1]) * 1024 }
  } catch { return null }
}

const adsDaemon = process.env.KOHMAR_TEST_NATIVE_ADSD
if (build && adsDaemon && process.env.KOHMAR_TEST_NATIVE_ISOLATION)
test('native fixture crashes preserve the web service, other studies and adsd', async ({ browser }) => {
  test.setTimeout(360000)
  const host = await fixture(browser, true, false, true)
  const events: unknown[] = []
  const daemonLog = resolve(host.dir, 'adsd.log')
  const fd = openSync(daemonLog, 'w')
  const daemon = spawn(adsDaemon, ['--device-config', resolve(host.dir, 'device.json')], {
    cwd: host.dir, stdio: ['ignore', fd, fd], env: {
      ...process.env, XDG_DATA_HOME: resolve(host.dir, 'adsd-data'), DISPLAY: '', WAYLAND_DISPLAY: '',
    },
  })
  closeSync(fd)
  try {
    const api = host.context.request
    await expect.poll(() => readFileSync(daemonLog, 'utf8'), { timeout: 20000 }).toContain('adsd started')
    await expect.poll(async () => {
      const response = await api.get('/api/devices/lab')
      return response.ok() && (await response.json()).online
    }, { timeout: 45000 }).toBe(true)
    const page = await host.context.newPage()
    page.setDefaultTimeout(25000)
    await open(page)
    await expect(page.getByLabel('Повторы', { exact: true })).toBeVisible({ timeout: 40000 })
    await shortPlan(page)
    await page.getByLabel('Адаптер').selectOption('T08')
    await page.getByLabel('Прогрев, с', { exact: true }).fill('10')
    const acceptedId = await launch(page)
    await complete(page)
    const baseline = await (await api.get(root + '/studies/' + acceptedId)).json()
    const baselineRuns = await (await api.get(root + '/studies/' + acceptedId + '/runs')).json()
    const accepted = baselineRuns[0].attempts.find((item: { selected: boolean }) => item.selected)
    expect(accepted).toBeDefined()
    for (const adapter of ['T08', 'T09']) {
      await page.getByRole('button', { name: 'Воспроизвести', exact: true }).press('Enter')
      await expect(page.getByText('Проверенные условия совпадают')).toBeVisible({ timeout: 20000 })
      await page.getByRole('button', { name: 'Запустить исследование' }).press('Enter')
      await expect(page.getByRole('heading', { name: 'Исследование', exact: true })).toBeVisible({ timeout: 30000 })
      const active = new URL(page.url()).searchParams.get('study')
      await expect.poll(async () => (await (await api.get(root + '/studies/' + active)).json()).phase,
        { timeout: 25000, intervals: [150] }).toBe('warming_up')
      events.push({ adapter, action: 'before', at: Date.now(), web: host.pid(), adsd: daemon.pid, accepted: acceptedId,
        active, plan_sha256: baseline.plan_sha256, inputs_sha256: accepted.metrics.inputs_sha256,
        resources: { web: runtime(host.pid()), adsd: runtime(daemon.pid) } })
      const fixtureArgs = ['../../tests/test_native_calls.py', '--adapter', adapter, '--cpp', resolve(build, 'benchmark_agent'),
        '--jar', resolve('../server/build/libs/benchmark-agent.jar')]
      if (evidence) fixtureArgs.push('--evidence', resolve(evidence, adapter))
      fixtureArgs.push('NativeCalls.test_wrong_version_and_crash_release_the_agent_then_next_attempt_passes')
      const cpus = execFileSync('python3', ['-c',
        'import os; print(",".join(map(str, sorted(os.sched_getaffinity(0))[-2:])))'], { encoding: 'utf8' }).trim()
      const probe = spawn('taskset', ['-c', cpus, 'python3', ...fixtureArgs], { stdio: ['ignore', 'ignore', 'pipe'] })
      let output = ''
      probe.stderr?.on('data', bytes => { output += String(bytes) })
      const ended = new Promise<number | null>((resolve, reject) => {
        probe.once('error', reject)
        probe.once('exit', resolve)
      })
      try {
        while (probe.exitCode === null && probe.signalCode === null) {
          const [session, saved, device, current] = await Promise.all([
            api.get('/api/session'), api.get(root + '/studies/' + acceptedId),
            api.get('/api/devices/lab'), api.get(root + '/studies/' + active),
          ])
          expect(session.ok() && saved.ok() && device.ok() && current.ok()).toBe(true)
          const other = await current.json()
          expect(await saved.json()).toMatchObject({ status: 'complete', plan_sha256: baseline.plan_sha256 })
          expect((await device.json()).online).toBe(true)
          expect(daemon.exitCode).toBeNull()
          events.push({ adapter, action: 'observed', at: Date.now(), adsd: daemon.pid, web: host.pid(), phase: other.phase,
            resources: { web: runtime(host.pid()), adsd: runtime(daemon.pid) } })
          await new Promise(resolve => setTimeout(resolve, 150))
        }
        expect(await ended, output).toBe(0)
      } finally {
        if (probe.exitCode === null && probe.signalCode === null) {
          probe.kill()
          await ended
        }
      }
      await complete(page)
      events.push({ adapter, action: 'after', at: Date.now(), web: host.pid(), adsd: daemon.pid,
        resources: { web: runtime(host.pid()), adsd: runtime(daemon.pid) } })
    }
  } finally {
    try {
      if (daemon.exitCode === null && daemon.signalCode === null) {
        await new Promise<void>(resolve => { daemon.once('exit', () => resolve()); daemon.kill() })
      }
      events.push({ action: 'cleanup', adsd_exit: daemon.exitCode })
      save('native-isolation', events)
    } finally { await host.close() }
  }
})
