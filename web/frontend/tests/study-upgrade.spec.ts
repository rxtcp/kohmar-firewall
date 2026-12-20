import { expect, test } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'

test('interaction migration retains legacy reports and completed attempts across restarts', async ({ playwright }) => {
  test.setTimeout(300000)
  const dir = mkdtempSync(resolve(tmpdir(), 'kohmar-study-'))
  const id = randomUUID()
  const legacy = resolve(dir, 'data/experiments/fixture', id)
  const report = resolve(legacy, 'files/legacy.json')
  mkdirSync(resolve(legacy, 'files'), { recursive: true })
  writeFileSync(report, '{"retained":true}')
  writeFileSync(resolve(legacy, 'job.json'), JSON.stringify({
    id, status: 'complete', created_at: '2026-03-04T11:00:00Z', options: { mode: 'import' }, inputs: [],
  }))
  const api = await playwright.request.newContext({ baseURL: 'https://127.0.0.1:9444',
    ignoreHTTPSErrors: true, extraHTTPHeaders: { Connection: 'close' } })
  let server: ChildProcess | undefined
  let headers: Record<string, string> = {}
  const old = '/api/experiments/' + id
  const root = '/api/experiments/interaction'
  async function stop() {
    if (!server || server.exitCode !== null || server.signalCode !== null) return
    const process = server
    await new Promise<void>(done => {
      process.once('exit', () => done())
      process.kill()
    })
  }
  async function start(jar?: string) {
    await stop()
    const fd = openSync(resolve(dir, 'server.log'), 'a')
    try {
      server = spawn('python3', ['../tests/serve_fixture.py'], {
        env: { ...process.env, KOHMAR_WEB_FIXTURE_DIR: dir, KOHMAR_WEB_FIXTURE_PORT: '9444',
          KOHMAR_FIXTURE_SERVER: jar, KOHMAR_INTERACTION_ROOT: resolve('../..'),
          KOHMAR_INTERACTION_USERS: 'fixture', KOHMAR_INTERACTION_BUILD: process.env.KOHMAR_TEST_INTERACTION_BUILD },
        stdio: ['ignore', fd, fd],
      })
    } finally { closeSync(fd) }
    await expect.poll(async () => (await api.get('/api/session', { timeout: 1500 }).catch(() => undefined))?.status(),
      { timeout: 65000, intervals: [300, 800, 1200] }).toBe(200)
    const session = await (await api.get('/api/session')).json()
    headers = { [session.csrf_header]: session.csrf }
    expect(await (await api.get(old + '/report?path=legacy.json')).json()).toEqual({ retained: true })
    expect(readFileSync(report, 'utf8')).toBe('{"retained":true}')
  }
  try {
    await start(process.env.KOHMAR_TEST_PREVIOUS_SERVER)
    if (process.env.KOHMAR_TEST_PREVIOUS_SERVER)
      expect((await api.get(root + '/capabilities')).status()).toBe(404)
    await stop()
    renameSync(resolve(legacy, 'job.json'), resolve(legacy, 'job.json.backup'))
    await start(process.env.KOHMAR_TEST_SINGLE_SERVER)
    const stand = await (await api.get(root + '/capabilities')).json()
    let card = ''
    if (process.env.KOHMAR_TEST_INTERACTION_BUILD) {
      expect(stand.available).toBe(true)
      if (process.env.KOHMAR_TEST_SINGLE_SERVER)
        expect(stand.actions).not.toContain('resume')
      const data = stand.example
      const plan = await (await api.post(root + '/preview', { data, headers })).json()
      expect(plan.runs).toBe(2)
      const draft = await (await api.post(root + '/studies', { data,
        headers: { ...headers, 'Idempotency-Key': randomUUID() } })).json()
      card = root + '/studies/' + draft.id
      expect((await api.post(card + '/start', { headers: { ...headers,
        'If-Match': String(draft.version), 'X-Plan-SHA256': plan.plan_sha256, 'Idempotency-Key': randomUUID(),
      } })).status()).toBe(200)
      await expect.poll(async () => (await (await api.get(card)).json()).status,
        { timeout: 95000, intervals: [500, 1000] }).toBe('complete')
      expect((await (await api.get(card)).json()).summary).toEqual({ runs: 2, accepted: 2, acknowledged: '200' })
    }
    await start()
    if (card) {
      const completed = await (await api.get(card)).json()
      expect(completed.status).toBe('complete')
      expect(completed.total).toBe(2)
      if (process.env.KOHMAR_TEST_SINGLE_SERVER) expect(completed.proof).toBeNull()
      const runs = await (await api.get(card + '/runs')).json()
      expect(runs).toHaveLength(2)
      for (const run of runs) {
        expect(run.parameters.workload.payload_bytes).toEqual([256])
        expect(run.attempts).toHaveLength(1)
        const accepted = run.attempts[0]
        expect(accepted.metrics.report.acknowledged).toBe('100')
        const file = accepted.files.find((row: { name: string }) => row.name === 'cpp/block-0.jsonl')
        const rows = await (await api.get(card + '/artifacts/' + file.id)).text()
        expect(rows.trim().split('\n')).toHaveLength(100)
      }
      expect((await api.delete(card, { headers })).status()).toBe(200)
    }
    expect((await api.delete(old, { headers })).status()).toBe(200)
    expect((await api.get(old)).status()).toBe(404)
    expect(existsSync(report)).toBe(false)
  } finally {
    await api.dispose()
    await stop()
    rmSync(dir, { recursive: true, force: true })
  }
})
