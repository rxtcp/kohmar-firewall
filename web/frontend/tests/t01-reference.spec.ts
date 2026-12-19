import { expect, test } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import { execFile } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { promisify } from 'node:util'

test('real v1 client retains IDs through a lost committed response and skips the busy tick', async ({
  request,
}, info) => {
  test.skip(!process.env.KOHMAR_TEST_DEVICE_LINK, 'Requires the device link executable')
  test.setTimeout(90000)
  const session = await (await request.get('/api/session')).json()
  const headers = { [session.csrf_header]: session.csrf }
  const ids = [randomUUID(), randomUUID()]
  for (const command_id of ids) {
    const response = await request.post('/api/devices/lab/commands', {
      headers, data: { command_id, type: 'policy_sync', parameters: {} },
    })
    expect(response.status()).toBe(200)
  }
  const output = info.outputPath('reference.json')
  await promisify(execFile)('python3', ['../tests/t01_reference.py', output, ...ids], { timeout: 75000 })
  const trace = JSON.parse(readFileSync(output, 'utf8'))
  expect(trace.kind).toBe('device-v1-postgresql')
  const snapshot = await (await request.get('/api/devices/lab')).json()
  const events = snapshot.events.filter((row: { boot_id: string }) => row.boot_id === trace.boot)
  expect(events.map((row: { sequence: string }) => row.sequence)).toEqual(Array.from({ length: 65 }, (_, i) => String(i + 1)))
  for (const id of ids) expect(snapshot.commands[id]).toMatchObject({ status: 'applied', result: { status: 'applied' } })
})
