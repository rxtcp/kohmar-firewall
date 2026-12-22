import { expect, test } from '@playwright/test'
import { groupMatrixRuns } from '../src/studies/studyMatrix'
import type { MatrixSample } from '../src/studies/studies'

test('matrix keeps profiles, logical source count and rate basis separate', () => {
  const first: MatrixSample = {
    run: '1', attempt: '1', adapter: 'T10', codec: 'protobuf', profile: 'mqtt-qos0', devices: 1,
    rate_basis: 'total', bytes: 256, rate: 10, p95: 100, useful_rate: 10, error_percent: 0, observation_count: 50,
  }
  const samples: MatrixSample[] = [
    first,
    { ...first, run: '2', p95: 200 },
    { ...first, run: '3', profile: 'mqtt-qos1', p95: 300 },
    { ...first, run: '4', devices: 10, p95: 400 },
    { ...first, run: '5', rate_basis: 'per_device', p95: 500 },
  ]
  expect([...groupMatrixRuns(samples).values()].map(group => group.runs.map(run => run.p95)))
    .toEqual([[100, 200], [300], [400], [500]])
})
