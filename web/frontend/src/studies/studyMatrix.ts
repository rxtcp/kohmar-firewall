import type { MatrixSample } from './studies'

export function groupMatrixRuns(runs: MatrixSample[]) {
  const groups = new Map<string, { label: string, rateBasis: MatrixSample['rate_basis'], runs: MatrixSample[] }>()
  for (const run of runs) {
    if (run.rate === null) continue
    const key = JSON.stringify([run.adapter, run.codec, run.profile, run.devices, run.rate_basis])
    let group = groups.get(key)
    if (!group) {
      const basis = run.rate_basis === 'per_device' ? 'скорость на устройство' : 'общая скорость'
      group = { label: `${run.adapter} · ${run.codec} · ${run.profile} · устройств ${run.devices} · ${basis}`,
        rateBasis: run.rate_basis, runs: [] }
      groups.set(key, group)
    }
    group.runs.push(run)
  }
  return groups
}
