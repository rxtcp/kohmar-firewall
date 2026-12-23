import { api, apiBytes } from './api'
import type { DatasetSource, Detector, MetricName } from './datasetComparison'

export const depthMetrics: MetricName[] = ['f1', 'precision', 'recall', 'false_alerts_per_hour']

type Ratio = { value: number | null, reason: string | null }
type Evaluation = {
  confusion: Record<'TP' | 'FP' | 'TN' | 'FN', number>
  eligible: number, scored: number, unknown: number, inapplicable: number
  benign_exposure_ns: string, benign_alerts: number, eof_alerts: number
  latency: { confirmed: number, measured: number, missed: number, unconfirmed: number, eof_only: number, median_ns: string | null }
} & Record<MetricName, Ratio>
type Slice = { id: string, detectors: Record<Detector, Evaluation> }
export type CaptureSlice = Slice & { group: string, records: number, accepted: number, duration_ns: string, alerts: Record<Detector, number> }
type Cluster = { key: string, detectors: Record<Detector, Evaluation> }
export type Slices = {
  format_version: number, report_sha256: string, label_format: string
  cohort: { status: string, evaluated: number, evaluated_sha256: string }
  captures: CaptureSlice[], groups: Slice[], clusters: Cluster[]
}

const hash = /^[a-f0-9]{64}$/
const integer = (value: unknown) => Number.isSafeInteger(value) && Number(value) >= 0
const duration = (value: unknown) => typeof value === 'string' && /^\d{1,24}$/.test(value)
const names = ['TP', 'FP', 'TN', 'FN'] as const
const detectors: Detector[] = ['pst', 'som']

function validEvaluation(item: Evaluation) {
  return item && item.confusion && names.every(key => integer(item.confusion[key])) &&
    [item.eligible, item.scored, item.unknown, item.inapplicable, item.benign_alerts, item.eof_alerts].every(integer) &&
    duration(item.benign_exposure_ns) && depthMetrics.every(key => item[key] &&
      (item[key].value === null || (Number.isFinite(item[key].value) && item[key].value >= 0))) &&
    item.latency && [item.latency.confirmed, item.latency.measured, item.latency.missed, item.latency.unconfirmed,
      item.latency.eof_only].every(integer) && (item.latency.median_ns === null || duration(item.latency.median_ns))
}

export async function loadSlices(source: DatasetSource, signal: AbortSignal) {
  if (!source.slicePath) return undefined
  const endpoint = '/api/experiments/' + encodeURIComponent(source.job)
  const [slices, bytes] = await Promise.all([
    api<Slices>(endpoint + '/report?' + new URLSearchParams({ path: source.slicePath }), { signal }),
    apiBytes(endpoint + '/download?' + new URLSearchParams({ path: source.path }), { signal }),
  ])
  const reportHash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  if (slices?.format_version !== 1) throw Error('Версия формата разрезов не поддерживается.')
  if (slices.report_sha256 !== [...reportHash].map(byte => byte.toString(16).padStart(2, '0')).join('') ||
      source.report.metadata.status !== 'verified' ||
      slices.cohort?.evaluated_sha256 !== source.report.metadata.cohort.sha256)
    throw Error('Разрезы относятся к другому отчёту.')
  if (!Array.isArray(slices.captures) || !Array.isArray(slices.groups) || !Array.isArray(slices.clusters) ||
      slices.captures.length !== slices.cohort.evaluated || !slices.clusters.length ||
      new Set(slices.clusters.map(cluster => cluster?.key)).size !== slices.clusters.length ||
      !slices.clusters.every(cluster => hash.test(cluster?.key)) ||
      !slices.captures.every(capture => capture?.id && capture.group && integer(capture.records) && integer(capture.accepted) &&
        duration(capture.duration_ns) && detectors.every(detector => integer(capture.alerts?.[detector]))) ||
      ![...slices.captures, ...slices.groups, ...slices.clusters].every(slice =>
        detectors.every(detector => validEvaluation(slice?.detectors?.[detector]))))
    throw Error('Разрезы повреждены или неполны.')
  for (const detector of detectors) {
    const expected = source.report.detectors[detector]
    const actual = slices.clusters.map(cluster => cluster.detectors[detector]).reduce(add, empty())
    if (names.some((name, index) => actual[index] !== expected.confusion[name]) ||
        actual[4] !== expected.benignAlerts || actual[5] !== expected.exposure)
      throw Error('Счётчики разрезов не совпадают с отчётом.')
  }
  return slices
}

type Counts = [number, number, number, number, number, bigint]
const empty = (): Counts => [0, 0, 0, 0, 0, 0n]
function add(total: Counts, item: Evaluation) {
  const { TP, FP, TN, FN } = item.confusion
  total[0] += TP
  total[1] += FP
  total[2] += TN
  total[3] += FN
  total[4] += item.benign_alerts
  total[5] += BigInt(item.benign_exposure_ns)
  return total
}
function ratio(counts: Counts, metric: MetricName) {
  const [tp, fp, , fn, alerts, exposure] = counts
  if (metric === 'precision') return [tp, tp + fp]
  if (metric === 'recall') return [tp, tp + fn]
  if (metric === 'f1') return [2 * tp, 2 * tp + fp + fn]
  return [alerts * 3.6e12, Number(exposure)]
}

export const intervalProtocol = { method: 'paired-cluster-percentile-v1', replicates: 2000, seed: 20231223, minPairs: 10 }
export type PairedInterval = {
  pairs: number, bounds: [number, number] | null, valid: number | null,
  exposureHours: number | null, reason: string | null,
}

function percentile(values: number[], fraction: number) {
  const index = (values.length - 1) * fraction
  const low = Math.floor(index)
  return values[low] + (values[Math.ceil(index)] - values[low]) * (index - low)
}

export function pairedInterval(first: Slices, second: Slices, detector: Detector, metric: MetricName): PairedInterval {
  const result: PairedInterval = { pairs: 0, bounds: null, valid: null, exposureHours: null, reason: null }
  const fail = (reason: string): PairedInterval => ({ ...result, reason })
  if (first.cohort.evaluated_sha256 !== second.cohort.evaluated_sha256)
    return fail('Составы оценочных выборок различаются.')
  const control = [...first.clusters].sort((a, b) => a.key.localeCompare(b.key))
  const candidate = new Map(second.clusters.map(cluster => [cluster.key, cluster.detectors[detector]]))
  if (control.length !== candidate.size || control.some(cluster => !candidate.has(cluster.key)))
    return fail('Независимые группы в отчётах различаются.')
  const pairs = control.map(cluster => [cluster.detectors[detector], candidate.get(cluster.key)!])
  result.pairs = pairs.filter(([a, b]) => ratio(add(empty(), a), metric)[1] > 0 || ratio(add(empty(), b), metric)[1] > 0).length
  const a = ratio(pairs.map(pair => pair[0]).reduce(add, empty()), metric)[1]
  const b = ratio(pairs.map(pair => pair[1]).reduce(add, empty()), metric)[1]
  if (metric === 'false_alerts_per_hour') result.exposureHours = a / 3.6e12
  if (!a || !b) return fail('Метрика имеет нулевой знаменатель.')
  if (result.pairs < intervalProtocol.minPairs) return fail('Меньше 10 пригодных независимых пар.')
  let random = intervalProtocol.seed
  const deltas: number[] = []
  for (let repeat = 0; repeat < intervalProtocol.replicates; ++repeat) {
    const totals = [empty(), empty()]
    for (let draw = 0; draw < pairs.length; ++draw) {
      // Fixed xorshift32 stream and linear interpolation are part of the v1 protocol.
      random ^= random << 13
      random ^= random >>> 17
      random ^= random << 5
      const pair = pairs[Math.floor((random >>> 0) * pairs.length / 2 ** 32)]
      add(totals[0], pair[0])
      add(totals[1], pair[1])
    }
    const [left, right] = totals.map(total => ratio(total, metric))
    if (left[1] && right[1]) deltas.push((right[0] / right[1] - left[0] / left[1]) * (metric === 'false_alerts_per_hour' ? 1 : 100))
  }
  result.valid = deltas.length / intervalProtocol.replicates
  if (result.valid < 0.95) return fail('Меньше 95 % реплик дают определённую дельту.')
  deltas.sort((a, b) => a - b)
  result.bounds = [percentile(deltas, 0.025), percentile(deltas, 0.975)]
  return result
}
