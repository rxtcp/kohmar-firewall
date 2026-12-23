import { count } from './format'
import { comparisonReasons, type DatasetSource, type Detector, type Difference, type MetricName } from './datasetComparison'

const datasetNames = new Map([['ciciot2023', 'CICIoT2023'], ['iot23', 'IoT-23']])
const unitNames = new Map([
  ['original scenario (any alert across capture chunks)', 'Исходный сценарий, тревога в любой его части'],
  ['uniquely matched IPv4 TCP flow (maximum score)', 'Однозначно сопоставленный IPv4 TCP-поток'],
  ['clean ADS window', 'Полностью размеченное окно ADS одного класса'],
])
const numeric = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })
const scientific = new Intl.NumberFormat('ru-RU', { notation: 'scientific', maximumFractionDigits: 2 })
const percent = new Intl.NumberFormat('ru-RU', { style: 'percent', maximumFractionDigits: 2 })
export const f1Ticks = [0, .25, .5, .75, 1].map(value => percent.format(value))

function number(value: number) {
  return value !== 0 && (value < .001 || value >= 1e6) ? scientific.format(value) : numeric.format(value)
}

export function datasetName(value: string) { return datasetNames.get(value) ?? value }
export function unitName(value: string) { return unitNames.get(value) ?? value }

export function seconds(duration: bigint | undefined) {
  if (duration === undefined) return '—'
  if (duration > 0n && duration < 1_000_000_000n) return count(duration.toString()) + ' нс'
  return numeric.format(Number(duration) / 1e9) + ' с'
}

export function metricText(name: MetricName, detector: Detector, source?: DatasetSource) {
  const metric = source?.report.detectors[detector].metrics[name]
  if (metric?.value === undefined) return source ? 'Поле отсутствует' : '—'
  if (metric.value === null) return name === 'false_alerts_per_hour' ? 'Нет значения: нет длительности обычных захватов'
    : 'Нет значения: нулевой знаменатель'
  return name === 'false_alerts_per_hour' ? number(metric.value) + ' тревоги/ч' : percent.format(metric.value)
}

export function deltaText(name: MetricName, diff?: Difference) {
  if (!diff) return '—'
  if (diff.delta === null) return diff.reason ? comparisonReasons[diff.reason] : '—'
  const delta = Number(diff.delta.toFixed(3))
  const signed = (delta > 0 ? '+' : delta < 0 ? '−' : '') + number(Math.abs(delta))
  return signed + (name === 'false_alerts_per_hour' ? ' тревоги/ч' : ' п. п.')
}

export function chartPoint(name: 'f1' | 'false_alerts_per_hour', label: string, detector: Detector, source?: DatasetSource) {
  const evaluation = source?.report.detectors[detector]
  const details = !evaluation ? [] : name === 'f1'
    ? [unitName(evaluation.unit), 'TP · ' + count(evaluation.confusion.TP) + '   FP · ' + count(evaluation.confusion.FP) +
      '   FN · ' + count(evaluation.confusion.FN)]
    : ['Тревоги · ' + count(evaluation.benignAlerts), 'Длительность · ' + seconds(evaluation.exposure)]
  return { label, value: evaluation?.metrics[name].value, text: metricText(name, detector, source), details }
}

export function alertRateScale(points: ReturnType<typeof chartPoint>[]) {
  const max = Math.max(0, ...points.map(point => point.value ?? 0)) || 1
  const order = 10 ** Math.floor(Math.log10(max / 4))
  const step = [1, 2, 2.5, 5, 10].map(factor => factor * order).find(value => value >= max / 4)
  const maximum = step && Number.isFinite(step * 4) ? step * 4 : max
  return { maximum, ticks: [0, .25, .5, .75, 1].map(part => number(part * maximum)) }
}
