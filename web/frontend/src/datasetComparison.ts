export type Detector = 'pst' | 'som'
export type ComparisonMode = 'datasets' | 'configuration'
export type DatasetJob = { id: string, created_at: string, status: string, options: { mode: string, dataset?: string } }
export type DatasetSource = {
  job: string, path: string, imported: boolean, slicePath?: string, detailPath?: string, report: DatasetReport
  detailFilters?: { detector: Detector, capture_id?: string, unit_id?: string }
}
export const metricLabels = {
  precision: 'Precision', recall: 'Recall', f1: 'F1', false_alerts_per_hour: 'Ложные тревоги в час',
}
export type MetricName = keyof typeof metricLabels
type MetricValue = { value: number | null | undefined, reason?: string }
type Cells = { TP: number, FP: number, TN: number, FN: number }
type DetectorReport = {
  unit: string, threshold: number | undefined, confusion: Cells, eligible: number, scored: number,
  unknown: number, inapplicable: number, benignAlerts: number | undefined, exposure: bigint | undefined,
  latency: { median: bigint | undefined, reason: string | undefined },
  metrics: Record<MetricName, MetricValue>,
}
type RecordValue = Record<string, unknown>
type Parameters = Record<string, string | number | boolean>
type Unit = { type: string, eligibility: string, sha256: string }
type Metadata = {
  status: 'verified', method: string, alertsMethod: string,
  revision: string | null, revisionStatus: string, featureVersion: number,
  evaluator: string | null, evaluatorStatus: string,
  parameters: Parameters, thresholds: { pst: number, som: number }, profile: string[],
  cohort: { partial: boolean, planned: number, evaluated: number, sha256: string },
  units: Record<Detector, Unit>,
}
type MetadataIssue = 'missing_metadata' | 'unsupported_metadata' | 'invalid_metadata'
export type DatasetReport = {
  dataset: string, version: string, split: string, labelFormat: string, captures: number | undefined,
  records: number | undefined, accepted: number | undefined, labeledPackets: number | undefined,
  labeledScenarios: number | undefined, detectors: Record<Detector, DetectorReport>,
  metadata: Metadata | { status: MetadataIssue },
}

export const comparisonReasons = {
  missing_metadata: 'В старом отчёте отсутствуют сведения для проверки сопоставимости.',
  unsupported_metadata: 'Версия сведений для сравнения не поддерживается.',
  invalid_metadata: 'Сведения отчёта для сравнения противоречат друг другу или неполны.',
  partial_cohort: 'В расчёт вошла только часть запланированных захватов.',
  unknown_revision: 'Нет общей подтверждённой ревизии или отпечатка вычислителя.',
  different_configuration: 'Конфигурации вычисления различаются.',
  different_evaluator: 'Ревизии вычислителя или версии признаков различаются.',
  different_dataset: 'Датасет, его версия, выборка или формат разметки различаются.',
  different_split: 'Выборки различаются.',
  same_dataset: 'Для этого режима выберите два разных датасета.',
  different_cohort: 'Состав захватов, группы или разметка различаются.',
  different_units: 'Разные единицы оценки или разные наборы допустимых единиц.',
  different_method: 'Методики оценки различаются или не поддерживаются.',
  different_alert_method: 'Правило подсчёта тревог различается или не поддерживается.',
  different_exposure: 'Длительность обычных захватов внутри пары различается.',
  no_exposure: 'Для расчёта нужна положительная длительность обычного трафика с обеих сторон.',
  unavailable_metric: 'Для расчёта нужны определённые значения с обеих сторон.',
  quality_within_dataset: 'Дельты качества доступны внутри одного датасета.',
}
export type Reason = keyof typeof comparisonReasons
export type Difference = { delta: number | null, reason: Reason | null }

const method = 'dataset-evaluation-v1'
const alertsMethod = 'wholly-benign-captures-including-eof-v1'
const rules = {
  scenario: { pst: ['scenario', 'scenario-tcp-v1'], som: ['scenario', 'scenario-ipv4-v1'] },
  zeek: { pst: ['flow', 'zeek-unique-tcp-flow-v1'], som: ['window', 'zeek-clean-window-v1'] },
} as const

function object(value: unknown): RecordValue {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('Некорректный отчёт датасета.')
  return value as RecordValue
}
function string(value: unknown) {
  if (typeof value !== 'string' || !value.trim()) throw new Error('В отчёте отсутствует обязательное текстовое поле.')
  return value
}
function finite(value: unknown) {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new Error('В отчёте указано некорректное число.')
  return value
}
function count(value: unknown) {
  const number = finite(value)
  if (!Number.isSafeInteger(number) || number < 0) throw new Error('В отчёте указано некорректное количество.')
  return number
}
function duration(value: unknown) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]{0,29})$/.test(value))
    throw new Error('Длительность должна быть целым числом наносекунд.')
  return BigInt(value)
}
function optional<T>(value: unknown, read: (value: unknown) => T) {
  return value == null ? undefined : read(value)
}
function hash(value: unknown) {
  const input = string(value)
  if (!/^[a-f0-9]{64}$/.test(input)) throw new Error('Проверьте отпечатки входов отчёта.')
  return input
}
function parameters(value: unknown): Parameters {
  const entries = Object.entries(object(value))
  if (!entries.length) throw new Error('В отчёте отсутствуют параметры вычислителя.')
  return Object.fromEntries(entries.map(([name, item]) =>
    [name, typeof item === 'string' || typeof item === 'boolean' ? item : finite(item)]))
}

function metric(value: unknown, expected: number | null | undefined): MetricValue {
  if (value === undefined) return { value: undefined }
  const data = object(value)
  const measured = data.value === null ? null : finite(data.value)
  if ((measured !== null && measured < 0) ||
      (expected !== undefined && (expected === null || measured === null
        ? expected !== measured : Math.abs(expected - measured) > Math.abs(expected) * 1e-12)))
    throw new Error('Метрика отчёта расходится с исходными счётчиками.')
  return { value: measured, reason: optional(data.reason, string) }
}

function ratio(numerator: number, denominator: number) {
  return denominator ? numerator / denominator : null
}

function detectorReport(value: unknown): DetectorReport {
  const data = object(value)
  const cells = object(data.confusion)
  const confusion = { TP: count(cells.TP), FP: count(cells.FP), TN: count(cells.TN), FN: count(cells.FN) }
  const { TP, FP, TN, FN } = confusion
  const eligible = count(data.eligible), scored = count(data.scored)
  if (eligible !== TP + FP + TN + FN || scored > eligible ||
      (data.eligible_without_score !== undefined && count(data.eligible_without_score) !== eligible - scored))
    throw new Error('Матрица ошибок и покрытие отчёта расходятся.')
  const exposure = optional(data.benign_exposure_ns, duration)
  const benignAlerts = optional(data.benign_alerts, count)
  const latency = data.latency === undefined ? {} : object(data.latency)
  const rate = exposure === undefined || benignAlerts === undefined ? undefined
    : ratio(benignAlerts * 3_600_000_000_000, Number(exposure))
  return { unit: string(data.unit), threshold: optional(data.threshold, finite), confusion, eligible, scored,
    unknown: count(data.unknown), inapplicable: count(data.inapplicable), exposure, benignAlerts,
    latency: { median: optional(latency.median_ns, duration), reason: optional(latency.reason, string) },
    metrics: {
      precision: metric(data.precision, ratio(TP, TP + FP)),
      recall: metric(data.recall, ratio(TP, TP + FN)),
      f1: metric(data.f1, ratio(2 * TP, 2 * TP + FP + FN)),
      false_alerts_per_hour: metric(data.false_alerts_per_hour, rate),
    },
  }
}

function readMetadata(value: unknown, report: Omit<DatasetReport, 'metadata'>): DatasetReport['metadata'] {
  if (value === undefined) return { status: 'missing_metadata' }
  try {
    const data = object(value)
    if (data.format_version !== 1) return { status: 'unsupported_metadata' }
    const config = object(data.configuration), cohort = object(data.cohort), units = object(data.units)
    const thresholds = object(config.thresholds)
    const planned = count(cohort.planned), evaluated = count(cohort.evaluated)
    const partial = cohort.status === 'partial'
    const evaluatedHash = hash(cohort.evaluated_sha256)
    const plannedHash = cohort.planned_sha256 === null && partial ? null : hash(cohort.planned_sha256)
    if (evaluated !== report.captures || evaluated === 0 || (partial ? evaluated >= planned || plannedHash === evaluatedHash : cohort.status !== 'complete'
      || planned !== evaluated || plannedHash !== evaluatedHash)) return { status: 'invalid_metadata' }
    const revisionStatus = string(config.revision_status)
    const revision = config.revision === null ? null : string(config.revision)
    if (revisionStatus === 'known' ? !revision || !/^[a-f0-9]{7,64}$/.test(revision)
      : revision !== null || !['unknown', 'mixed'].includes(revisionStatus))
      return { status: 'invalid_metadata' }
    const evaluatorStatus = string(config.evaluator_status)
    const evaluator = config.evaluator_sha256 === null ? null : hash(config.evaluator_sha256)
    if (evaluatorStatus === 'known' ? evaluator === null
      : evaluator !== null || !['unknown', 'mixed'].includes(evaluatorStatus))
      return { status: 'invalid_metadata' }
    if (!Array.isArray(config.profile_sha256) || !config.profile_sha256.length) return { status: 'invalid_metadata' }
    function unit(detector: Detector) {
      const source = object(units[detector])
      const type = string(source.type), eligibility = string(source.eligibility)
      const rule = report.labelFormat === 'scenario' ? rules.scenario[detector] : rules.zeek[detector]
      if (count(source.count) !== report.detectors[detector].eligible || type !== rule[0] || eligibility !== rule[1]
        || finite(thresholds[detector]) !== report.detectors[detector].threshold)
        throw new Error('Метаданные детектора расходятся с отчётом.')
      return { type, eligibility, sha256: hash(source.sha256) }
    }
    return { status: 'verified', revisionStatus, revision, evaluatorStatus, evaluator, method: string(data.method),
      alertsMethod: string(data.false_alerts_method), featureVersion: count(config.feature_version),
      parameters: parameters(config.parameters), thresholds: { pst: finite(thresholds.pst), som: finite(thresholds.som) },
      profile: config.profile_sha256.map(hash), cohort: { partial, planned, evaluated, sha256: evaluatedHash },
      units: { pst: unit('pst'), som: unit('som') },
    }
  } catch {
    return { status: 'invalid_metadata' }
  }
}

export function readDatasetReport(value: unknown): DatasetReport {
  const data = object(value), detectors = object(data.detectors)
  const labelFormat = string(data.label_format), split = string(data.split)
  if (!['scenario', 'zeek'].includes(labelFormat) || !['test', 'validation', 'train'].includes(split))
    throw new Error('Формат разметки или выборка отчёта не поддерживаются.')
  const input = data.input === undefined ? {} : object(data.input)
  const records = optional(input.records, count), accepted = optional(input.accepted, count)
  if (records !== undefined && accepted !== undefined && accepted > records)
    throw new Error('В отчёте указано неверное покрытие пакетов.')
  if (data.captures !== undefined && !Array.isArray(data.captures))
    throw new Error('В отчёте указан некорректный список захватов.')
  const matching = optional(data.matching, object)
  const labeledPackets = optional(optional(matching?.packets, object)?.matched, count)
  if (labeledPackets !== undefined && accepted !== undefined && labeledPackets > accepted)
    throw new Error('В отчёте указано неверное покрытие разметки.')
  const coverage = optional(data.coverage_by_class, object)
  const benign = optional(optional(coverage?.benign, object)?.groups, count)
  const malicious = optional(optional(coverage?.malicious, object)?.groups, count)
  const labeledScenarios = benign === undefined && malicious === undefined ? undefined : (benign ?? 0) + (malicious ?? 0)
  const report = { dataset: string(data.dataset), version: string(data.version), split, labelFormat,
    captures: data.captures?.length,
    records, accepted, labeledPackets, labeledScenarios, detectors: { pst: detectorReport(detectors.pst), som: detectorReport(detectors.som) },
  }
  return { ...report, metadata: readMetadata(data.comparison, report) }
}

function sameFields(first: RecordValue, second: RecordValue) {
  const keys = Object.keys(first)
  return keys.length === Object.keys(second).length && keys.every(key => Object.hasOwn(second, key) && first[key] === second[key])
}

function sameDataset(first: DatasetReport, second: DatasetReport) {
  return first.dataset === second.dataset && first.version === second.version &&
    first.split === second.split && first.labelFormat === second.labelFormat
}

function evaluatorDifference(left: Metadata, right: Metadata) {
  const revisionsKnown = left.revision !== null && right.revision !== null
  const evaluatorsKnown = left.evaluator !== null && right.evaluator !== null
  if ([left.revisionStatus, right.revisionStatus, left.evaluatorStatus, right.evaluatorStatus].includes('mixed') ||
    (!revisionsKnown && !evaluatorsKnown)) return 'unknown_revision'
  const sameEvaluator = (!revisionsKnown || left.revision === right.revision) &&
    (!evaluatorsKnown || left.evaluator === right.evaluator) && left.featureVersion === right.featureVersion
  return sameEvaluator ? null : 'different_evaluator'
}

function cohortDifference(left: Metadata, right: Metadata) {
  if (left.cohort.partial || right.cohort.partial) return 'partial_cohort'
  return left.cohort.sha256 === right.cohort.sha256 ? null : 'different_cohort'
}

export function configurationChecks(first: DatasetReport, second: DatasetReport) {
  const left = first.metadata, right = second.metadata
  const available = left.status === 'verified' && right.status === 'verified'
  const evaluator = available ? evaluatorDifference(left, right) : 'unknown_revision'
  const cohort = available ? cohortDifference(left, right) : undefined
  return {
    dataset: sameDataset(first, second),
    evaluator: evaluator === 'unknown_revision' ? undefined : evaluator === null,
    cohort: cohort === undefined || cohort === 'partial_cohort' ? undefined : cohort === null,
  }
}

function refusal(first: DatasetReport, second: DatasetReport, mode: ComparisonMode, left: Metadata, right: Metadata): Reason | null {
  const cohort = cohortDifference(left, right)
  if (cohort === 'partial_cohort') return cohort
  const evaluator = evaluatorDifference(left, right)
  if (evaluator === 'unknown_revision') return evaluator
  if (mode === 'datasets') {
    if (first.dataset === second.dataset) return 'same_dataset'
    if (first.split !== second.split) return 'different_split'
    if (evaluator ||
      !sameFields(left.parameters, right.parameters) || !sameFields(left.thresholds, right.thresholds) ||
      left.profile.length !== right.profile.length || !left.profile.every((value, index) => value === right.profile[index]))
      return 'different_configuration'
    return null
  }
  if (!sameDataset(first, second)) return 'different_dataset'
  return evaluator ?? cohort
}

function difference(first: MetricValue, second: MetricValue, reason: Reason | null, scale: number): Difference {
  if (reason) return { delta: null, reason }
  if (first.value == null || second.value == null) return { delta: null, reason: 'unavailable_metric' }
  return { delta: (second.value - first.value) * scale, reason: null }
}

export function compareDatasets(first: DatasetReport, second: DatasetReport, detector: Detector, mode: ComparisonMode) {
  const left = first.metadata, right = second.metadata
  const a = first.detectors[detector], b = second.detectors[detector]
  let quality: Reason | null
  let alerts: Reason | null
  // Units are explicit for old reports as well, so incompatibility is visible without new metadata.
  const crossUnit = mode === 'datasets' && (first.labelFormat !== second.labelFormat || a.unit !== b.unit)
  if (left.status !== 'verified' || right.status !== 'verified') {
    alerts = left.status !== 'verified' ? left.status : right.status === 'verified' ? null : right.status
    quality = crossUnit ? 'different_units' : alerts
  } else {
    const shared = refusal(first, second, mode, left, right)
    const leftUnit = left.units[detector], rightUnit = right.units[detector]
    quality = crossUnit ? 'different_units' : shared
    if (!quality && (left.method !== method || right.method !== method)) quality = 'different_method'
    if (!quality && mode === 'datasets') quality = 'quality_within_dataset'
    if (!quality && !sameFields(leftUnit, rightUnit)) quality = 'different_units'
    alerts = shared
    if (!alerts && (left.alertsMethod !== alertsMethod || right.alertsMethod !== alertsMethod))
      alerts = 'different_alert_method'
    if (!alerts && (!a.exposure || !b.exposure)) alerts = 'no_exposure'
    if (!alerts && mode === 'configuration' && a.exposure !== b.exposure) alerts = 'different_exposure'
  }
  return {
    precision: difference(a.metrics.precision, b.metrics.precision, quality, 100),
    recall: difference(a.metrics.recall, b.metrics.recall, quality, 100),
    f1: difference(a.metrics.f1, b.metrics.f1, quality, 100),
    false_alerts_per_hour: difference(a.metrics.false_alerts_per_hour, b.metrics.false_alerts_per_hour, alerts, 1),
  }
}
