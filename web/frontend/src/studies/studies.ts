import { api, HttpError, json } from '../api'

type CommonRequest = {
  schema_version: number
  placement: string
  stand_profile: string
  variants: { adapter: string, codec: string, profile: string }[]
  workload: { corpus: string, seed: string, payload_bytes: number[] }
  repetitions: number
  order_seed: string
}
export type DurationProfile = 'pilot' | '24h' | '72h'
export type TransportRequest = CommonRequest & {
  level: 'transport'
  scenario?: { version: number, id: string, duration_profile?: DurationProfile }
  resource_profile?: string
  fault_profile?: string
  workload: { direction: string, rate_per_second: number[], devices: number[], rate_basis?: 'total' | 'per_device' }
  timing: { warmup_s: number, measure_s: number, drain_s: number, cooldown_s: number }
}
export type CodecRequest = CommonRequest & { level: 'codec' }
export type Request = TransportRequest | CodecRequest
export type CodecCatalog = { example: CodecRequest, paired: { available: boolean, reason: string }, formats: {
  id: string, codec: string, available: boolean, reason: string
}[] }
export type Capabilities = { available: boolean, operator: boolean, reason: string, example?: TransportRequest, stands?: string[],
  variants?: { adapter: string, codec: string, protocol: string, profiles: string[], available: boolean, nodes: boolean, reason: string }[],
  scenario_catalog?: { version: number, scenarios: { id: string, name: string, adapters: string[], placements: string[], resource_profiles: string[],
    duration_profiles?: Partial<Record<DurationProfile, { seconds?: number }>>,
    duration_variants?: { adapter: string, profile: string }[] }[] },
  codecs?: CodecCatalog }
export type Variant = { transport: string, rate: number, size: number, devices: number }
export type Origin = { study: Study, relation: 'derive' | 'reproduce' }
export type Preview = { plan_sha256: string, runs: number, seconds: number, reserved_bytes: string,
  plan: { parameters: Request }, available: boolean, messages: string, candidates: number, combinations: number,
  exclusions: { variant: Variant, reason: string }[], order: { variant: Variant, repeat: number }[],
  fingerprint: string, proof: Record<string, string>, startup_s: number, cleanup_s: number, recovery_s: number,
  retry_s: number, max_attempts: number }
export type Study = {
  id: string, status: string, revision: number, version: number, plan_sha256: string, request: Request,
  phase?: string | null, ordinal?: number | null, attempt_id?: string | null, total: number, accepted: number,
  acknowledged?: string | null, dropped?: string | null,
  created_at: string, updated_at: string, started_at?: string, reason?: string,
  proof?: Record<string, string>, relation: string, parent_id?: string,
  summary?: { runs: number, accepted: number, acknowledged: string }
}
type Artifact = { name: string, id: string, size_bytes: string, state: string }
export type CodecReport = {
  codec: string, process_ready_ns: Record<string, string>, operations: {
    language: string, operation: string, cold_ns: string, ns_per_object: number, objects_per_second: number | null,
    allocated_bytes: number | null, encoded_bytes: number, ratio_json: number
  }[]
}
export type NativeReport = {
  planned: string, acknowledged: string, errors: string, operations: Record<string, {
    transitions: number, elements: number, copy_bytes: number, ns_per_element: number,
    duration: { p50?: string, p95?: string }
  }>
}
type Metrics = { revision: string, dirty: boolean, builds: { java: string, cpp: string } } & (
  { level: 'codec', report: CodecReport } | { level: 'native', report: NativeReport } | { level: 'transport',
  commands?: number,
  idle?: { background_exchanges: number, exchange_wakeups: number, request_bytes: number, response_bytes: number,
    sample_ns: number, nodes: Record<string, { cpu_ns: number, rss_peak_bytes: number, voluntary_switches: number }> },
  burst?: { phases: { name: string, start_ns: number, end_ns: number, planned: number, submitted: number,
    acknowledged: number, rejected: number }[], observed_queue_peak: number, final_queue_depth: number },
  mixed?: { streams: Record<string, { planned: number, delivered: number, missing: number }>,
    fairness: number | null, urgent: { scheduled_ns: number, issued_ns: number, completed_ns: number, wait_ns: number, result_ns: number } },
  network?: { profile: string, packets: number, dropped: number, duration_ns: number, recovery_ns: number,
    planned_start_ns: number, actual_start_ns: number, exchange_ns: Record<string, { p50: string | null }> },
  scale?: { logical_sources: number, observed_sources: number, rate_basis: string, offered_rate: number, endpoints: number | null,
    generator: { cpu_ns: number, rss_peak_bytes: number },
    worst: { source_id: string, planned: number, delivered: number, missing: number, scheduled_p95_ns: string | null }[] },
  endurance?: { samples: number, blocks: number, gc_count: number, gc_ns: number, collector_cpu_ns: number,
    acknowledged_per_second: number, peak: { queue: number, disk: number },
    nodes: Record<string, { rss_peak_bytes: number, descriptor_peak: number }> },
  broker?: { qos?: number, persistence?: boolean, request_consumer_ack?: { p50: string | null }, request_lag?: { max: string | null },
    request_flush?: { p50: string | null }, response_flush?: { p50: string | null },
    response_consumer_ack?: { p50: string | null }, response_commit?: { p50: string | null }, version: string, cpu_ns: number, rss_bytes: number, persisted_bytes: number,
    request_publish: { p50: string | null }, response_publish: { p50: string | null },
    request_broker_ack: { p50: string | null }, response_broker_ack: { p50: string | null },
    handler: { p50: string | null } },
  long_poll?: { hold_ms: number, empty_timeouts: number, command_waits: number, max_wait_ns: string },
  sse?: { observed: number, published: number, repeats: number, results: number },
  quic?: { initial_ns: string | null, resumption_ns: string | null, ticket_wait_ns: string | null,
    steady: { telemetry: { p50: string | null }, commands: { p50: string | null } } },
  poll_ms: number, queue_peak?: number, skipped_ticks: number, http_errors: number, report: {
    planned: string, submitted: string, acknowledged: string, delivered: string, unsent: string, unconfirmed: string,
    duplicates: string, missing: string, errors: string, rtt: { p50: string | null, p95: string | null, p99: string | null }
  } })
export type Run = { id: string, variant_id: string, ordinal: number, repeat_index: number, parameters: Request, attempts: { id: string, reason?: string, phase: string, validity: string,
  last_phase?: string, selected: boolean, files: Artifact[], metrics?: Metrics }[] }
export type VariantResult = {
  id: string, variant: Request['variants'][number], bytes: number, devices: number, rate: number, rate_basis: 'total' | 'per_device',
  total: number, accepted: number, p99_ns: number | null, useful_rate: number | null,
}
export type Exchange = { direction: string, message: string, formats: string[] }
export type MatrixSample = {
  run: string, attempt: string, adapter: string, codec: string, profile: string, devices: number,
  rate_basis: 'total' | 'per_device', bytes: number, rate: number | null, p95: number | null,
  useful_rate: number | null, error_percent: number | null, observation_count: number | null,
}

export const pageSize = 50
export const root = '/api/experiments/interaction'
export const collection = root + '/studies'
export const path = (id: string) => collection + '/' + encodeURIComponent(id)
export function urlSelection(id: string) {
  const url = new URL(location.href)
  url.searchParams.set('study', id)
  history.replaceState(null, '', url)
}
export function active(status: string) {
  return ['queued', 'running', 'pausing', 'cancelling'].includes(status)
}
const statuses: Record<string, string> = {
  queued: 'В очереди', running: 'Выполняется', preparing: 'Подготовка', warming_up: 'Прогрев',
  measuring: 'Измерение', draining: 'Ожидание подтверждений', validating: 'Проверка данных',
  pausing: 'Завершается попытка', paused: 'На паузе', draft: 'Черновик', cancelled: 'Отменено', cancelling: 'Выполняется отмена', failed: 'Ошибка',
  complete: 'Завершено', interrupted: 'Прервано', valid: 'Данные проверены', invalid: 'Данные непригодны',
  incomplete: 'Неполные данные',
}
export function label(state: string) { return statuses[state] ?? state }
export function explain(error: unknown) {
  if (!(error instanceof HttpError)) return 'Нет связи с сервером. Повторите запрос.'
  const reasons: Record<string, string> = {
    conflict: 'План или состояние изменились. Откройте актуальную карточку.',
    forbidden: 'Нет доступа к стенду.', missing: 'Исследование или файл недоступны.',
    unavailable: 'Стенд недоступен. Проверьте запуск агентов.', integrity: 'Файл не прошёл проверку целостности.',
    quota: 'Превышен лимит стенда. Уменьшите нагрузку или дождитесь окончания серии.',
    invalid: 'Проверьте значение и единицы измерения.',
  }
  return reasons[error.reason ?? ''] ?? ('Запрос отклонён, HTTP ' + error.status)
}
export async function create(request: Request, key: string, plan: Preview, origin?: Origin) {
  const init = json(request)
  if (origin) return api<Study>(path(origin.study.id) + '/reproduce?relation=' + origin.relation, {
    ...init, headers: { ...init.headers, 'Idempotency-Key': key, 'X-Study-Fingerprint': plan.fingerprint },
  })
  return api<Study>(collection, { ...init, headers: { ...init.headers, 'Idempotency-Key': key } })
}
export async function start(study: Study, plan: Preview, key: string) {
  return api<Study>(path(study.id) + '/start', { method: 'POST', headers: {
    'Idempotency-Key': key, 'X-Plan-SHA256': plan.plan_sha256, 'If-Match': String(study.version),
  } })
}
