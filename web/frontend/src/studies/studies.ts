import { api, HttpError, json } from '../api'

export type Request = {
  schema_version: number
  level: string
  placement: string
  stand_profile: string
  variants: { adapter: string, codec: string, profile: string }[]
  workload: { corpus: string, seed: string, direction: string, payload_bytes: number[], rate_per_second: number[], devices: number[] }
  timing: { warmup_s: number, measure_s: number, drain_s: number, cooldown_s: number }
  repetitions: number
  order_seed: string
}
export type Capabilities = { available: boolean, operator: boolean, reason: string, example?: Request }
export type Preview = { plan_sha256: string, runs: number, seconds: number, reserved_bytes: string,
  plan: { parameters: Request }, available: boolean }
export type Study = {
  id: string, status: string, revision: number, version: number, plan_sha256: string, request: Request,
  phase?: string, ordinal?: number, accepted: number, acknowledged?: string, dropped?: string,
  created_at: string, updated_at: string, started_at?: string, reason?: string,
  summary?: { runs: number, accepted: number, acknowledged: string }
}
type Artifact = { name: string, id: string, size_bytes: string, state: string }
type Metrics = { revision: string, dirty: boolean, builds: { java: string, cpp: string },
  skipped_ticks: number, http_errors: number, report: {
    planned: string, submitted: string, acknowledged: string, delivered: string, unsent: string, unconfirmed: string,
    duplicates: string, missing: string, errors: string, rtt: { p50: string | null, p95: string | null, p99: string | null }
  } }
export type Run = { id: string, ordinal: number, attempts: { id: string, reason?: string, phase: string, validity: string,
  last_phase?: string, selected: boolean, files: Artifact[], metrics?: Metrics }[] }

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
  draft: 'Черновик', cancelled: 'Отменено', cancelling: 'Выполняется отмена', failed: 'Ошибка',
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
export async function create(request: Request, key: string) {
  const init = json(request)
  return api<Study>(collection, { ...init, headers: { ...init.headers, 'Idempotency-Key': key } })
}
export async function start(study: Study, plan: Preview, key: string) {
  return api<Study>(path(study.id) + '/start', { method: 'POST', headers: {
    'Idempotency-Key': key, 'X-Plan-SHA256': plan.plan_sha256, 'If-Match': String(study.version),
  } })
}
