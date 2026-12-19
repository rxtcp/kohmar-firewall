export type Rule = {
  enabled?: boolean
  rule_id?: number
  direction: number
  source?: string
  destination?: string
  source_name?: string
  destination_name?: string
  source_port?: number
  destination_port?: number
  protocol: number
  verdict: number
  priority?: number
  packets_matched?: string
  covered_by?: number
}
export type Command = {
  command_id: string
  operator?: string
  parameters?: { boot_id?: string; alert_id?: string; mode?: FirewallMode; reason?: string; trial?: boolean; duration_seconds?: number }
  type: string
  status: string
  created_at: string
  observed_at?: string
  detail?: string
  result?: { detail?: string; reason?: string; weights?: number[]; score?: number }
}
export type DeviceEvent = {
  boot_id: string
  sequence: string
  type: string
  observed_at: string
  alert_id?: string
  detector?: string
  score?: number
  threshold?: number
  rule_id?: number
  status?: string
  target?: Rule
  features?: Record<string,number|string>
  can_correct?: boolean
}
export type FirewallMode = 'protection' | 'monitoring' | 'stopped'
export const modeNames = { protection: 'Защита', monitoring: 'Только мониторинг', stopped: 'Полная остановка' }

export const modeErrors: Record<string, string> = {
  alert_unavailable: 'Тревога уже отсутствует в истории устройства.',
  verifying_link: 'Проверяем связь после включения защиты.',
  link_verified: 'Связь с сервером подтверждена.',
  trial_rolled_back: 'Нет подтверждения связи. Возвращён прежний режим.',
  guard_invalid: 'Условия переключения изменились. Проверьте текущий режим.',
  stale_boot: 'Устройство перезапустилось. Обновите состояние.',
  supervisor_unavailable: 'Диспетчер запуска недоступен.',
  training_active: 'Завершите запись или сохранение обучения.',
  policy_busy: 'Дождитесь завершения сверки политики.',
  stop_request_failed: 'Не удалось передать запрос остановки диспетчеру.',
  capture_unavailable: 'Проверьте захват пакетов и состояние модуля.',
  policy_unconfirmed: 'Ядро ещё не подтвердило политику. Проверьте её в разделе «Политика».',
  filter_busy: 'Фильтр занят или недоступен.',
  filter_rejected: 'Ядро отклонило изменение режима фильтрации.',
  filter_unconfirmed: 'Ожидаем подтверждения состояния от ядра.',
  unload_failed: 'Не удалось выгрузить модуль ads_netfilter.',
  load_failed: 'Не удалось загрузить модуль ads_netfilter.',
  daemon_start_failed: 'Не удалось запустить службу adsd. Проверьте журнал устройства.',
  invalid_standby_request: 'Команда недоступна в текущем сеансе диспетчера.',
}

export function commandDetail(command: Command) {
  const reason = command.result?.reason
  return (reason && modeErrors[reason]) || command.result?.detail || command.detail || reason
}

export function filtering(snapshot?: Snapshot) {
  const filter = snapshot?.filter
  if (snapshot?.module_loaded === false) return false
  if (filter) return filter.configured && filter.enabled && filter.hooks_active
}

export function firewallMode(snapshot?: Snapshot): FirewallMode | undefined {
  if (snapshot?.mode) return snapshot.mode === 'unknown' ? undefined : snapshot.mode
  if (snapshot?.daemon_running === false) return snapshot.module_loaded === false ? 'stopped' : undefined
  if (!snapshot?.capture_active || !snapshot.filter?.hooks_active) return
  if (!filtering(snapshot)) return 'monitoring'
  if (snapshot.filter.policy_ready) return 'protection'
}

export type Traffic = {
  in_bps?: number; out_bps?: number; in_pps?: number; out_pps?: number
  allowed_pps?: number; blocked_pps?: number; allowed?: string; blocked?: string
  in_bytes?: string; out_bytes?: string; in_packets?: string; out_packets?: string
}
export type TrafficPoint = Traffic & { time: number; samples?:number; alerts?: number; cpu_percent?: number; memory_percent?: number }
export type Snapshot = {
  alerts_total?: string
  mode?: FirewallMode | 'unknown'
  metrics?: { uptime_seconds: number; cpu_percent?: number; memory_used_kib?: string; memory_total_kib?: string; traffic?: Traffic }
  mode_guard?: { phase?: string; seconds_left?: number; restore_mode?: FirewallMode; command_id?: string }
  daemon_running?: boolean
  module_loaded?: boolean
  lifecycle_error?: string
  score_samples?: Sample[]
  policy?: { desired?: Rule[]; confirmed?: Rule[]; inactive_dns?: Rule[]; version?: string; confirmation_age_ms?: string; issue?: string }
  settings?: Record<string, number | boolean>
  training?: { tcp_recording: boolean; som_recording: boolean; saving: boolean }
  som?: { rows: number; columns: number; version: string; scores: number[]; winner?: number }
  command_journal_available?: boolean
  capture_active?: boolean
  capture_error?: string
  pst_error?: string
  som_error?: string
  captured_packets?: string
  processed_packets?: string
  kernel_losses?: string
  ring_losses?: string
  capture_queue_losses?: string
  score_queue_losses?: string
  dropped_events?: string
  filter?: { configured: boolean; enabled: boolean; policy_ready: boolean; hooks_active: boolean }
  automatic_rules?: (Rule & { rule_id: number; packets_matched: string; estimated_seconds_left?: number })[]
}
export type Device = {
  device_id: string
  boot_id?: string
  online: boolean
  last_contact?: string
  snapshot?: Snapshot
  events?: DeviceEvent[]
  capabilities?: string[]
  commands?: Record<string, Command>
}

export type Sample = { detector: string; timestamp_ns: string; score: number; threshold: number; alert: boolean }

export function linkedAlerts(events: DeviceEvent[]) {
  const links = new Map<string, number>()
  const rules = new Map<string, string>()
  for (const event of events) {
    if (event.type === 'rule_linked' && event.rule_id != null) {
      links.set(`${event.boot_id}/${event.alert_id}`, event.rule_id)
    } else if (event.type === 'rule_status' && event.status) {
      rules.set(`${event.boot_id}/${event.rule_id}`, event.status)
    }
  }
  return events.filter(event => event.type === 'alert').reverse().map(event => {
    const rule = links.get(`${event.boot_id}/${event.alert_id}`)
    return { ...event, rule, ruleStatus: rules.get(`${event.boot_id}/${rule}`) }
  })
}

export type LinkedAlert = ReturnType<typeof linkedAlerts>[number]

export type SendCommand = (type: string, parameters?: Record<string, unknown>) => Promise<string>

export const states: Record<string, string> = {
  queued: 'В очереди', delivered: 'Отправлено', pending: 'Ожидает подтверждения',
  applied: 'Подтверждено', rejected: 'Отклонено', expired: 'Истёк срок',
}

export const names: Record<string, string> = {
  firewall_mode: 'Режим Firewall', settings: 'Настройки', filter: 'Фильтрация', policy_sync: 'Сверка политики и DNS',
  policy_create: 'Создание правила', policy_remove: 'Удаление правила', policy_edit: 'Изменение правила',
  confirm_alert: 'Подтверждение тревоги', policy_reorder: 'Порядок правил',
  correct: 'Коррекция тревоги', revoke: 'Отзыв правила', som_cell: 'Сведения о ячейке',
  tcp_start: 'Запись PST', tcp_stop: 'Сохранение PST', som_start: 'Запись SOM', som_stop: 'Сохранение SOM',
  training_cancel: 'Отмена записи',
}
