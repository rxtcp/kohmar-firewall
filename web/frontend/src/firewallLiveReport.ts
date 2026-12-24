type Outcome = 'delivered' | 'blocked' | 'undetermined'
type Ratio = { value: number | null; reason: string | null }
type Rate = Ratio & { span_ns?: string | null }
type Message = {
  id: string; traffic: 'ordinary' | 'target'; outcome: Outcome; reason: string | null; evidence: number[]
  chain: { alert_id?: string; rule_id?: number | null; command_id?: string; applied?: boolean; reason?: string } | null
}
export type FirewallRun = {
  kind: 'firewall_live'; format_version: 1; run_id: string; status: 'complete' | 'partial' | 'failed' | 'interrupted'
  failure: string | null; mode: 'monitoring' | 'fixed' | 'automatic'; retry_of?: string | null
  environment: { kind: 'fixture' | 'vm'; kernel: string; revision: string }
  totals: Record<Outcome, number> & { sent: number; planned: number }
  ordinary: { blocked: number; known: number; planned: number }
  metrics: { ordinary_block_rate: Ratio; ordinary_coverage: Ratio; rule_apply_delay: { median_ns: number | null; measured: number }
    offer_rate: Rate; delivery_rate?: Rate }
  losses: { value: Record<string, number> | null; reason: string | null; span_ns?: string }
  artifacts: { observations: { path: string; sha256: string } }
  messages: Message[]
  ignored_old_boot: number; conflicting_observations: number
  dataset_metrics?: { path: string; sha256: string } | null
}
export type FirewallComparison = {
  kind: 'firewall_live_comparison'; format_version: 1; compatible: boolean; reason: string | null
  control: string; candidate: string; factor: string
  delta: { ordinary_block_rate_pp: number | null } | null
  interval: { bounds_pp: [number, number] | null; pairs: number; reason: string | null } | null
}

const integer = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const finite = (value: unknown) => typeof value === 'number' && Number.isFinite(value)
const numeric = (value: unknown) => value === null || finite(value)
const name = (value: unknown) => typeof value === 'string' && /^[a-zA-Z0-9_.-]{1,96}$/.test(value)
const hash = (value: unknown) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)
const duration = (value: unknown) => value == null || typeof value === 'string' && /^\d{1,20}$/.test(value)
const rate = (value?: Rate) => numeric(value?.value) && duration(value?.span_ns)
const outcomes = ['delivered', 'blocked', 'undetermined'] as const

function validRun(run: FirewallRun) {
  return name(run.run_id) && ['complete', 'partial', 'failed', 'interrupted'].includes(run.status) &&
    ['monitoring', 'fixed', 'automatic'].includes(run.mode) &&
    ['fixture', 'vm'].includes(run.environment?.kind) && name(run.environment.kernel) && name(run.environment.revision) &&
    run.totals && [...outcomes, 'sent', 'planned'].every(key => integer(run.totals[key as keyof FirewallRun['totals']])) &&
    outcomes.reduce((sum, key) => sum + run.totals[key], 0) === run.totals.planned &&
    run.totals.sent <= run.totals.planned &&
    run.ordinary && [run.ordinary.blocked, run.ordinary.known, run.ordinary.planned].every(integer) &&
    run.ordinary.blocked <= run.ordinary.known && run.ordinary.known <= run.ordinary.planned &&
    numeric(run.metrics?.ordinary_block_rate?.value) && numeric(run.metrics?.ordinary_coverage?.value) &&
    numeric(run.metrics?.rule_apply_delay?.median_ns) && integer(run.metrics?.rule_apply_delay?.measured) &&
    rate(run.metrics?.offer_rate) && (!run.metrics.delivery_rate || rate(run.metrics.delivery_rate)) && run.losses &&
    duration(run.losses.span_ns) &&
    (run.losses.value === null || Object.values(run.losses.value ?? {}).every(integer)) &&
    run.artifacts?.observations?.path === 'firewall-observations.jsonl' && hash(run.artifacts.observations.sha256) &&
    (!run.dataset_metrics || run.dataset_metrics.path === 'metrics.json' && hash(run.dataset_metrics.sha256)) &&
    Array.isArray(run.messages) && run.messages.length === run.totals.planned && run.messages.length <= 4096 &&
    new Set(run.messages.map(message => message?.id)).size === run.messages.length &&
    run.messages.every(message => message && name(message.id) && ['ordinary', 'target'].includes(message.traffic) &&
      outcomes.includes(message.outcome) && Array.isArray(message.evidence) &&
      (message.chain?.command_id === undefined || name(message.chain.command_id)) &&
      message.evidence.every(line => integer(line) && line > 0))
}

export function readFirewallReport(value: unknown): FirewallRun | FirewallComparison {
  const report = value as FirewallRun | FirewallComparison | null
  if (report?.format_version === 1) {
    if (report.kind === 'firewall_live' && validRun(report)) return report
    if (report.kind === 'firewall_live_comparison' && name(report.control) && name(report.candidate) &&
        name(report.factor) && typeof report.compatible === 'boolean' &&
        (!report.compatible || (numeric(report.delta?.ordinary_block_rate_pp) && report.interval &&
          integer(report.interval.pairs) && (report.interval.bounds_pp === null ||
          Array.isArray(report.interval.bounds_pp) && report.interval.bounds_pp.length === 2 && report.interval.bounds_pp.every(finite)))))
      return report
  }
  throw new Error('Повреждённый или неподдерживаемый отчёт стенда Firewall.')
}
