const dateFormat = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'medium' })
export function localTime(iso?: string) {
  if (!iso) return 'Нет данных'
  const value = Date.parse(iso)
  return Number.isFinite(value) ? dateFormat.format(value) : iso
}

export function count(value?: string | number) {
  if (value == null) return '—'
  return /^\d+$/.test(String(value)) ? BigInt(value).toLocaleString('ru-RU') : String(value)
}


const relative = new Intl.RelativeTimeFormat('ru-RU', { numeric: 'auto' })

export function contactAge(iso: string | undefined, now: number) {
  const timestamp = Date.parse(iso ?? '')
  if (!Number.isFinite(timestamp)) return undefined
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000))
  if (seconds >= 86400) return relative.format(-Math.floor(seconds / 86400), 'day')
  if (seconds >= 3600) return relative.format(-Math.floor(seconds / 3600), 'hour')
  if (seconds >= 60) return relative.format(-Math.floor(seconds / 60), 'minute')
  return relative.format(-seconds, 'second')
}
