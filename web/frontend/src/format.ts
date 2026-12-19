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
