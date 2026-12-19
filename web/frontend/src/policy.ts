import { filtering, type Rule, type Snapshot } from './device'

export const protocols = ['Любой', 'TCP', 'UDP', 'ICMP']
export function network(value: string) {
  const [ip, prefix = '32', ...extra] = value.split('/')
  const octets = ip.split('.')
  if (extra.length || octets.length !== 4 || !octets.every(s => /^(0|[1-9]\d{0,2})$/.test(s) && Number(s) <= 255)
      || !/^(0|[1-9]\d?)$/.test(prefix) || +prefix > 32) return
  const start = octets.reduce((n, octet) => (n * 256) + Number(octet), 0)
  const size = 2 ** (32 - Number(prefix))
  if (start % size) return
  return {start, end: start + size - 1}
}
function addressConflict(a?: string, b?: string) {
  if (!a || !b || a === b) return true
  const x = network(a), y = network(b)
  return x && y ? x.start <= y.end && y.start <= x.end : a.toLowerCase() === b.toLowerCase()
}
function port(v?:number) { return Number.isInteger(v) ? v : null }
function overlaps(a:Rule,b:Rule) {
  return a.direction === b.direction && (!a.protocol || !b.protocol || a.protocol === b.protocol)
    && addressConflict(a.source,b.source) && addressConflict(a.destination,b.destination)
    && (['source_port','destination_port'] as const).every(k=>port(a[k]) == null || port(b[k]) == null || a[k] === b[k])
}
export function builder(rule:Rule, rows:Rule[], advanced:boolean) {
  const warnings:string[] = []
  for (const address of [rule.source,rule.destination]) {
    if (!address) continue
    if (address.includes('/') && !advanced) return {error:'Обновите службу для работы с подсетями.'}
    if (!network(address) && (address.includes('/') || /^[0-9.]+$/.test(address) || !/^[\p{L}\d][\p{L}\d.-]*$/u.test(address)))
      return {error:'Укажите IPv4, DNS-имя или адрес сети с префиксом от 0 до 32. Пример сети — 192.0.2.0/24.'}
  }
  if (rule.protocol === 3 && (port(rule.source_port)!=null || port(rule.destination_port)!=null))
    return {error:'Уберите порты для ICMP.'}
  for (const other of rows) {
    if (other.rule_id === rule.rule_id || !overlaps(rule,other)) continue
    if (other.protocol === rule.protocol && rule.verdict === other.verdict &&
      port(rule.source_port) === port(other.source_port) && port(rule.destination_port) === port(other.destination_port) &&
      (rule.source || '') === (other.source || '') && (rule.destination || '') === (other.destination || ''))
      return {error:'Дубликат правила ' + other.rule_id + '. Измените существующую запись.'}
    if (rule.verdict !== other.verdict && other.enabled !== false)
      warnings.push('Пересечение с правилом ' + other.rule_id + '. Вердикты различаются. Сработает первое совпадение.')
  }
  return {warnings:warnings.slice(0,5)}
}
export function preview(snapshot:Snapshot | undefined, packet: Rule) {
  if (!packet.source || !packet.destination || !network(packet.source) || !network(packet.destination)
      || packet.source.includes('/') || packet.destination.includes('/')) return 'Введите два IPv4-адреса.'
  if (packet.protocol !== 3 && [packet.source_port,packet.destination_port].some(n=>port(n)==null || n! < 0 || n! > 65535))
    return 'Введите оба порта от 0 до 65535.'
  if (filtering(snapshot) === false) return 'Пропуск · фильтрация выключена'
  if (!filtering(snapshot) || !snapshot?.filter?.policy_ready || snapshot.policy?.issue || !snapshot.policy?.confirmed)
    return 'Недостаточно данных о фильтре и правилах ядра.'
  const input = packet.protocol === 3 ? {...packet,source_port:-1,destination_port:-1} : packet
  const matched = [...snapshot.policy.confirmed,...(snapshot.automatic_rules ?? [])].find(r=>r.enabled !== false && overlaps(r,input))
  if (!matched) return 'Пропуск · нет совпадений'
  return (matched.verdict ? 'Разрешить' : 'Блокировать') + ' · правило ' + matched.rule_id
}
