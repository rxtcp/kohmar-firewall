import { count } from './format'

const datasetNames = new Map([['ciciot2023', 'CICIoT2023'], ['iot23', 'IoT-23']])
const unitNames = new Map([
  ['original scenario (any alert across capture chunks)', 'Исходный сценарий, тревога в любой его части'],
  ['uniquely matched IPv4 TCP flow (maximum score)', 'Однозначно сопоставленный IPv4 TCP-поток'],
  ['clean ADS window', 'Полностью размеченное окно ADS одного класса'],
])
const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })

export function datasetName(value: string) { return datasetNames.get(value) ?? value }
export function unitName(value: string) { return unitNames.get(value) ?? value }

export function seconds(duration: bigint | undefined) {
  if (duration === undefined) return '—'
  if (duration > 0n && duration < 1_000_000_000n) return count(duration.toString()) + ' нс'
  return number.format(Number(duration) / 1e9) + ' с'
}
