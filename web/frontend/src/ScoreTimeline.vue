<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'

type Point = { detector: string; score: number; threshold: number; alert: boolean; reason?: string
  timestamp_ns?: string; first_ns?: string; last_ns?: string; closed_ns?: string }
const props = defineProps<{ points: Point[]; first?: string; last?: string; selected: number }>()
const emit = defineEmits<{ select: [index: number] }>()
const canvas = ref<HTMLCanvasElement>()
const zoom = ref(1)
const position = ref(0)
let marks: { x: number; y: number; index: number }[] = []

function timestamp(value?: string) {
  return value && /^-?\d+$/.test(value) ? BigInt(value) : undefined
}

async function draw() {
  await nextTick()
  const context = canvas.value?.getContext('2d')
  if (!context) return
  const bases = props.points.flatMap(point => [timestamp(point.first_ns ?? point.timestamp_ns),
    timestamp(point.closed_ns ?? point.timestamp_ns)]).filter((value): value is bigint => value !== undefined)
  const first = timestamp(props.first) ?? bases.reduce((min, value) => value < min ? value : min, bases[0] ?? 0n)
  const last = timestamp(props.last) ?? bases.reduce((max, value) => value > max ? value : max, first)
  const span = last - first || 1n
  const width = span / BigInt(zoom.value) || 1n
  const left = first + (span - width) * BigInt(position.value) / 100n
  const x = (time?: string) => {
    const value = timestamp(time)
    return value === undefined ? NaN : 75 + Number(value - left) / Number(width) * 880
  }
  marks = []
  context.clearRect(0, 0, 1000, 190)
  context.font = '15px system-ui'
  for (const [lane, name] of ['pst', 'som'].entries()) {
    const top = 12 + lane * 82
    const points = props.points.filter(point => point.detector === name)
    const values = points.flatMap(point => [point.score, point.threshold])
    const max = Math.max(1, ...values)
    const min = Math.min(0, ...values)
    const y = (value: number) => top + 60 - (value - min) / (max - min) * 55
    const color = name === 'pst' ? '#265adb' : '#007f77'
    context.fillStyle = '#f6f8fc'
    context.fillRect(75, top, 880, 64)
    context.strokeStyle = '#dfe5ef'
    context.strokeRect(75, top, 880, 64)
    context.fillStyle = color
    context.fillText(name.toUpperCase(), 10, top + 34)
    context.save()
    context.beginPath()
    context.rect(75, top, 880, 64)
    context.clip()
    if (points.length) {
      context.setLineDash([6, 4])
      context.strokeStyle = color
      context.lineWidth = 1.5
      context.beginPath()
      let level = y(points[0].threshold)
      context.moveTo(75, level)
      for (const point of points) {
        const time = x(point.timestamp_ns ?? point.closed_ns)
        if (!Number.isFinite(time)) continue
        context.lineTo(time, level)
        level = y(point.threshold)
        context.lineTo(time, level)
      }
      context.lineTo(955, level)
      context.stroke()
      context.setLineDash([])
    }
    props.points.forEach((point, index) => {
      if (point.detector !== name) return
      const time = x(point.timestamp_ns ?? point.closed_ns)
      const score = y(point.score)
      if (!Number.isFinite(time)) return
      context.strokeStyle = context.fillStyle = point.alert ? '#cd4228' : color
      context.lineWidth = index === props.selected ? 4 : 2
      if (point.first_ns && point.last_ns) {
        context.beginPath()
        context.moveTo(x(point.first_ns), score)
        context.lineTo(x(point.last_ns), score)
        context.stroke()
      }
      if (point.reason === 'eof' || point.alert) {
        context.strokeRect(time - 3, score - 3, 6, 6)
      } else {
        context.beginPath()
        context.arc(time, score, index === props.selected ? 5 : 3, 0, Math.PI * 2)
        context.fill()
      }
      if (time >= 75 && time <= 955) marks.push({ x: time, y: score, index })
    })
    context.restore()
  }
  context.fillStyle = '#172738'
  context.fillText(`от ${left - first} до ${left + width - first} нс от начала захвата`, 75, 181)
}

function select(event: MouseEvent) {
  const geometry = canvas.value?.getBoundingClientRect()
  if (!geometry) return
  const x = (event.clientX - geometry.left) * 1000 / geometry.width
  const y = (event.clientY - geometry.top) * 190 / geometry.height
  const closest = marks.map(mark => ({ mark, distance: Math.hypot(mark.x - x, mark.y - y) }))
    .sort((a, b) => a.distance - b.distance)[0]
  if (closest && closest.distance < 18) emit('select', closest.mark.index)
}
watch([() => props.points, () => props.selected, () => props.first, () => props.last, zoom, position], draw, { immediate: true })
</script>

<template>
  <div class="timeline">
    <div class="scroll"><canvas ref="canvas" width="1000" height="190" role="img"
            aria-label="Общая шкала времени для оценок PST и SOM текущей страницы" @click="select"></canvas></div>
    <div class="fields">
      <label>Масштаб <input v-model.number="zoom" type="range" min="1" max="40"></label>
      <label>Позиция <input v-model.number="position" type="range" min="0" max="100" :disabled="zoom === 1"></label>
      <button @click="zoom = 1; position = 0">Весь интервал</button>
    </div>
    <p>Пунктир показывает порог. Красный квадрат отмечает тревогу, цветной квадрат без тревоги — конец файла (EOF). Все точки текущей страницы доступны в таблице.</p>
  </div>
</template>
