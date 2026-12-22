<script setup lang="ts">
import { ref, useId, watch } from 'vue'

const props = defineProps<{
  points: { label: string, value: number | null | undefined, text: string, details: string[] }[]
  maximum: number
  ticks: string[]
}>()
const id = useId()
const active = ref<number>()
const pinned = ref(false)

function show(index: number) {
  if (!pinned.value) active.value = index
}

function dismiss() {
  active.value = undefined
  pinned.value = false
}

function leave(event: PointerEvent, index: number) {
  const row = event.currentTarget as HTMLElement
  if (!pinned.value && active.value === index && !row.contains(document.activeElement)) dismiss()
}

function toggle(index: number) {
  if (pinned.value && active.value === index) dismiss()
  else {
    active.value = index
    pinned.value = true
  }
}

watch(() => props.points, dismiss)
</script>

<template>
  <div class="chart">
    <div v-for="(point, index) in points" :key="index" class="chart-row" :class="{ candidate: index === 1 }"
      @pointerleave="leave($event, index)">
      <button v-if="point.value != null" class="chart-bar" type="button" :aria-label="point.label + ' · ' + point.text"
        :aria-describedby="active === index ? id + '-' + index : undefined"
        @pointerenter="show(index)" @focus="show(index)"
        @blur="dismiss" @click="toggle(index)" @keydown.esc.stop="dismiss">
        <span>{{ point.label }}</span>
        <span class="track" aria-hidden="true">
          <span class="fill" :class="{ zero: point.value === 0 }" :style="{ width: point.value / maximum * 100 + '%' }"></span>
        </span>
        <strong>{{ point.text }}</strong>
      </button>
      <p v-else class="chart-bar missing"><span>{{ point.label }}</span><span>{{ point.text }}</span></p>
      <div v-if="active === index" :id="id + '-' + index" class="chart-tooltip" role="tooltip">
        <span v-for="detail in point.details" :key="detail">{{ detail }}</span>
      </div>
    </div>
    <div class="chart-bar chart-axis" aria-hidden="true">
      <span></span><div class="chart-ticks"><span v-for="(tick, index) in ticks" :key="index">{{ tick }}</span></div><span></span>
    </div>
  </div>
</template>

<style scoped>
.chart { min-width: 0; --chart-columns: minmax(5.5rem, 1fr) minmax(3.5rem, 4fr) minmax(3.8rem, 1fr) }
.chart-row { position: relative; --bar: var(--comparison-control) }
.chart-row.candidate { --bar: var(--comparison-candidate) }
.chart-bar {
  display: grid; grid-template-columns: var(--chart-columns); gap: .45rem;
  width: 100%; align-items: center; padding: .3rem 0;
  border: 0; border-radius: 6px; background: transparent; text-align: start; font-size: .83rem;
}
.chart-bar:hover:enabled { color: var(--ink); background: #f3f5fd }
.chart-bar strong { text-align: end; font-variant-numeric: tabular-nums }
.track { position: relative; background: #edf0f7; border-radius: 4px; height: .85rem }
.fill { display: block; height: 100%; border-radius: 4px; background: var(--bar) }
.fill.zero { position: absolute; inset: 0 auto 0 0; border-inline-start: 2px solid var(--bar) }
.missing span:last-child { grid-column: 2 / -1; color: var(--muted); font-weight: 400 }
.chart-axis { padding: .15rem 0 0; color: var(--muted); font-size: .71rem }
.chart-ticks { display: flex; justify-content: space-between; gap: .25rem; font-variant-numeric: tabular-nums }
.chart-tooltip {
  position: absolute; z-index: 2; inset-inline-start: 12%; top: 100%; width: fit-content; max-width: 88%;
  display: grid; gap: .2rem; background: #17243b; color: white;
  box-shadow: 0 3px 12px #17243b38; padding: .6rem .8rem; border-radius: 8px; font-size: .81rem;
}
@media (max-width: 475px) {
  .chart { --chart-columns: minmax(4.5rem, 1fr) minmax(3.3rem, 2fr) minmax(3.4rem, 1fr) }
  .chart-ticks span:nth-child(even) { display: none }
}
</style>
