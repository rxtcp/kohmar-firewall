<script setup lang="ts">
import { count } from '../format'
import type { NativeReport } from './studies'

defineProps<{ report: NativeReport }>()
const names: Record<string, string> = {
  empty: 'Пустой переход', array: 'Массив', buffer: 'Подготовленный буфер', batch: 'Пакет',
}
</script>

<template>
  <p>Подтверждение внутри JVM агента. Проверено {{ count(report.acknowledged) }} из {{ count(report.planned) }} входов.</p>
  <dl class="facts" v-for="(row, mode) in report.operations" :key="mode" :aria-label="names[mode]">
    <div><dt>Режим</dt><dd>{{ names[mode] }}</dd></div>
    <div><dt>Переходы</dt><dd>{{ count(row.transitions) }}</dd></div>
    <div><dt>Элементы</dt><dd>{{ count(row.elements) }}</dd></div>
    <div><dt>Медиана вызова, нс</dt><dd>{{ count(row.duration.p50) }}</dd></div>
    <div><dt>p95 вызова, нс</dt><dd>{{ count(row.duration.p95) }}</dd></div>
    <div><dt>Среднее на элемент, нс</dt><dd>{{ count(Math.round(row.ns_per_element)) }}</dd></div>
    <div><dt>Скопировано в переходе, байт</dt><dd>{{ count(row.copy_bytes) }}</dd></div>
  </dl>
</template>
