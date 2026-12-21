<script setup lang="ts">
import { localTime } from '../format'
import { label, type Study } from './studies'
defineProps<{ rows: Study[], selected: string, offset: number, busy: boolean, loading: boolean, comparison: string[] }>()
defineEmits<{ select: [id: string], page: [offset: number], compare: [study: Study] }>()
</script>

<template>
  <section class="panel" aria-label="История исследований">
    <div class="panel-title"><h2>История исследований</h2>
      <button :disabled="loading" @click="$emit('page', offset)">Обновить</button>
    </div>
    <p v-if="!rows.length">{{ loading ? 'Загрузка…' : 'Нет сохранённых исследований.' }}</p>
    <ul class="history" v-else>
      <li v-for="row in rows" :key="row.id" class="study-history-row">
        <button :aria-pressed="selected === row.id" :disabled="busy" @click="$emit('select', row.id)">
          <span>{{ [...new Set(row.request.variants.map(item => item.adapter))].join(' + ') }} ·
            {{ [...new Set(row.request.variants.map(item => item.profile))].join(', ') }}
            <small>{{ localTime(row.created_at) }} · {{ row.id.slice(-8) }}</small>
          </span>
          <span class="tag" :class="row.status">{{ label(row.status) }}</span>
        </button>
        <input type="checkbox" :checked="comparison.includes(row.id)"
          :disabled="comparison.length >= 9 && !comparison.includes(row.id)"
          :aria-label="'Сравнить исследование ' + row.id.slice(-8)" @change="$emit('compare', row)">
      </li>
    </ul>
    <div class="actions" v-if="offset || rows.length === 10">
      <button :disabled="loading || !offset" @click="$emit('page', offset - 10)">Назад</button>
      <button :disabled="loading || rows.length !== 10" @click="$emit('page', offset + 10)">Далее</button>
    </div>
  </section>
</template>

<style scoped>
.study-history-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: .5rem; }
</style>
