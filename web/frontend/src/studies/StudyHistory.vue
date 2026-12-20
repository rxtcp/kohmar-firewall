<script setup lang="ts">
import { localTime } from '../format'
import { label, type Study } from './studies'
defineProps<{ rows: Study[], selected: string, offset: number, busy: boolean, loading: boolean }>()
defineEmits<{ select: [id: string], page: [offset: number] }>()
</script>

<template>
  <section class="panel" aria-label="История исследований">
    <div class="panel-title"><h2>История исследований</h2>
      <button :disabled="loading" @click="$emit('page', offset)">Обновить</button>
    </div>
    <p v-if="!rows.length">{{ loading ? 'Загрузка…' : 'Нет сохранённых исследований.' }}</p>
    <ul class="history" v-else>
      <li v-for="row in rows" :key="row.id">
        <button :aria-pressed="selected === row.id" :disabled="busy" @click="$emit('select', row.id)">
          <span>{{ [...new Set(row.request.variants.map(item => item.adapter))].join(' + ') }} ·
            {{ [...new Set(row.request.variants.map(item => item.profile))].join(', ') }}
            <small>{{ localTime(row.created_at) }} · {{ row.id.slice(-8) }}</small>
          </span>
          <span class="tag" :class="row.status">{{ label(row.status) }}</span>
        </button>
      </li>
    </ul>
    <div class="actions" v-if="offset || rows.length === 10">
      <button :disabled="loading || !offset" @click="$emit('page', offset - 10)">Назад</button>
      <button :disabled="loading || rows.length !== 10" @click="$emit('page', offset + 10)">Далее</button>
    </div>
  </section>
</template>
