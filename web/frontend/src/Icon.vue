<script setup lang="ts">
defineProps<{ name: string; size?: number }>()
const paths: Record<string, string> = {
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  alert: 'M10.3 4a2 2 0 0 1 3.4 0l8 14a2 2 0 0 1-1.7 3H4a2 2 0 0 1-1.7-3z M12 9v4m0 4h.01',
  shield: 'M12 2 3.5 5v6q0 7 8.5 11 8.5-4 8.5-11V5z M8.5 11.5l2.5 2.6 4.8-5.2',
  settings: 'M3 6h6m4 0h8M3 18h9m4 0h5M3 12h1m4 0h13M9 6a2 2 0 1 0 4 0 2 2 0 1 0-4 0 M4 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0 M12 18a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
  som: 'm7 3 5 3v6l-5 3-5-3V6z M12 6l5-3 5 3v6l-5 3-5-3 M7 15v4l5 3 5-3v-4',
  experiments: 'M8 3h8m-6 0v6l-6.5 10Q3 21 5 21h14q2 0 1.5-2L14 9V3 M7 14h10',
  commands: 'M5 4h14v17H5z M9 2h6v4H9z M9 11h6m-6 5h4',
  device: 'M3 3h18v7H3z M3 14h18v7H3z M7 6.5h.2M7 17.5h.2',
  help: 'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0 M9 9a3 3 0 1 1 4.6 2.5Q12 12.4 12 14m0 3h.01',
  refresh: 'M4 10A8.3 8.3 0 0 1 18 6l2 2m0-5v5h-5 M20 14A8.3 8.3 0 0 1 6 18l-2-2m0 5v-5h5',
  menu: 'M3 6h18M3 12h18M3 18h18',
  close: 'M5 5l14 14M19 5 5 19',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  next: 'm9 6 6 6-6 6',
  down: 'm6 9 6 6 6-6',
  clock: 'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0 M12 6v6l4 2',
  capture: 'M12 3v12m-5-5 5 5 5-5 M4 15v5h16v-5',
  packets: 'm12 2 9 5-9 5-9-5z M3 12l9 5 9-5 M3 17l9 5 9-5',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  filter: 'M3 4h18l-7 9v6l-4 2v-8z',
  loss: 'M3 6l7 7 4-4 7 8m-6 0h6v-6',
  check: 'm4 12 5 5 11-11',
  plus: 'M4 12h16M12 4v16',
  power: 'M12 2v10 M6.2 5.3a9 9 0 1 0 11.6 0',
  play: 'M6 4v16l13-8z',
  back: 'm10 5-7 7 7 7M3 12h18',
  search: 'M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0 M15 15l6 6',
}
</script>

<template>
  <svg :width="size ?? 19" :height="size ?? 19" viewBox="0 0 24 24" fill="none" stroke="currentColor"
       stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path :d="paths[name]" />
  </svg>
</template>
