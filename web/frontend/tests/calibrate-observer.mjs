import { chromium } from '@playwright/test'
import assert from 'node:assert/strict'

const browser = await chromium.launch({ executablePath: process.env.KOHMAR_CHROMIUM })
try {
  const page = await browser.newPage({ offline: true })
  await page.setContent('<output aria-label="Messages"></output>')
  const data = await page.evaluate(() => {
    const target = document.querySelector('output')
    const rows = Array.from({ length: 2000 }, (_, i) => JSON.stringify({ count: i }))
    function trial(observe) {
      let checksum = 0
      const start = performance.now()
      for (const row of rows) {
        const { count } = JSON.parse(row)
        checksum += count
        if (observe) target.textContent = String(count)
      }
      return { observe, checksum, loop_ms: performance.now() - start }
    }
    const trials = []
    for (let pair = -2; pair < 10; pair++) {
      const first = pair % 2 === 0
      const results = [trial(first), trial(!first)]
      if (pair >= 0) trials.push(...results)
    }
    let previous = performance.now()
    const steps = []
    for (let i = 0; i < 100; i++) {
      let next
      do { next = performance.now() } while (previous === next)
      steps.push(next - previous)
      previous = next
    }
    return {
      clock_id: 'renderer-1', session_id: 'observer-1', type: 'performance.now',
      resolution_ms: Math.min(...steps), rows: rows.length, trials, last: target.textContent,
    }
  })
  assert.equal(data.last, String(data.rows - 1))
  assert.ok(data.trials.every(t => t.checksum === data.rows * (data.rows - 1) / 2))
  console.log(JSON.stringify({ chrome: browser.version(), ...data }))
} finally {
  await browser.close()
}
