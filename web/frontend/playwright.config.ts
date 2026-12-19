import { defineConfig } from '@playwright/test'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const fixture = process.env.KOHMAR_WEB_FIXTURE_DIR ?? mkdtempSync(join(tmpdir(), 'kohmar-web-'))
process.env.KOHMAR_WEB_FIXTURE_DIR = fixture

export default defineConfig({
  testDir: './tests',
  workers: 1,
  use: {
    baseURL: 'https://127.0.0.1:9443',
    ignoreHTTPSErrors: true,
    launchOptions: { executablePath: process.env.KOHMAR_CHROMIUM },
  },
  webServer: {
    command: 'python3 ../tests/serve_fixture.py',
    url: 'https://127.0.0.1:9443/index.html',
    ignoreHTTPSErrors: true,
    timeout: 240000,
  },
})
