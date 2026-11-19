/* Seed a private npm cache from verified lockfile archives. Install the original lock offline. */
import { execFileSync } from 'node:child_process'
import { createReadStream, existsSync, readFileSync, mkdtempSync } from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'

if (existsSync('node_modules')) throw new Error('A fresh dependency directory is required')
const folder = path.resolve(process.argv[2])
const bin = path.dirname(process.execPath)
const npmCli = [path.join(bin, 'node_modules/npm/bin/npm-cli.js'),
  path.resolve(bin, '../lib/node_modules/npm/bin/npm-cli.js')].find(existsSync)
if (!npmCli) throw new Error('Use a standard Node installation with npm')
const cache = process.env.npm_config_cache || mkdtempSync(path.resolve('.onus-npm-cache-'))
const npm = args => execFileSync(process.execPath, [npmCli, ...args, '--offline', '--cache', cache], {stdio:'inherit'})
const archives = new Set()
for (const entry of Object.values(JSON.parse(readFileSync('package-lock.json', 'utf8')).packages)) {
  if (!entry.resolved) continue
  if (entry.os && !entry.os.includes(process.platform) || entry.cpu && !entry.cpu.includes(process.arch)) continue
  const [algorithm, value] = entry.integrity.split('-')
  if (algorithm !== 'sha512') throw new Error('Expected lockfile SHA-512')
  const digest = Buffer.from(value, 'base64').toString('hex')
  const archive = path.join(folder, digest + '.tgz')
  if (archives.has(archive)) continue
  const hash = createHash('sha512')
  for await (const block of createReadStream(archive)) hash.update(block)
  if (hash.digest('hex') !== digest) throw new Error('Archive integrity mismatch')
  archives.add(archive)
}
const files = Array.from(archives)
for (let i = 0; i < files.length; i += 6) npm(['cache', 'add', ...files.slice(i, i + 6)])
npm(['ci', '--no-audit', '--no-fund', '--maxsockets=3'])
