#!/usr/bin/env node
// 校验打包产物：ZIP 根布局、体积上限、WASM 导入/导出与清单一致性。
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import process from 'node:process'

const root = process.cwd()
const pack = JSON.parse(fs.readFileSync(path.join(root, 'pack.json'), 'utf8'))
const wasmJson = JSON.parse(fs.readFileSync(path.join(root, 'wasm.json'), 'utf8'))
const version = pack.version
const zipName = `${pack.id}-${version}-wasm32-unknown-unknown.zip`
const zipPath = path.join(root, zipName)
const wasmName = pack.entry['wasm32-unknown-unknown']

let failed = 0
const ok = (name, detail = '') => console.log(`  ✓ ${name}${detail ? ` — ${detail}` : ''}`)
const bad = (name, detail = '') => { failed++; console.error(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`) }
const check = (cond, name, detail = '') => (cond ? ok(name, detail) : bad(name, detail))

if (!fs.existsSync(zipPath)) {
  bad('ZIP 存在', zipPath)
  process.exit(1)
}
const zipSize = fs.statSync(zipPath).size
check(zipSize <= 24 * 1024 * 1024, 'ZIP ≤ 24 MiB', `${zipSize} bytes`)

const listing = execFileSync('unzip', ['-Z1', zipPath], { encoding: 'utf8' }).trim().split(/\r?\n/)
const expected = new Set(['pack.json', 'wasm.json', wasmName, 'LICENSE'])
for (const entry of listing) {
  if (entry.endsWith('/')) continue
  if (entry.startsWith('assets/')) continue
  check(expected.has(entry), `ZIP 根文件 ${entry}`)
  if (expected.has(entry)) expected.delete(entry)
}
check(expected.size === 0, 'ZIP 含全部必需文件', [...expected].join(', '))

const tmp = fs.mkdtempSync('/tmp/freecode-wasm-')
execFileSync('unzip', ['-q', zipPath, '-d', tmp])
const wasmPath = path.join(tmp, wasmName)
const wasmSize = fs.statSync(wasmPath).size
check(wasmSize <= 16 * 1024 * 1024, 'WASM ≤ 16 MiB', `${wasmSize} bytes`)

let module
try {
  module = new WebAssembly.Module(fs.readFileSync(wasmPath))
} catch (error) {
  bad('WASM 可解析', String(error))
  process.exit(1)
}
ok('WASM 可解析')

const imports = WebAssembly.Module.imports(module)
const wasiImports = imports.filter((item) => /^wasi/.test(item.module))
check(wasiImports.length === 0, '零 WASI 导入', JSON.stringify(wasiImports))
const badImports = imports.filter((item) => item.module !== 'agent2api' || !['call', 'read'].includes(item.name))
check(badImports.length === 0, '仅使用 agent2api.call/read', JSON.stringify(badImports))
const exports = new Set(WebAssembly.Module.exports(module).map((item) => item.name))
for (const name of ['a2a_abi_version', 'a2a_message_limit', 'a2a_alloc', 'a2a_call']) {
  check(exports.has(name), `导出 ${name}`)
}

check(typeof pack.id === 'string' && /^[a-z0-9][a-z0-9-]*$/.test(pack.id), 'pack.id 合法', pack.id)
check(pack.protocol === 1, 'pack.protocol = 1')
check(pack.providers?.length === 1, '单提供商声明', pack.providers?.map((p) => p.id).join(','))
check(wasmJson.abi === 1, 'wasm.abi = 1')
check(wasmJson.verified === false, 'verified 保持 false（未用真实账号验收）')
check(Array.isArray(wasmJson.origins) && wasmJson.origins.length > 0, 'origins 非空', wasmJson.origins?.join(', '))
check(!pack.ui && !listing.some((entry) => entry.startsWith('ui/')), '无自定义 UI 目录')
check(!fs.existsSync(path.join(root, 'dist', 'ui')), 'dist 无 ui 目录')

if (failed > 0) {
  console.error(`\n${failed} 项检查失败`)
  process.exit(1)
}
console.log('\n全部产物检查通过')
