#!/usr/bin/env node
// 真实上游冒烟测试（无需 freecode 账号）：
//   1. login.start → 真实 POST https://auth.freecode.sh/api/auth/device/code
//   2. 等一个 interval 后 login.poll → 真实 POST /api/auth/oauth2/token
// 若插件的 DPoP 证明/请求头格式不被上游接受，第二步会返回 invalid_dpop_proof 而不是
// authorization_pending。测试会打印 user_code，但不会、也无法完成授权。
//
// 用法：node tools/live-smoke.mjs path/to/freecode.wasm

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import process from 'node:process'

const wasmPath = process.argv[2]
if (!wasmPath) {
  console.error('usage: node tools/live-smoke.mjs <freecode.wasm>')
  process.exit(2)
}

let failed = 0
const pass = (name, detail = '') => console.log(`  ✓ ${name}${detail ? ` — ${detail}` : ''}`)
const fail = (name, detail = '') => { failed++; console.error(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`) }
const check = (cond, name, detail = '') => (cond ? pass(name, detail) : fail(name, detail))

const b64 = (buf) => Buffer.from(buf).toString('base64')
const unb64 = (str) => Buffer.from(str, 'base64')
let now = Date.now()
let memory = null
let pendingReply = null
let pluginStates = new Map()

function curl(method, url, headers, bodyBuffer) {
  const headerLines = Object.entries(headers).map(([k, v]) => `${k}: ${v}`)
  const args = ['-sS', '-m', '25', '-i', '-X', method, ...headerLines.flatMap((line) => ['-H', line])]
  if (bodyBuffer && bodyBuffer.length > 0) {
    // 本测试只有 ASCII 表单与 JSON 请求体。
    args.push('--data-binary', bodyBuffer.toString('utf8'))
  }
  args.push(url)
  let raw
  try {
    raw = execFileSync('curl', args, { encoding: 'buffer', maxBuffer: 8 * 1024 * 1024 })
  } catch (error) {
    if (error.stdout) raw = error.stdout
    else throw new Error(`curl 失败: ${error.message}`)
  }
  const text = raw
  let split = -1
  for (const marker of ['\r\n\r\n', '\n\n']) {
    split = text.indexOf(marker)
    if (split >= 0) break
  }
  if (split < 0) throw new Error('curl 响应缺少头部')
  const markerLength = text[split] === 0x0d ? 4 : 2
  const head = text.subarray(0, split).toString('latin1')
  const body = text.subarray(split + markerLength)
  const lines = head.split(/\r?\n/)
  const status = Number((lines[0].match(/HTTP\/[\d.]+ (\d+)/) || [])[1] || 0)
  const hmap = {}
  const rawHeaders = []
  for (const line of lines.slice(1)) {
    const index = line.indexOf(':')
    if (index <= 0) continue
    const name = line.slice(0, index).trim().toLowerCase()
    const value = line.slice(index + 1).trim()
    rawHeaders.push([name, value])
    hmap[name] = value
  }
  return { status, headers: hmap, headers_raw: rawHeaders, body }
}

function handleHost(method, params) {
  switch (method) {
    case 'clock.now':
      return now
    case 'clock.sleep':
      now += params.milliseconds || 0
      return null
    case 'random.bytes':
      return crypto.randomBytes(params.length).toString('base64')
    case 'runtime.platform':
      return 'mac'
    case 'settings.get':
      return null
    case 'state.get': {
      const key = `${params.scope}:${params.key}`
      const entry = pluginStates.get(key)
      return entry
        ? { revision: entry.revision, schema: entry.schema, value: entry.value, compatible: true }
        : { revision: 0, schema: params.schema, value: null, compatible: true }
    }
    case 'state.compare_exchange': {
      const key = `${params.scope}:${params.key}`
      const entry = pluginStates.get(key)
      const revision = entry ? entry.revision : 0
      if (revision !== params.revision) return { updated: false, revision }
      const next = { revision: revision + 1, schema: params.schema, value: params.value }
      pluginStates.set(key, next)
      return { updated: true, revision: next.revision }
    }
    case 'http.open': {
      const method = String(params.method || 'GET').toUpperCase()
      const url = String(params.url)
      const headers = params.headers || {}
      const body = params.body ? unb64(params.body) : Buffer.alloc(0)
      const res = curl(method, url, headers, body)
      const id = `live_${Math.random().toString(36).slice(2)}`
      pluginStates.set(id, { ...res, chunks: [res.body] })
      return { id, status: res.status, headers: res.headers, headers_raw: res.headers_raw }
    }
    case 'http.read': {
      const entry = pluginStates.get(params.id)
      if (!entry || entry.chunks.length === 0) return { done: true }
      return { done: false, data: b64(entry.chunks.shift()) }
    }
    default:
      throw Object.assign(new Error(`未模拟的宿主方法 ${method}`), { code: 'unsupported' })
  }
}

const imports = {
  agent2api: {
    call(ptr, len) {
      const text = Buffer.from(new Uint8Array(memory.buffer, ptr, len)).toString('utf8')
      const frame = JSON.parse(text)
      let reply
      try {
        reply = { result: handleHost(frame.method, frame.params) }
      } catch (error) {
        reply = { error: { message: error.message, code: error.code } }
      }
      pendingReply = Buffer.from(JSON.stringify(reply))
      return pendingReply.length
    },
    read(ptr, capacity) {
      if (capacity < pendingReply.length) throw new Error('host_read 缓冲区不足')
      new Uint8Array(memory.buffer, ptr, pendingReply.length).set(pendingReply)
      return pendingReply.length
    },
  },
}

const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), imports)
memory = instance.exports.memory

function callPlugin(method, params = {}) {
  const input = Buffer.from(JSON.stringify({ method, params }), 'utf8')
  const inPtr = instance.exports.a2a_alloc(input.length)
  new Uint8Array(memory.buffer, inPtr, input.length).set(input)
  const ret = instance.exports.a2a_call(inPtr, input.length)
  const packed = typeof ret === 'bigint' ? ret : BigInt(ret)
  const length = Number(packed >> 32n)
  const outPtr = Number(packed & 0xffffffffn)
  const frame = JSON.parse(Buffer.from(new Uint8Array(memory.buffer, outPtr, length)).toString('utf8'))
  return frame.error ? { ok: false, error: frame.error } : { ok: true, result: frame.result }
}

console.log('\n真实 freecode 上游冒烟测试')
const start = callPlugin('login.start', { flow: 'live-flow', payload: { methodIndex: 0, locale: 'zh-CN' } })
check(start.ok, 'login.start 调用真实 device/code 成功', start.ok ? '' : JSON.stringify(start.error))
if (start.ok) {
  const url = start.result?.url || ''
  const userCode = (url.match(/user_code=([^&]+)/) || [])[1] || (start.result?.instructions || '').match(/[A-Z0-9]{4,}-?[A-Z0-9]{4,}/)?.[0] || ''
  check(url.startsWith('https://freecode.sh/activate'), '返回真实授权页 URL', url)
  check(userCode.length > 0, '返回真实 user_code', userCode)
  check(start.result?.poll_interval_ms >= 1000, '真实 poll 间隔', String(start.result?.poll_interval_ms))

  // 等一个轮询间隔，真实兑换一次：预期 400 authorization_pending（说明 DPoP proof 被接受）。
  await new Promise((resolve) => setTimeout(resolve, Math.min(6000, (start.result?.poll_interval_ms || 5000) + 200)))
  now += 10_000
  const poll = callPlugin('login.poll', { flow: 'live-flow', payload: { locale: 'zh-CN' } })
  check(poll.ok, 'login.poll 调用真实 token 端点成功', poll.ok ? '' : JSON.stringify(poll.error))
  const state = poll.result?.state
  check(state === 'pending', '真实 token 端点接受 DPoP proof 并返回 authorization_pending（pending）', JSON.stringify(poll.result))
  // 取消，避免残留登录状态
  const cancel = callPlugin('login.cancel', {})
  check(cancel.ok, 'login.cancel 清理流程')
} else {
  fail('后续冒烟步骤', 'login.start 未成功')
}

console.log('')
if (failed > 0) {
  console.error(`✗ ${failed} 项冒烟检查失败`)
  process.exit(1)
}
console.log('✓ 真实上游冒烟测试通过')
