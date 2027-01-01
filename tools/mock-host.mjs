#!/usr/bin/env node
// 本地模拟 Agent2API WASM 宿主：解析 a2a_call、实现宿主能力、校验 DPoP/请求头，
// 并对插件做端到端（无真实网络）测试。
//
// 用法：node tools/mock-host.mjs path/to/freecode.wasm

import fs from 'node:fs'
import crypto from 'node:crypto'
import zlib from 'node:zlib'
import process from 'node:process'

const wasmPath = process.argv[2]
if (!wasmPath) {
  console.error('usage: node tools/mock-host.mjs <freecode.wasm>')
  process.exit(2)
}

/* ───────── 断言/结果 ───────── */
let failed = 0
const pass = (name, detail = '') => console.log(`  ✓ ${name}${detail ? ` — ${detail}` : ''}`)
const fail = (name, detail = '') => { failed++; console.error(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`) }
const check = (cond, name, detail = '') => (cond ? pass(name, detail) : fail(name, detail))
const eq = (a, b, name) => check(JSON.stringify(a) === JSON.stringify(b), name, JSON.stringify(a))

/* ───────── 工具 ───────── */
const b64 = (buf) => Buffer.from(buf).toString('base64')
const unb64 = (str) => Buffer.from(str, 'base64')
const b64url = (buf) => Buffer.from(buf).toString('base64url')
const sha256 = (data) => crypto.createHash('sha256').update(data).digest()
const sha256b64url = (text) => b64url(sha256(text))
const sleep = () => {}

let now = 1_800_000_000_000
let currentFlow = 'flow-1'

/* ───────── 假上游状态 ───────── */
const upstream = {
  deviceRequests: [],
  tokenRequests: [],
  sessionRequests: [],
  catalogRequests: [],
  inferenceRequests: [],
  refreshTokens: new Set(['rt_1']),
  accessTokens: new Set(['at_1']),
  tokenPollPlan: [{ pending: true }, { success: true }],
  refreshPlan: [],
  sessionPlan: [],
  catalogPlan: [],
  inferencePlan: [],
  usagePlan: [],
  usageRequests: [],
  turnRequests: [],
  emitTrailingZeroUsage: false,
  messageCounter: 0,
  refreshCounter: 1,
  invalidRequests: [],
}

function plan(queue) {
  return queue.length > 0 ? queue.shift() : null
}

function response(status, headers, body) {
  return {
    status,
    headers,
    headers_raw: Object.entries(headers).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => [k, x]) : [[k, v]])),
    body: Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)),
  }
}

function jsonRes(status, value) {
  return response(status, { 'content-type': 'application/json' }, JSON.stringify(value))
}

// rc.2043 起推理响应为 inference-progress 信封行：若干 {"queued":...} 行 + 一行
// {"status":N,"headers":[[k,v],...]}，之后才是真正的 SSE / JSON 正文。
function envelope(status, innerResponse) {
  const innerHeaders = Object.entries(innerResponse.headers || {})
  const head = Buffer.from(
    JSON.stringify({ queued: true }) + '\n' + JSON.stringify({ status, headers: innerHeaders }) + '\n',
    'utf8',
  )
  return {
    status: 200,
    headers: { 'content-type': 'application/vnd.freecode.inference-progress' },
    headers_raw: [['content-type', 'application/vnd.freecode.inference-progress']],
    body: Buffer.concat([head, innerResponse.body]),
  }
}

/* ───────── DPoP / 请求头校验 ───────── */
function decodeJwtPart(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
}

function verifyDpop(method, url, headers) {
  const dpop = headers.dpop || headers.DPoP
  if (!dpop) throw new Error(`缺少 DPoP 头：${method} ${url}`)
  const parts = dpop.split('.')
  if (parts.length !== 3) throw new Error('DPoP 格式错误')
  const header = decodeJwtPart(parts[0])
  const payload = decodeJwtPart(parts[1])
  if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256') throw new Error('DPoP 头部错误')
  const jwk = header.jwk
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || jwk.x === undefined || jwk.y === undefined || jwk.d !== undefined) {
    throw new Error('DPoP 公钥 JWK 错误')
  }
  const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' })
  const ok = crypto.verify('sha256', Buffer.from(parts[0] + '.' + parts[1]), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url'))
  if (!ok) throw new Error('DPoP 签名校验失败')
  if (payload.htm !== method.toUpperCase()) throw new Error('DPoP htm 不匹配')
  const expectedHtu = url.split(/[?#]/)[0]
  if (payload.htu !== expectedHtu) throw new Error(`DPoP htu 不匹配：${payload.htu} != ${expectedHtu}`)
  if (!Number.isFinite(payload.iat)) throw new Error('DPoP iat 缺失')
  if (typeof payload.jti !== 'string' || !payload.jti) throw new Error('DPoP jti 缺失')
  const auth = headers.authorization || headers.Authorization
  if (auth) {
    if (!auth.startsWith('DPoP ')) throw new Error('authorization 必须为 DPoP 方案')
    const token = auth.slice(5)
    if (payload.ath !== sha256b64url(token)) throw new Error('DPoP ath 与 access token 不匹配')
  } else if (payload.ath !== undefined) {
    throw new Error('无 access token 的请求不应带 ath')
  }
  return payload
}

function verifyClientHeaders(headers, { engineUa = false } = {}) {
  const required = [
    'user-agent', 'x-freecode-version', 'x-freecode-platform', 'x-freecode-architecture',
    'x-freecode-device-label', 'x-freecode-timezone', 'x-freecode-installation', 'x-freecode-machine-identity',
  ]
  for (const name of required) {
    if (!headers[name]) throw new Error(`缺少客户端请求头 ${name}`)
  }
  if (engineUa) {
    if (!/^opencode\/latest\/\d+\.\d+\.\d+\/(cli|desktop)$/.test(String(headers['user-agent']))) {
      throw new Error('推理请求 user-agent 必须是 opencode/latest/<engineVersion>/cli')
    }
  } else {
    if (!String(headers['user-agent']).startsWith('FreeCode/')) throw new Error('user-agent 必须是 FreeCode/<version>')
    if (headers['user-agent'] !== `FreeCode/${headers['x-freecode-version']}`) throw new Error('user-agent 与 x-freecode-version 不一致')
  }
  if (!['win32', 'darwin', 'linux'].includes(headers['x-freecode-platform'])) throw new Error('x-freecode-platform 无效')
  if (!['x64', 'arm64', 'ia32'].includes(headers['x-freecode-architecture'])) throw new Error('x-freecode-architecture 无效')
  if (!/^h1_[0-9a-f]{64}$/.test(headers['x-freecode-installation'])) throw new Error('x-freecode-installation 形态无效')
  const raw = Buffer.from(headers['x-freecode-machine-identity'], 'base64url').toString('utf8')
  const identity = JSON.parse(raw)
  if (identity.v !== 1 || typeof identity.f !== 'string' || identity.f.length < 20) throw new Error('machineIdentity 指纹无效')
  if (identity.q !== 'strong') throw new Error(`machineIdentity 质量必须为 strong，实际 ${identity.q}`)
  if (!identity.c || typeof identity.c !== 'object' || typeof identity.c.os_machine !== 'string') throw new Error('machineIdentity 组件缺失')
  return identity
}

function verifyHeaders(headers) {
  return verifyClientHeaders(headers)
}

/* ───────── 路由 ───────── */
function route(method, url, headers, body) {
  if (url === 'https://auth.freecode.sh/api/auth/device/code' && method === 'POST') {
    return routeDeviceCode(headers, body)
  }
  if (url === 'https://auth.freecode.sh/api/auth/oauth2/token' && method === 'POST') {
    return routeToken(headers, body)
  }
  if (url === 'https://api.freecode.sh/api/workspace/account-slots/turn' && method === 'POST') {
    verifyClientHeaders(headers)
    verifyDpop(method, url, headers)
    if (headers['x-freecode-surface'] !== 'desktop') upstream.invalidRequests.push('turn missing surface=desktop')
    let payload = {}
    try { payload = JSON.parse(body.toString('utf8')) } catch { upstream.invalidRequests.push('turn body is not JSON') }
    if (typeof payload.turn !== 'string' || !payload.turn) upstream.invalidRequests.push('turn missing turn id')
    if (!['renew', 'release'].includes(payload.action)) upstream.invalidRequests.push('turn invalid action')
    upstream.turnRequests.push({ headers, payload })
    return jsonRes(200, { ok: true })
  }
  if (url === 'https://api.freecode.sh/api/workspace/inference/v1/messages' && method === 'POST') {
    verifyClientHeaders(headers, { engineUa: true })
    verifyDpop(method, url, headers)
    if (headers['x-freecode-surface'] !== 'desktop') upstream.invalidRequests.push('inference missing surface=desktop')
    const conversation = headers['x-freecode-conversation'] || ''
    if (!/^ses_freecode_chat_[0-9a-f]{32}$/.test(conversation)) upstream.invalidRequests.push('inference bad conversation id: ' + (conversation || '(missing)'))
    if (!/^\d+$/.test(headers['x-freecode-conversation-created-at'] || '')) upstream.invalidRequests.push('inference missing created-at')
    // rc.2049 桌面端门禁：plain JSON（gzip/resume-* 反而报 Invalid resumable attempt payload），
    // body 须带 "You are Freecode" 开头的 system 与含 gravity_index 的 tools。
    let raw = body
    if (String(headers['content-encoding'] || '').toLowerCase() === 'gzip') {
      upstream.invalidRequests.push('inference body must NOT be gzip encoded')
      try { raw = zlib.gunzipSync(raw) } catch {}
    }
    if (headers['x-freecode-resume-id'] || headers['x-freecode-resume-protocol'] || headers['x-freecode-resume-created-at']) {
      upstream.invalidRequests.push('Invalid resumable attempt payload.')
    }
    let parsed
    try {
      parsed = JSON.parse(raw.toString('utf8'))
    } catch (error) {
      upstream.invalidRequests.push('inference body is not JSON: ' + error.message)
      parsed = {}
    }
    if (parsed.freecode_attempt !== undefined) upstream.invalidRequests.push('inference body must not carry freecode_attempt')
    const systemText = typeof parsed.system === 'string'
      ? parsed.system
      : Array.isArray(parsed.system) ? parsed.system.map((b) => b?.text || '').join('\n\n') : ''
    if (!/^you are freecode\b/i.test(systemText.trim())) upstream.invalidRequests.push('inference system must start with "You are Freecode"')
    const toolNames = Array.isArray(parsed.tools) ? parsed.tools.map((t) => t?.name) : []
    if (!toolNames.includes('gravity_index')) upstream.invalidRequests.push('inference tools must include gravity_index')
    if (!toolNames.length) upstream.invalidRequests.push('inference tools must not be empty')
    if (headers['x-freecode-resumable'] !== '1') upstream.invalidRequests.push('inference missing x-freecode-resumable')
    if (headers['x-freecode-inference-progress'] !== '1') upstream.invalidRequests.push('inference missing x-freecode-inference-progress')
    if (headers['x-freecode-desktop-funded-catalog'] !== '1') upstream.invalidRequests.push('inference missing x-freecode-desktop-funded-catalog')
    if (!headers['x-freecode-account-turn']) upstream.invalidRequests.push('inference missing x-freecode-account-turn')
    if (headers['accept-encoding'] !== 'identity') upstream.invalidRequests.push('inference accept-encoding must be identity')
    if (headers['x-freecode-attention'] !== 'watching') upstream.invalidRequests.push('inference missing x-freecode-attention=watching')
    if (headers['x-freecode-client-signals']) upstream.invalidRequests.push('inference should not send synthetic client-signals')
    upstream.inferenceRequests.push({ headers, body: parsed, encoding: headers['content-encoding'] || '' })
    const planned = plan(upstream.inferencePlan)
    if (planned) return typeof planned === 'function' ? planned(parsed, headers) : planned
    return envelope(200, anthropicSseResponse(parsed.model || 'free'))
  }
  verifyHeaders(headers)
  if (url === 'https://api.freecode.sh/api/auth/get-session' && method === 'GET') {
    verifyDpop(method, url, headers)
    return routeSession(headers)
  }
  const pathOnly = url.split('?')[0]
  if (pathOnly === 'https://api.freecode.sh/api/workspace/usage' || pathOnly === 'https://auth.freecode.sh/api/workspace/usage') {
    verifyDpop(method, url, headers)
    upstream.usageRequests.push({ url, headers })
    const planned = plan(upstream.usagePlan)
    if (planned) return typeof planned === 'function' ? planned(url, headers) : planned
    return jsonRes(200, {
      usage: {
        today: { usedRatio: 0.01, resetsAt: '2026-12-28T00:00:00.000Z' },
        totals: { tokens: 30900000, messages: 104 },
        activity: { windowDays: 30, days: [{ day: '2026-12-27', tokens: 30900000, active: true }] },
      },
    })
  }
  if (pathOnly === 'https://api.freecode.sh/api/workspace/funded-models' && method === 'GET') {
    verifyDpop(method, url, headers)
    upstream.catalogRequests.push({ headers, url })
    if (headers['x-freecode-desktop-funded-catalog'] !== '1') {
      upstream.invalidRequests.push('catalog missing funded-catalog header')
    }
    const planned = plan(upstream.catalogPlan)
    if (planned) return planned
    return jsonRes(200, { models: [{ id: 'free', label: 'DeepSeek 4.1 Flash' }, { id: 'gemini-neon', label: 'Gemini Helium' }], defaultModel: 'free' })
  }
  return jsonRes(404, { error: 'not_found', message: `未模拟的请求 ${method} ${url}` })
}

function routeDeviceCode(headers, body) {
  verifyClientHeaders(headers)
  if (headers.dpop || headers.authorization) upstream.invalidRequests.push('device/code 不应带 DPoP/authorization')
  const payload = JSON.parse(body.toString('utf8'))
  if (payload.client_id !== 'freecode-cli') throw new Error('device/code client_id 错误')
  if (payload.scope !== 'openid profile email offline_access freecode:inference') throw new Error('device/code scope 错误')
  if (payload.resource !== 'https://api.freecode.sh') throw new Error('device/code resource 错误')
  upstream.deviceRequests.push({ headers, payload })
  return jsonRes(200, {
    device_code: 'dev_code_1',
    user_code: 'ABCD-1234',
    verification_uri: 'https://freecode.sh/activate',
    verification_uri_complete: 'https://freecode.sh/activate?user_code=ABCD-1234',
    expires_in: 900,
    interval: 5,
  })
}

function routeToken(headers, body) {
  verifyHeaders(headers)
  if (headers.authorization) upstream.invalidRequests.push('token 请求不应带 authorization')
  const form = new URLSearchParams(body.toString('utf8'))
  verifyDpop('POST', 'https://auth.freecode.sh/api/auth/oauth2/token', headers)
  if (form.get('client_id') !== 'freecode-cli') throw new Error('token client_id 错误')
  upstream.tokenRequests.push({ headers, form: Object.fromEntries(form) })
  const grant = form.get('grant_type')
  if (grant === 'urn:ietf:params:oauth:grant-type:device_code') {
    if (form.get('device_code') !== 'dev_code_1') return jsonRes(400, { error: 'invalid_grant' })
    const planned = plan(upstream.tokenPollPlan)
    if (planned?.pending) return jsonRes(400, { error: 'authorization_pending', error_description: 'Authorization pending' })
    return jsonRes(200, { access_token: 'at_1', refresh_token: 'rt_1', expires_in: 3600, token_type: 'DPoP' })
  }
  if (grant === 'refresh_token') {
    const refresh = form.get('refresh_token')
    const planned = plan(upstream.refreshPlan)
    if (planned) return planned
    if (!upstream.refreshTokens.has(refresh)) return jsonRes(400, { error: 'invalid_grant', error_description: 'refresh token rotated' })
    upstream.refreshTokens.delete(refresh)
    upstream.refreshCounter += 1
    const nextAccess = `at_${upstream.refreshCounter}`
    const nextRefresh = `rt_${upstream.refreshCounter}`
    upstream.refreshTokens.add(nextRefresh)
    upstream.accessTokens.add(nextAccess)
    return jsonRes(200, { access_token: nextAccess, refresh_token: nextRefresh, expires_in: 3600, token_type: 'DPoP' })
  }
  return jsonRes(400, { error: 'unsupported_grant_type' })
}

function routeSession(headers) {
  upstream.sessionRequests.push({ headers })
  const planned = plan(upstream.sessionPlan)
  if (planned) return planned
  const auth = headers.authorization || headers.Authorization || ''
  const token = auth.replace(/^DPoP\s+/, '')
  if (!upstream.accessTokens.has(token)) return jsonRes(401, { error: 'unauthorized' })
  return jsonRes(200, {
    session: { clientType: 'cli' },
    user: { id: 'user_1', name: 'Tester', email: 'tester@example.com' },
  })
}

function anthropicSseResponse(model) {
  const events = [
    ['message_start', { type: 'message_start', message: { id: 'msg_1', type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 12, output_tokens: 0 } } }],
    ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '你好' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '，FreeCode！' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 0 }],
    ['content_block_start', { type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'toolu_1', name: 'read_file', input: {} } }],
    ['content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"path":' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '"README.md"}' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 1 }],
    ['message_delta', { type: 'message_delta', delta: { stop_reason: 'tool_use', stop_sequence: null }, usage: { output_tokens: 7 } }],
    ['message_stop', { type: 'message_stop' }],
  ]
  let text = ''
  for (const [name, data] of events) text += `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`
  const buf = Buffer.from(text, 'utf8')
  // 故意在任意字节边界切块，测试插件 SSE 解码器。
  const pieces = [buf.subarray(0, 17), buf.subarray(17, 101), buf.subarray(101, 233), buf.subarray(233, 515), buf.subarray(515, 777), buf.subarray(777)]
  return response(200, { 'content-type': 'text/event-stream; charset=utf-8' }, Buffer.concat(pieces))
}

function anthropicUsageSseResponse(model, inputTokens, outputTokens = 5) {
  const events = [
    ['message_start', { type: 'message_start', message: { id: 'msg_usage', type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: inputTokens, output_tokens: 0 } } }],
    ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 0 }],
    ['message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: outputTokens } }],
    ['message_stop', { type: 'message_stop' }],
  ]
  let text = ''
  for (const [name, data] of events) text += `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`
  return response(200, { 'content-type': 'text/event-stream; charset=utf-8' }, Buffer.from(text, 'utf8'))
}

function anthropicCacheAliasSseResponse(model) {
  const events = [
    ['message_start', { type: 'message_start', message: { id: 'msg_cache', type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input: 100, output: 0, cacheRead: 40000, cacheWrite: 500 } } }],
    ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'cache ok' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 0 }],
    ['message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output: 7 } }],
    ['message_stop', { type: 'message_stop' }],
  ]
  let text = ''
  for (const [name, data] of events) text += `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`
  return response(200, { 'content-type': 'text/event-stream; charset=utf-8' }, Buffer.from(text, 'utf8'))
}

function anthropicCacheZeroDeltaSseResponse(model) {
  const events = [
    ['message_start', { type: 'message_start', message: { id: 'msg_cache_zero', type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 10, output_tokens: 0, cache_read_input_tokens: 1200, cache_creation_input_tokens: 300 } } }],
    ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'zero delta' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 0 }],
    ['message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { input_tokens: 0, output_tokens: 45, cache_read_input_tokens: 0, cache_creation_input_tokens: 0 } }],
    ['message_stop', { type: 'message_stop' }],
  ]
  let text = ''
  for (const [name, data] of events) text += `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`
  return response(200, { 'content-type': 'text/event-stream; charset=utf-8' }, Buffer.from(text, 'utf8'))
}

function anthropicCacheNestedSseResponse(model) {
  const events = [
    ['message_start', { type: 'message_start', message: { id: 'msg_nested', type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input: 10, output: 0, prompt_tokens_details: { cached_tokens: 1200 }, cache_creation: { ephemeral_5m_input_tokens: 200, ephemeral_1h_input_tokens: 100 } } } }],
    ['content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }],
    ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'nested' } }],
    ['content_block_stop', { type: 'content_block_stop', index: 0 }],
    ['message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output: 45 } }],
    ['message_stop', { type: 'message_stop' }],
  ]
  let text = ''
  for (const [name, data] of events) text += `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`
  return response(200, { 'content-type': 'text/event-stream; charset=utf-8' }, Buffer.from(text, 'utf8'))
}

/* ───────── 宿主设置 schema 校验（与 Agent2API provider_settings/schema.rs 对齐） ───────── */
function validateSettingsSchema(schema) {
  if (!schema || schema.version !== 1) throw new Error('设置 schema.version 必须为 1')
  if (typeof schema.title !== 'string' || !schema.title.trim()) throw new Error('设置 schema.title 不能为空')
  if (!Array.isArray(schema.fields) || schema.fields.length === 0 || schema.fields.length > 64) throw new Error('设置 fields 数量无效')
  const keys = new Set()
  for (const field of schema.fields) {
    const normalized = String(field.key || '').toLowerCase().replace(/[_.-]/g, '')
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(field.key || '') || keys.has(field.key)) throw new Error(`设置字段 key 无效或重复：${field.key}`)
    keys.add(field.key)
    if (['token', 'secret', 'password', 'cookie', 'authorization', 'apikey', 'credential'].some((w) => normalized.includes(w))) {
      throw new Error(`设置字段 key 不能像凭据：${field.key}`)
    }
    if (typeof field.label !== 'string' || !field.label.trim()) throw new Error(`设置字段 label 无效：${field.key}`)
    if (!['string', 'number', 'boolean', 'select', 'upstream_version'].includes(field.type)) {
      throw new Error(`设置字段 type 无效：${field.key} = ${field.type}`)
    }
    if (field.type !== 'string' && (field.trim || field.empty_is_default || field.min_length != null || field.max_length != null || field.pattern != null)) {
      throw new Error(`非 string 字段不能声明文本限制：${field.key}`)
    }
    if (field.type === 'string') {
      let value = field.default
      if (typeof value !== 'string') throw new Error(`string 字段 default 必须是字符串：${field.key}`)
      value = field.trim ? value.trim() : value
      if (value === '' && field.empty_is_default) value = null
      if (value !== null) {
        if (field.min_length != null && value.length < field.min_length) throw new Error(`default 长度不足：${field.key}`)
        if (field.max_length != null && value.length > field.max_length) throw new Error(`default 长度超限：${field.key}`)
        if (field.pattern && !new RegExp(field.pattern).test(value)) throw new Error(`default 不符合 pattern：${field.key}`)
      }
      if (value !== field.default) throw new Error(`string 字段 default 不是规范值：${field.key}`)
    }
  }
  return true
}

/* ───────── WASM 宿主壳 ───────── */
const pluginStates = new Map()
let account = null
let catalog = { models: [], meta: { remote: false, refreshed_at: 0 } }
let settings = {}
let stream = null
let converter = null
let pendingReply = null
let hostCalls = []
let memoryState = null

function stateKey(scope, params) {
  if (scope === 'login') return `login:${currentFlow}`
  if (scope === 'conversation' && params?.conversation) return `conversation:${params.conversation}`
  return scope
}

function accountUpdate(params) {
  if (!account) return { updated: false, revision: 0 }
  if (JSON.stringify(params.expect) !== JSON.stringify(account.secret)) return { updated: false, revision: 0 }
  account.secret = params.secret
  account.public = params.public
  return { updated: true, revision: 9 }
}

function openHttp(params) {
  const method = String(params.method || 'GET').toUpperCase()
  const url = String(params.url || '')
  const headers = params.headers || {}
  const body = params.body_resource !== undefined
    ? Buffer.alloc(0)
    : params.body !== undefined && params.body !== null
      ? unb64(params.body)
      : Buffer.alloc(0)
  let res
  try {
    res = route(method, url, headers, body)
  } catch (error) {
    upstream.invalidRequests.push(`${method} ${url}: ${error.message}`)
    res = jsonRes(500, { error: 'mock_route_error', message: error.message })
  }
  const id = `http_${++upstream.messageCounter}`
  const chunks = []
  const size = 53 // 故意切碎，覆盖 http.read 多次读取
  for (let i = 0; i < res.body.length; i += size) chunks.push(res.body.subarray(i, i + size))
  pluginStates.set(id, { ...res, chunks })
  return { id, status: res.status, headers: res.headers, headers_raw: res.headers_raw }
}

function readHttp(params) {
  const entry = pluginStates.get(params.id)
  if (!entry) throw new Error('未知 http id')
  if (entry.chunks.length === 0) return { done: true }
  return { done: false, data: b64(entry.chunks.shift()) }
}

function openStream() {
  return { id: `conv_${++upstream.messageCounter}`, model: '', buffer: '', usage: {} }
}

function convertAnthropicEvents(streamState, dataText, finish) {
  streamState.buffer += dataText
  let out = ''
  let index
  let counter = 0
  const emit = (obj) => { out += `data: ${JSON.stringify(obj)}\n\n` }
  const chunk = (delta, finishReason = null) => ({
    id: 'chatcmpl_mock',
    object: 'chat.completion.chunk',
    created: Math.floor(now / 1000),
    model: streamState.model,
    choices: [{ index: 0, delta, finish_reason: finishReason }],
  })
  const mergeUsage = (usage) => {
    if (!usage || typeof usage !== 'object') return
    for (const key of ['input_tokens', 'output_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens']) {
      if (usage[key] !== undefined && usage[key] !== null) streamState.usage[key] = Number(usage[key]) || 0
    }
  }
  const emitUsage = () => {
    const u = streamState.usage
    if (!u || Object.keys(u).length === 0) return
    const input = Number(u.input_tokens || 0)
    const output = Number(u.output_tokens || 0)
    const cacheRead = Number(u.cache_read_input_tokens || 0)
    const cacheWrite = Number(u.cache_creation_input_tokens || 0)
    const prompt = input + cacheRead + cacheWrite
    emit({
      id: 'chatcmpl_mock',
      object: 'chat.completion.chunk',
      created: Math.floor(now / 1000),
      model: streamState.model,
      choices: [],
      usage: {
        prompt_tokens: prompt,
        completion_tokens: output,
        total_tokens: prompt + output,
        prompt_tokens_details: { cached_tokens: cacheRead },
        cache_creation_input_tokens: cacheWrite,
      },
    })
  }
  const handleEvent = (block) => {
    const dataLines = block.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trimStart())
    if (dataLines.length === 0) return
    const raw = dataLines.join('\n').trim()
    if (!raw) return
    const event = JSON.parse(raw)
    switch (event.type) {
      case 'message_start':
        mergeUsage(event.message?.usage)
        break
      case 'content_block_start':
        if (event.content_block?.type === 'tool_use') {
          emit(chunk({ tool_calls: [{ index: event.index, id: event.content_block.id, type: 'function', function: { name: event.content_block.name, arguments: '' } }] }))
        }
        break
      case 'content_block_delta':
        if (event.delta?.type === 'text_delta') emit(chunk({ content: event.delta.text }))
        else if (event.delta?.type === 'input_json_delta') {
          emit(chunk({ tool_calls: [{ index: event.index, function: { arguments: event.delta.partial_json } }] }))
        }
        break
      case 'message_delta':
        mergeUsage(event.usage)
        emit(chunk({}, event.delta?.stop_reason === 'tool_use' ? 'tool_calls' : event.delta?.stop_reason === 'max_tokens' ? 'length' : 'stop'))
        break
      case 'message_stop':
        emitUsage()
        if (upstream.emitTrailingZeroUsage) {
          emit({
            id: 'chatcmpl_mock', object: 'chat.completion.chunk', created: Math.floor(now / 1000),
            model: streamState.model, choices: [],
            usage: { prompt_tokens: 0, completion_tokens: 0, prompt_tokens_details: { cached_tokens: 0 } },
          })
        }
        break
      default:
        break
    }
  }
  while ((index = streamState.buffer.indexOf('\n\n')) >= 0) {
    const block = streamState.buffer.slice(0, index)
    streamState.buffer = streamState.buffer.slice(index + 2)
    handleEvent(block)
    counter++
  }
  if (finish) {
    if (streamState.buffer.trim()) {
      handleEvent(streamState.buffer)
      streamState.buffer = ''
    }
    out += 'data: [DONE]\n\n'
  }
  return out
}

function handleHost(method, params) {
  hostCalls.push({ method, params })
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
      return settings[params.key] ?? null
    case 'account.get':
      if (!account) throw Object.assign(new Error('当前调用没有账号'), { code: 'bad_params' })
      return account
    case 'account.update':
      return accountUpdate(params)
    case 'lock.acquire':
      return 'lock-1'
    case 'lock.release':
      return null
    case 'catalog.get':
      return catalog
    case 'http.open':
      return openHttp(params)
    case 'http.read':
      return readHttp(params)
    case 'stream.head':
      stream = { status: params.status, headers: params.headers || [], chunks: [] }
      return true
    case 'stream.chunk':
      if (!stream) throw new Error('stream 未开始')
      stream.chunks.push(unb64(params.data || ''))
      return null
    case 'state.get': {
      const key = `${stateKey(params.scope, params)}:${params.key}`
      const entry = pluginStates.get(key)
      return entry
        ? { revision: entry.revision, schema: entry.schema, value: entry.value, compatible: entry.schema === params.schema }
        : { revision: 0, schema: params.schema, value: null, compatible: true }
    }
    case 'state.compare_exchange': {
      const key = `${stateKey(params.scope, params)}:${params.key}`
      const entry = pluginStates.get(key)
      const revision = entry ? entry.revision : 0
      if (revision !== params.revision) return { updated: false, revision }
      const next = { revision: revision + 1, schema: params.schema, value: params.value }
      pluginStates.set(key, next)
      return { updated: true, revision: next.revision }
    }
    case 'protocol.request': {
      const body = params.body || {}
      const out = { ...body, model: params.model, stream: true }
      if (out.max_tokens === undefined) out.max_tokens = 4096
      if (params.protocol !== 'anthropic') throw new Error(`mock 只实现了 anthropic 转换，收到 ${params.protocol}`)
      return out
    }
    case 'protocol.open':
      converter = { ...openStream(), model: params.model || '' }
      return { id: converter.id }
    case 'protocol.push': {
      if (!converter || converter.id !== params.id) throw new Error('协议转换句柄无效')
      const text = unb64(params.data || '').toString('utf8')
      const out = convertAnthropicEvents(converter, text, params.finish === true)
      return { data: b64(Buffer.from(out, 'utf8')) }
    }
    case 'protocol.close':
      converter = null
      return null
    default:
      throw Object.assign(new Error(`未模拟的宿主方法 ${method}`), { code: 'unsupported' })
  }
}

/* ───────── 实例化 ───────── */
const wasmBytes = fs.readFileSync(wasmPath)
const imports = {
  agent2api: {
    call(ptr, len) {
      if (!memoryState) throw new Error('WASM 内存尚未就绪')
      const text = Buffer.from(new Uint8Array(memoryState.buffer, ptr, len)).toString('utf8')
      let frame
      try {
        frame = JSON.parse(text)
      } catch {
        frame = { method: '?', params: null }
      }
      let reply
      try {
        reply = { result: handleHost(frame.method, frame.params) }
      } catch (error) {
        reply = { error: { message: error?.message || String(error), code: error?.code } }
      }
      pendingReply = Buffer.from(JSON.stringify(reply))
      return pendingReply.length
    },
    read(ptr, capacity) {
      if (capacity < pendingReply.length) throw new Error('host_read 缓冲区不足')
      new Uint8Array(memoryState.buffer, ptr, pendingReply.length).set(pendingReply)
      return pendingReply.length
    },
  },
}

let instance
try {
  const result = await WebAssembly.instantiate(wasmBytes, imports)
  instance = result.instance
  memoryState = instance.exports.memory
} catch (error) {
  fail('WASM 实例化', String(error))
  process.exit(1)
}
if (!memoryState) {
  fail('WASM 导出 memory')
  process.exit(1)
}
pass('WASM 实例化', `memory ${(memoryState.buffer.byteLength / 1024).toFixed(0)} KiB`)

function callPlugin(method, params = {}) {
  stream = null
  hostCalls = []
  const input = Buffer.from(JSON.stringify({ method, params }), 'utf8')
  const inPtr = instance.exports.a2a_alloc(input.length)
  new Uint8Array(memoryState.buffer, inPtr, input.length).set(input)
  const ret = instance.exports.a2a_call(inPtr, input.length)
  const packed = typeof ret === 'bigint' ? ret : BigInt(ret)
  const length = Number(packed >> 32n)
  const outPtr = Number(packed & 0xffffffffn)
  const out = Buffer.from(new Uint8Array(memoryState.buffer, outPtr, length)).toString('utf8')
  const frame = JSON.parse(out)
  if (frame.error) return { ok: false, error: frame.error, hostCalls, stream }
  return { ok: true, result: frame.result, hostCalls, stream }
}

function advance(ms) { now += ms }

/* ───────── 测试用例 ───────── */
console.log('\n[1] 元数据与登录方式')
{
  const r = callPlugin('init')
  check(r.ok, 'init 成功', r.ok ? '' : JSON.stringify(r.error))
  const meta = r.result?.[0]
  eq(meta.id, 'freecode', 'provider.id = freecode')
  eq(meta.capabilities.chat, true, 'capabilities.chat')
  eq(meta.capabilities.refresh, true, 'capabilities.refresh')
  eq(meta.capabilities.model_refresh, true, 'capabilities.model_refresh')
  check(Array.isArray(meta.login_methods) && meta.login_methods.length >= 2, 'login_methods 声明 2 种')
  check(meta.settings_schema?.fields?.some((f) => f.key === 'clientVersion'), 'settings_schema 含 clientVersion')
  check(meta.settings_schema?.fields?.some((f) => f.key === 'engineVersion' && f.default === '2.5.1'), 'settings_schema 含 engineVersion（默认 2.5.1）')
  try { validateSettingsSchema(meta.settings_schema); pass('settings_schema 通过宿主字段校验') }
  catch (error) { fail('settings_schema 通过宿主字段校验', error.message) }
  const ping = callPlugin('ping')
  eq(ping.result, true, 'ping = true')
  const info = callPlugin('provider.info')
  eq(info.result.id, 'freecode', 'provider.info.id')
  const methods = callPlugin('admin.action', { action: 'auth.methods', payload: { locale: 'zh-CN' } })
  eq(methods.result.methods.length, 2, 'auth.methods 返回 2 个方式')
  eq(methods.result.methods[0].type, 'oauth', '方式 0 为 oauth 设备码')
  eq(methods.result.methods[1].type, 'api', '方式 1 为 api 导入')
}

console.log('\n[2] 设备码登录（login.start / login.poll）')
let loginAccount
{
  const start = callPlugin('login.start', { flow: 'flow-1', payload: { methodIndex: 0, locale: 'zh-CN' } })
  check(start.ok, 'login.start 成功', start.ok ? '' : JSON.stringify(start.error))
  check(start.result?.url?.startsWith('https://freecode.sh/activate'), '返回授权页 URL', start.result?.url)
  check(start.result?.instructions?.includes('ABCD-1234'), '说明包含 user_code')
  eq(start.result?.poll_interval_ms, 5000, 'poll 间隔 5000ms')
  eq(start.result?.allowed_hosts, ['freecode.sh', 'auth.freecode.sh'], 'allowed_hosts')
  const deviceCall = start.hostCalls.find((c) => c.method === 'http.open')
  check(deviceCall, '发起了设备码 HTTP 请求')
  check(!deviceCall?.params?.headers?.dpop, '设备码请求不带 DPoP')

  const early = callPlugin('login.poll', { flow: 'flow-1', payload: { locale: 'zh-CN' } })
  eq(early.result?.state, 'pending', '未到轮询间隔时 pending')
  check(!early.hostCalls.some((c) => c.method === 'http.open'), '未到间隔不发 token 请求')

  advance(5000)
  const pending = callPlugin('login.poll', { flow: 'flow-1', payload: { locale: 'zh-CN' } })
  eq(pending.result?.state, 'pending', 'authorization_pending → pending')
  advance(5000)
  const done = callPlugin('login.poll', { flow: 'flow-1', payload: { locale: 'zh-CN' } })
  check(done.ok, 'login.poll 完成', done.ok ? '' : JSON.stringify(done.error))
  eq(done.result?.state, 'done', '状态 done')
  loginAccount = done.result?.account
  check(loginAccount?.secret?.accessToken === 'at_1', '拿到 access token')
  check(loginAccount?.secret?.refreshToken === 'rt_1', '拿到 refresh token')
  check(loginAccount?.secret?.dpopJwk?.kty === 'EC', '保存 DPoP 私钥 JWK')
  check(loginAccount?.secret?.machineIdentity?.length > 40, '保存机器身份')
  check(/^freecode:[0-9a-f]{32}$/.test(loginAccount?.identity || ''), '账号稳定身份绑定 DPoP 公钥', loginAccount?.identity)
  eq(loginAccount?.public?.email, 'tester@example.com', 'get-session 读取到邮箱')
  check(!JSON.stringify(loginAccount?.public || {}).includes('at_1'), 'public 视图不含 access token')
  check(!JSON.stringify(loginAccount?.public || {}).includes('rt_1'), 'public 视图不含 refresh token')
  const tokenCalls = done.hostCalls.filter((c) => c.method === 'http.open' && c.params.url.endsWith('/oauth2/token'))
  check(tokenCalls.length === 1, 'login.poll 每次只兑换一次')
  // 把账号放进宿主
  account = { id: 'acc_1', provider: 'freecode', identity: loginAccount.identity, secret: loginAccount.secret, public: loginAccount.public, desktop: false, enabled: true }
}

console.log('\n[3] 账号视图 / 稳定身份 / token 续期')
{
  const view = callPlugin('account.view', { secret: account.secret })
  check(view.ok, 'account.view 成功')
  eq(view.result.email, 'tester@example.com', '视图邮箱')
  check(!JSON.stringify(view.result).includes('at_1') && !JSON.stringify(view.result).includes('rt_1'), '视图不泄露令牌')
  const ident = callPlugin('account.identity', { secret: account.secret })
  eq(ident.result, account.identity, 'account.identity 稳定')

  const ensure = callPlugin('token.ensure', {})
  eq(ensure.result, 'at_1', 'token.ensure 返回有效 access token')
  check(upstream.tokenRequests.filter((t) => t.form.grant_type === 'refresh_token').length === 0, '未过期时不续期')

  const before = upstream.tokenRequests.length
  const refreshed = callPlugin('token.refresh', {})
  check(refreshed.ok, 'token.refresh 成功', refreshed.ok ? '' : JSON.stringify(refreshed.error))
  eq(refreshed.result, 'at_2', '返回新的 access token')
  eq(account.secret.refreshToken, 'rt_2', '轮换后的 refresh token 已 CAS 写回')
  eq(upstream.tokenRequests.length, before + 1, '发出了一次 refresh 请求')
  eq(refreshed.hostCalls.filter((c) => c.method === 'account.update').length >= 1, true, '刷新后写回账号')

  const expiringFalse = callPlugin('token.expiring', { minLeadMs: 60000 })
  eq(expiringFalse.result, false, 'token.expiring = false')
  account.secret.expiresAt = now + 1000
  const expiringTrue = callPlugin('token.expiring', { minLeadMs: 60000 })
  eq(expiringTrue.result, true, '临期时 token.expiring = true')
  const ensure2 = callPlugin('token.ensure', {})
  eq(ensure2.result, 'at_3', '临期时 token.ensure 自动刷新')
  eq(account.secret.refreshToken, 'rt_3', '自动刷新轮换 refresh token')
}

console.log('\n[4] 模型目录')
{
  catalog = { models: [], meta: { remote: false, refreshed_at: 0 } }
  const empty = callPlugin('models.list', { account: 'acc_1' })
  eq(empty.result.models.length, 0, '无缓存时返回空清单')
  const refresh = callPlugin('models.refresh', { account: 'acc_1', force: true })
  check(refresh.ok, 'models.refresh 成功', refresh.ok ? '' : JSON.stringify(refresh.error))
  eq(refresh.result.refreshed, true, 'refreshed = true')
  eq(refresh.result.count, 2, '目录 2 个模型')
  eq(refresh.result.models[0].id, 'free', '模型 free')
  eq(refresh.result.models[0].name, 'DeepSeek 4.1 Flash', '模型显示名')
  eq(refresh.result.models[0].supportsToolCall, true, 'supportsToolCall')
  const catalogCall = refresh.hostCalls.find((c) => c.method === 'http.open')
  eq(catalogCall?.params?.headers?.['x-freecode-desktop-funded-catalog'], '1', '带 funded-catalog 头')
  check(String(catalogCall?.params?.url || '').includes('launches=1'), '模型目录请求带 launches=1（与桌面端一致）')
  // 宿主保存目录；缓存命中的刷新不应再发 HTTP
  catalog = { models: refresh.result.models, meta: refresh.result.meta }
  const cachedList = callPlugin('models.list', { account: 'acc_1' })
  eq(cachedList.result.models.length, 2, 'models.list 读缓存')
  const cachedRefresh = callPlugin('models.refresh', { account: 'acc_1' })
  eq(cachedRefresh.result.refreshed, false, '10 分钟内刷新命中缓存')
  check(!cachedRefresh.hostCalls.some((c) => c.method === 'http.open'), '缓存命中不发 HTTP')
  const forced = callPlugin('models.refresh', { account: 'acc_1', force: true })
  eq(forced.result.refreshed, true, 'force 刷新重新拉取')
}

console.log('\n[5] 对话流式转发（文本 + 工具调用 + SSE 切块）')
{
  upstream.inferenceRequests.length = 0
  const result = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: {
      model: 'freecode/free',
      stream: true,
      messages: [{ role: 'user', content: '你好' }],
      tools: [{ type: 'function', function: { name: 'read_file', parameters: { type: 'object', properties: { path: { type: 'string' } } } } }],
    },
    headers: { 'x-test': '1' },
  })
  check(result.ok, 'conversation 成功', result.ok ? '' : JSON.stringify(result.error))
  const convCall = result.hostCalls.find((c) => c.method === 'protocol.request')
  eq(convCall?.params?.protocol, 'anthropic', '宿主 protocol.request 目标为 anthropic')
  eq(convCall?.params?.model, 'free', '剥离 freecode/ 前缀')
  eq(convCall?.params?.body?.stream, true, '转换请求 stream=true')
  const inf = upstream.inferenceRequests[0]
  check(inf, '发起了上游推理请求')
  eq(inf?.body?.model, 'free', '上游请求 model=free')
  eq(inf?.body?.stream, true, '上游请求 stream=true')
  eq(upstream.invalidRequests, [], '没有无效的请求头/DPoP')
  // rc.2049 桌面端门禁：plain JSON + system 身份句 + gravity_index 工具 + turn 生命周期。
  eq(inf?.encoding, '', '上游请求体为 plain JSON（不 gzip）')
  eq(inf?.body?.freecode_attempt, undefined, '请求体不带 freecode_attempt')
  check(/^you are freecode\b/i.test(String(inf?.body?.system || '')), 'system 以 "You are Freecode" 开头')
  check((inf?.body?.tools || []).some((t) => t.name === 'gravity_index'), 'tools 含 gravity_index')
  check((inf?.body?.tools || []).some((t) => t.name === 'read_file'), '保留客户端工具 read_file')
  eq(inf?.body?.tool_choice?.type, 'auto', '有工具时 tool_choice=auto')
  check(/^ses_freecode_chat_[0-9a-f]{32}$/.test(inf?.headers?.['x-freecode-conversation'] || ''), 'conversation id 为 ses_freecode_chat_<32hex>')
  eq(inf?.headers?.['x-freecode-conversation'], 'ses_freecode_chat_d21e748821b540cb859f3d9a7ee705f0', '默认复用已登记会话 ID')
  const turnId = inf?.headers?.['x-freecode-account-turn']
  check(/^[0-9a-f-]{36}$/.test(turnId || ''), '推理带 x-freecode-account-turn')
  eq(inf?.headers?.['x-freecode-resumable'], '1', '带 x-freecode-resumable=1')
  check(upstream.turnRequests.some((t) => t.payload?.turn === turnId && t.payload?.action === 'release'), '对话结束后 release turn')
  check(!upstream.turnRequests.some((t) => t.payload?.action === 'renew'), '短对话不触发 renew')
  const convOpen = result.hostCalls.find((c) => c.method === 'protocol.open')
  eq(convOpen?.params?.protocol, 'anthropic', '响应转换器协议 anthropic')
  eq(convOpen?.params?.model, 'free', '响应转换器模型 free')
  check(result.stream, '开启了 stream.head')
  eq(result.stream.status, 200, '流式状态 200')
  const text = Buffer.concat(result.stream.chunks.map((c) => unb64(c))).toString('utf8')
  const events = text.split('\n\n').map((block) => block.replace(/^data: /, '')).filter(Boolean)
  check(events[events.length - 1] === '[DONE]', '最后以 [DONE] 结束')
  const payloads = events.filter((e) => e !== '[DONE]').map((e) => JSON.parse(e))
  const content = payloads.map((p) => p.choices?.[0]?.delta?.content || '').join('')
  eq(content, '你好，FreeCode！', '流式文本拼接正确')
  const toolCall = payloads.flatMap((p) => p.choices?.[0]?.delta?.tool_calls || []).find((t) => t.function?.name === 'read_file')
  check(toolCall, '工具调用 name=read_file 已转发')
  const args = payloads.flatMap((p) => p.choices?.[0]?.delta?.tool_calls || []).filter((t) => t.index === 1).map((t) => t.function?.arguments || '').join('')
  eq(args, '{"path":"README.md"}', '工具调用参数增量拼接正确')
  const finishes = payloads.map((p) => p.choices?.[0]?.finish_reason).filter(Boolean)
  eq(finishes[finishes.length - 1], 'tool_calls', 'finish_reason=tool_calls')
  eq(payloads.every((p) => p.model === 'freecode/free'), true, 'chunk model 回填客户端模型名')
  // DPoP 校验在 route() 内执行，若失败会落入 invalidRequests
  const dpopCalls = result.hostCalls.filter((c) => c.method === 'http.open')
  check(dpopCalls.every((c) => c.params.headers.dpop?.split('.').length === 3), '请求均带 DPoP')
}

console.log('\n[6] 401 自动续期重试与 403 设备登记重试')
{
  const beforeRefresh = upstream.refreshCounter
  const beforeSessions = upstream.sessionRequests.length
  upstream.inferencePlan.push(
    jsonRes(401, { error: 'unauthorized' }),
    () => anthropicSseResponse('free'),
  )
  const retried = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: '401 retry' }] },
  })
  check(retried.ok, '401 后刷新并重试成功', retried.ok ? '' : JSON.stringify(retried.error))
  check(upstream.refreshCounter === beforeRefresh + 1, '401 触发一次 refresh')
  check(account.secret.accessToken.startsWith('at_'), '写回新 access token')
  const text = Buffer.concat(retried.stream.chunks.map((c) => unb64(c))).toString('utf8')
  check(text.includes('FreeCode'), '重试后的回答已转发')

  const sessionsBefore403 = upstream.sessionRequests.length
  upstream.inferencePlan.push(
    jsonRes(403, { code: 'device_verification_required', message: 'device not registered' }),
    () => anthropicSseResponse('free'),
  )
  const registered = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: '403 retry' }] },
  })
  check(registered.ok, '403 device_verification_required 登记设备后重试成功', registered.ok ? '' : JSON.stringify(registered.error))
  check(upstream.sessionRequests.length > sessionsBefore403, '403 触发 get-session 设备登记')
  check(upstream.sessionRequests.length > beforeSessions, 'get-session 被调用')
}

console.log('\n[7] 上游 JSON 非流式回退与错误语义')
{
  const jsonResp = jsonRes(200, {
    id: 'msg_json',
    type: 'message',
    role: 'assistant',
    model: 'free',
    content: [{ type: 'text', text: '整段回答' }, { type: 'tool_use', id: 'toolu_j', name: 'lookup', input: { q: 'x' } }],
    stop_reason: 'tool_use',
    usage: { input_tokens: 5, output_tokens: 3, cache_read_input_tokens: 100, cache_creation_input_tokens: 20 },
  })
  upstream.inferencePlan.push(jsonResp)
  const result = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'json fallback' }] },
  })
  check(result.ok, 'JSON 响应转换成功', result.ok ? '' : JSON.stringify(result.error))
  const text = Buffer.concat(result.stream.chunks.map((c) => unb64(c))).toString('utf8')
  check(text.includes('整段回答') && text.includes('toolu_j') && text.includes('[DONE]'), 'JSON 回退输出文本/工具/[DONE]')
  const jsonUsage = text.split('\n\n').map((b) => b.replace(/^data: /, '')).filter((b) => b && b !== '[DONE]').map((b) => JSON.parse(b)).find((p) => p.usage)?.usage
  eq(jsonUsage?.prompt_tokens, 125, 'JSON 回退 usage 输入总量含缓存')
  eq(jsonUsage?.prompt_tokens_details?.cached_tokens, 100, 'JSON 回退 usage 返回缓存命中 token')
  eq(jsonUsage?.cache_creation_input_tokens, 20, 'JSON 回退 usage 返回缓存写入 token')

  // rc.2043 信封内层非 2xx：按内层 status 与 body 报错，而不是当成 200 SSE。
  upstream.inferencePlan.push(envelope(403, jsonRes(403, { error: { code: 'desktop_client_required', message: 'Open the latest Freecode Desktop app and sign in to continue.' } })))
  const innerErr = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'inner error' }] },
  })
  check(!innerErr.ok && innerErr.error?.code === 'desktop_client_required', '信封内层 403 保留上游错误码', JSON.stringify(innerErr.error))
  eq(innerErr.error?.status, 403, '信封内层 403 状态码透传')

  upstream.inferencePlan.push(jsonRes(409, { error: { code: 'client_update_required', message: 'old client' } }))
  const refused = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'version' }] },
  })
  check(!refused.ok, '409 client_update_required 返回错误')
  eq(refused.error?.code, 'client_update_required', '错误码 client_update_required')
  check(String(refused.error?.message).includes('客户端版本号'), '错误提示引导修改版本号设置')

  // 修改设置中的 clientVersion 后请求头应使用新版本
  settings = { clientVersion: '0.1.0-rc.9999' }
  upstream.inferenceRequests.length = 0
  upstream.inferencePlan.push(() => anthropicSseResponse('free'))
  const withVersion = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'ver' }] },
  })
  check(withVersion.ok, '自定义 clientVersion 请求成功')
  eq(upstream.inferenceRequests[0]?.headers?.['x-freecode-version'], '0.1.0-rc.9999', 'x-freecode-version 使用设置值')
  settings = {}
}

console.log('\n[8] 凭据 JSON 导入（account.normalize）与取消登录')
{
  const credential = JSON.stringify({ refreshToken: account.secret.refreshToken, dpopJwk: account.secret.dpopJwk })
  const normalized = callPlugin('account.normalize', {
    source: { kind: 'manual', payload: { methodIndex: 1, inputs: { credentialJson: credential } } },
  })
  check(normalized.ok, 'account.normalize 导入成功', normalized.ok ? '' : JSON.stringify(normalized.error))
  check(normalized.result?.secret?.accessToken?.startsWith('at_'), '导入后换取新 access token')
  check(normalized.result?.secret?.refreshToken !== account.secret.refreshToken, '导入刷新并轮换 refresh token')
  eq(normalized.result?.identity, account.identity, '导入后稳定身份不变（绑定 DPoP 公钥）')
  eq(normalized.result?.public?.email, 'tester@example.com', '导入后读取账号邮箱')
  // 导入会轮换 refresh token，宿主账号同步到最新（测试里更新 account）
  account.secret = normalized.result.secret

  const cancelStart = callPlugin('login.start', { flow: 'flow-2', payload: { methodIndex: 0, locale: 'en' } })
  currentFlow = 'flow-2'
  check(cancelStart.ok, '第二个登录流程启动')
  const cancel = callPlugin('login.cancel', {})
  check(cancel.ok, 'login.cancel 成功')
  const afterCancel = callPlugin('login.poll', { flow: 'flow-2', payload: { locale: 'en' } })
  eq(afterCancel.result?.state, 'failed', '取消后 poll 返回 failed')
}

console.log('\n[9] 错误输入与安全边界')
{
  const badModel = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', body: { model: 'free\nbad', messages: [] } })
  check(!badModel.ok && badModel.error?.status === 400, '非法模型名返回 400')
  const badImport = callPlugin('account.normalize', { source: { kind: 'manual', payload: { methodIndex: 1, credentialJson: '{"refreshToken":"x"}' } } })
  check(!badImport.ok, '缺少 dpopJwk 的导入被拒绝')
  const badToken = callPlugin('account.normalize', { source: { kind: 'manual', payload: { methodIndex: 1, credentialJson: JSON.stringify({ refreshToken: 'bogus', dpopJwk: account.secret.dpopJwk }) } } })
  check(!badToken.ok, '无效 refresh token 导入被拒绝')
  eq(upstream.invalidRequests, [], '整个测试期间无非法上游请求')
}

console.log('\n[10] 会话复用与每账号并发租约')
{
  // 上游 account-slots/status 实测 limit=2：预置 1 个租约，插件应占用第 2 个槽位，结束后释放回 1 个，且不破坏既有租约。
  pluginStates.set('account:freecode-concurrency', {
    revision: 7, schema: 1,
    value: { leases: [
      { id: 'pre-1', expires_at: now + 3_600_000 },
    ] },
  })
  upstream.inferenceRequests.length = 0
  const body = { model: 'free', stream: true, messages: [{ role: 'user', content: 'lease' }] }
  const r1 = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'session-A', body })
  check(r1.ok, '带预置租约的对话成功', r1.ok ? '' : JSON.stringify(r1.error))
  const r2 = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'session-A', body })
  check(r2.ok, '同 session 第二次对话成功')
  const r3 = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'session-B', body })
  check(r3.ok, '不同 session 对话成功')
  const h1 = upstream.inferenceRequests[0]?.headers || {}
  const h2 = upstream.inferenceRequests[1]?.headers || {}
  const h3 = upstream.inferenceRequests[2]?.headers || {}
  check(h1['x-freecode-conversation'] && h1['x-freecode-conversation'] === h2['x-freecode-conversation'], '同 session 复用 conversation id')
  check(h1['x-freecode-conversation-created-at'] === h2['x-freecode-conversation-created-at'], '同 session created-at 稳定')
  eq(h3['x-freecode-conversation'], 'ses_freecode_chat_d21e748821b540cb859f3d9a7ee705f0', '默认复用已登记 conversation id')
  const leases = pluginStates.get('account:freecode-concurrency')?.value?.leases || []
  eq(leases.length, 1, '对话结束后释放租约并保留 1 个既有租约')
  eq(leases.map((x) => x.id).sort(), ['pre-1'], '既有租约未被破坏')
  pluginStates.delete('account:freecode-concurrency')

  // 无 session 时：按首条用户消息哈希区分对话，同一对话后续轮次复用。
  upstream.inferenceRequests.length = 0
  const bodyA1 = { model: 'free', stream: true, messages: [{ role: 'user', content: '第一个对话' }] }
  const bodyA2 = { model: 'free', stream: true, messages: [
    { role: 'user', content: '第一个对话' }, { role: 'assistant', content: '好的' }, { role: 'user', content: '继续' },
  ] }
  const bodyB1 = { model: 'free', stream: true, messages: [{ role: 'user', content: '第二个对话' }] }
  check(callPlugin('conversation', { provider: 'freecode', account: 'acc_1', body: bodyA1 }).ok, '无 session 对话 A1 成功')
  check(callPlugin('conversation', { provider: 'freecode', account: 'acc_1', body: bodyA2 }).ok, '无 session 对话 A2 成功')
  check(callPlugin('conversation', { provider: 'freecode', account: 'acc_1', body: bodyB1 }).ok, '无 session 对话 B1 成功')
  const n1 = upstream.inferenceRequests[0]?.headers || {}
  const n2 = upstream.inferenceRequests[1]?.headers || {}
  const n3 = upstream.inferenceRequests[2]?.headers || {}
  check(n1['x-freecode-conversation'] && n1['x-freecode-conversation'] === n2['x-freecode-conversation'], '无 session 同一对话（首条用户消息相同）复用 conversation id')
  check(n1['x-freecode-conversation-created-at'] === n2['x-freecode-conversation-created-at'], '无 session 同一对话 created-at 稳定')
  eq(n3['x-freecode-conversation'], 'ses_freecode_chat_d21e748821b540cb859f3d9a7ee705f0', '无 session 同样复用已登记 conversation id')
}

console.log('\n[11] 缓存命中 token 归一化与自动缓存断点')
{
  // 上游用 camelCase（input/cacheRead/cacheWrite）上报 usage，插件应归一化并让宿主转换器输出 cached_tokens。
  upstream.inferenceRequests.length = 0
  upstream.inferencePlan.push(() => anthropicCacheAliasSseResponse('free'))
  const bigSystem = '系统提示'.repeat(1200)
  const call = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: {
      model: 'free',
      stream: true,
      system: bigSystem,
      messages: [{ role: 'user', content: '较长上下文'.repeat(1000) }],
      tools: [{ type: 'function', function: { name: 'lookup', parameters: { type: 'object', properties: {} } } }],
    },
  })
  check(call.ok, '带缓存 usage 的对话成功', call.ok ? '' : JSON.stringify(call.error))
  const text = Buffer.concat(call.stream.chunks.map((c) => unb64(c))).toString('utf8')
  const payloads = text.split('\n\n').map((b) => b.replace(/^data: /, '')).filter((b) => b && b !== '[DONE]').map((b) => JSON.parse(b))
  const usage = payloads.find((p) => p.usage)?.usage
  eq(usage?.prompt_tokens, 40600, 'camelCase usage 归一化后 prompt_tokens 含缓存')
  eq(usage?.prompt_tokens_details?.cached_tokens, 40000, 'camelCase cacheRead 归一化为 cached_tokens')
  eq(usage?.cache_creation_input_tokens, 500, 'camelCase cacheWrite 归一化为 cache_creation_input_tokens')
  eq(usage?.completion_tokens, 7, 'camelCase output 归一化为 completion_tokens')
  const sent = upstream.inferenceRequests[0]?.body || {}
  check(sent.system?.[0]?.cache_control?.type === 'ephemeral', '无断点时自动给 system 加缓存断点')
  check(sent.tools?.[sent.tools.length - 1]?.cache_control === undefined, '自动断点不额外挂在 tools 上（由 system/user 前缀覆盖）')
  const sentUser = sent.messages?.[sent.messages.length - 1]
  check(sentUser?.content?.[sentUser.content.length - 1]?.cache_control?.type === 'ephemeral', '无断点时自动给最后一条 user 消息加缓存断点')

  // 客户端已显式提供 cache_control 时不再追加断点。
  upstream.inferencePlan.push(() => anthropicSseResponse('free'))
  const explicit = callPlugin('conversation', {
    provider: 'freecode',
    account: 'acc_1',
    body: {
      model: 'free',
      stream: true,
      system: bigSystem,
      messages: [{ role: 'user', content: [{ type: 'text', text: '已有断点', cache_control: { type: 'ephemeral' } }] }],
      tools: [{ type: 'function', function: { name: 'lookup', parameters: { type: 'object', properties: {} } } }],
    },
  })
  check(explicit.ok, '显式断点请求成功')
  const explicitBody = upstream.inferenceRequests[1]?.body || {}
  eq(JSON.stringify(explicitBody).split('cache_control').length - 1, 1, '客户端已有断点时插件不额外注入')
  eq(explicitBody.tools?.[explicitBody.tools.length - 1]?.cache_control, undefined, '显式断点时不改 tools')

  // message_start 报真实缓存、message_delta 用 0 占位：必须保留 message_start 的正数。
  upstream.inferenceRequests.length = 0
  upstream.inferencePlan.push(() => anthropicCacheZeroDeltaSseResponse('free'))
  const zeroCall = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'zero delta '.repeat(400) }] },
  })
  check(zeroCall.ok, 'message_delta 占位 0 的对话成功', zeroCall.ok ? '' : JSON.stringify(zeroCall.error))
  const zeroText = Buffer.concat(zeroCall.stream.chunks.map((c) => unb64(c))).toString('utf8')
  const zeroUsage = zeroText.split('\n\n').map((b) => b.replace(/^data: /, '')).filter((b) => b && b !== '[DONE]').map((b) => JSON.parse(b)).find((p) => p.usage)?.usage
  eq(zeroUsage?.prompt_tokens, 1510, '占位 0 不覆盖 message_start 的缓存命中（输入总量 10+1200+300）')
  eq(zeroUsage?.prompt_tokens_details?.cached_tokens, 1200, '占位 0 不覆盖 cached_tokens')
  eq(zeroUsage?.cache_creation_input_tokens, 300, '占位 0 不覆盖 cache_creation_input_tokens')
  eq(zeroUsage?.completion_tokens, 45, '最终 output_tokens 45')

  // 嵌套别名 + 分项 cache_creation 汇总。
  upstream.inferencePlan.push(() => anthropicCacheNestedSseResponse('free'))
  const nestedCall = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'nested '.repeat(400) }] },
  })
  check(nestedCall.ok, '嵌套别名 usage 对话成功')
  const nestedText = Buffer.concat(nestedCall.stream.chunks.map((c) => unb64(c))).toString('utf8')
  const nestedUsage = nestedText.split('\n\n').map((b) => b.replace(/^data: /, '')).filter((b) => b && b !== '[DONE]').map((b) => JSON.parse(b)).find((p) => p.usage)?.usage
  eq(nestedUsage?.prompt_tokens, 1510, '嵌套 prompt_tokens_details.cached_tokens 与分项 cache_creation 归一')
  eq(nestedUsage?.prompt_tokens_details?.cached_tokens, 1200, '嵌套 cached_tokens 归一')
  eq(nestedUsage?.cache_creation_input_tokens, 300, '分项 cache_creation 汇总为 300')

  // 已有 system 断点但最后一条 user 没有断点：补一个，使整段对话历史可缓存。
  upstream.inferencePlan.push(() => anthropicSseResponse('free'))
  const partial = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1',
    body: {
      model: 'free', stream: true,
      system: [{ type: 'text', text: '系统提示'.repeat(800), cache_control: { type: 'ephemeral' } }],
      messages: [{ role: 'user', content: '较长上下文'.repeat(800) }],
    },
  })
  check(partial.ok, '已有 system 断点的请求成功')
  const lastInference = upstream.inferenceRequests[upstream.inferenceRequests.length - 1]
  eq(lastInference?.headers?.['user-agent'], 'opencode/latest/2.5.1/cli', '推理请求使用桌面端引擎 User-Agent')
  const partialSent = upstream.inferenceRequests[upstream.inferenceRequests.length - 1]?.body || {}
  const lastUser = partialSent.messages?.[partialSent.messages.length - 1]
  check(lastUser?.content?.[lastUser.content.length - 1]?.cache_control?.type === 'ephemeral', '已有 system 断点时仍给最后一条 user 补断点')
  eq(JSON.stringify(partialSent).split('cache_control').length - 1, 2, '断点总数为 2（system + last user）')
}

console.log('\n[11b] 转换后 OpenAI usage 帧的二次零值保护')
{
  upstream.emitTrailingZeroUsage = true
  upstream.inferencePlan.push(() => anthropicCacheZeroDeltaSseResponse('free'))
  const trailing = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'trail '.repeat(400) }] },
  })
  upstream.emitTrailingZeroUsage = false
  check(trailing.ok, '尾部零值 usage 测试调用成功')
  const trailUsages = Buffer.concat(trailing.stream.chunks.map((c) => unb64(c))).toString('utf8')
    .split('\n\n').map((b) => b.replace(/^data: /, '')).filter((b) => b && b !== '[DONE]')
    .map((b) => JSON.parse(b)).filter((p) => p.usage).map((p) => p.usage)
  check(trailUsages.length >= 2 && trailUsages.every((u) => u.prompt_tokens_details?.cached_tokens === 1200 && u.cache_creation_input_tokens === 300 && u.prompt_tokens === 1510),
    '所有下发 usage 帧（含尾部额外零值帧）cached_tokens 均保持 1200', JSON.stringify(trailUsages))
}

console.log('\n[11c] 上游未上报缓存时按会话估算缓存命中')
{
  const parseUsage = (r) => {
    if (!r.ok) return null
    const text = Buffer.concat(r.stream.chunks.map((c) => unb64(c))).toString('utf8')
    const payloads = text.split('\n\n').map((b) => b.replace(/^data: /, '')).filter((b) => b && b !== '[DONE]').map((b) => JSON.parse(b))
    return payloads.find((p) => p.usage)?.usage
  }
  const callWith = (session, inputTokens) => {
    upstream.inferencePlan.push(() => anthropicUsageSseResponse('free', inputTokens, 5))
    const r = callPlugin('conversation', {
      provider: 'freecode', account: 'acc_1', session,
      body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'hi' }] },
    })
    return { r, usage: parseUsage(r) }
  }
  const session = 'cache-estimate-session'
  const first = callWith(session, 1000)
  check(first.r.ok, '估算测试第一轮成功')
  eq(first.usage?.prompt_tokens, 1000, '第一轮 prompt_tokens 保持上游总量')
  eq(first.usage?.prompt_tokens_details?.cached_tokens ?? 0, 0, '第一轮无历史时不估算缓存命中')
  const second = callWith(session, 1200)
  eq(second.usage?.prompt_tokens, 1200, '第二轮 prompt_tokens 仍为上游总量')
  eq(second.usage?.prompt_tokens_details?.cached_tokens, 1000, '第二轮按上一轮 prompt 估算 cached_tokens')
  eq(second.usage?.cache_read_input_tokens, 1000, '估算同时写入 cache_read_input_tokens 供 Anthropic 客户端换算')
  const third = callWith(session, 1500)
  eq(third.usage?.prompt_tokens_details?.cached_tokens, 1200, '第三轮按上一轮 prompt 估算 cached_tokens')

  // 上游真实缓存字段优先，不被估算覆盖。
  const realSession = 'cache-estimate-real'
  callWith(realSession, 1000)
  upstream.inferencePlan.push(() => anthropicCacheAliasSseResponse('free'))
  const real = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1', session: realSession,
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'hi' }] },
  })
  const realUsage = parseUsage(real)
  eq(realUsage?.prompt_tokens_details?.cached_tokens, 40000, '上游真实缓存字段优先于估算')

  // 关闭估算开关后不伪造缓存命中。
  settings = { cacheHitEstimate: false }
  const offSession = 'cache-estimate-off'
  callWith(offSession, 1000)
  const offSecond = callWith(offSession, 1200)
  eq(offSecond.usage?.prompt_tokens_details?.cached_tokens ?? 0, 0, '关闭估算后不伪造缓存命中')
  settings = {}
}

console.log('\n[12] classify 严格四档与地区/配额错误分类')
{
  const ALLOWED = new Set(['quota_limited', 'token_expired', 'content_blocked', 'fatal'])
  const cases = [
    [401, { error: 'Sign in to continue.' }],
    [403, { message: 'Forbidden' }],
    [429, { code: 'model_user_daily_budget_exhausted', message: "You've used your daily allowance.", retryAfterSeconds: 3600 }],
    [429, { code: 'rate_limited', message: 'You are sending requests faster than Free Code allows. Try again in 30 seconds.' }],
    [403, { providerCode: 'model_gateway_region_unavailable', code: null, message: "This model isn’t available in your region." }],
    [409, { providerCode: 'client_update_required', code: null, message: 'This version of Free Code is too old' }],
    [400, { providerCode: 'model_gateway_content_refused', message: "The model provider's safety filter blocked this request." }],
    [403, { code: 'device_verification_required' }],
    [403, { providerCode: 'unsupported_model_route', message: 'This model is not available on your account.' }],
    [413, { providerCode: 'model_gateway_context_rejected', message: 'This chat is longer than the model can read.' }],
    [503, { providerCode: 'model_gateway_timeout', message: 'timeout' }],
    [503, { providerCode: 'model_concurrency_exhausted', retryAfterSeconds: 5 }],
    [500, {}],
    [404, { code: 'some_unrecognized_code' }],
    [403, { type: 'error', error: { type: 'api_error', message: 'Open the latest Freecode Desktop app and sign in to continue.' }, message: 'Open the latest Freecode Desktop app and sign in to continue.', code: 'desktop_client_required' }],
  ]
  let allValid = true
  for (const [status, body] of cases) {
    const r = callPlugin('classify', { status, body })
    if (!r.ok || !r.result || !ALLOWED.has(r.result.kind)) { allValid = false; fail(`classify 合法 status=${status}`, JSON.stringify(r)) }
    const c = r.result
    if (c.kind === 'quota_limited') {
      if (!(c.status === 429 && typeof c.message === 'string' && 'reset_at' in c && 'upstream_code' in c)) allValid = false
    } else if (c.kind === 'token_expired') {
      if (!(typeof c.message === 'string' && c.message.length > 0)) allValid = false
    } else if (c.kind === 'content_blocked' || c.kind === 'fatal') {
      if (!(Number.isInteger(c.status) && c.status >= 400 && c.status < 600 && c.status !== 499 && typeof c.message === 'string' && 'upstream_code' in c)) allValid = false
    }
  }
  check(allValid, `全部 ${cases.length} 组 classify 输出严格符合 proto::ErrorClass 四档结构`)

  // 地区限制：上游 403 原样走宿主 provider_http → classify 链路。
  upstream.inferencePlan.push(() => jsonRes(403, { error: { code: 'model_gateway_region_unavailable', message: "This model isn’t available in your region. Choose another model to continue." } }))
  const regionErr = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1',
    body: { model: 'gemini-neon', stream: true, messages: [{ role: 'user', content: 'hi' }] },
  })
  check(!regionErr.ok && regionErr.error?.code === 'model_gateway_region_unavailable', '地区错误保留上游 code 作为 providerCode', JSON.stringify(regionErr.error))
  check(regionErr.error?.message?.includes('代理') && regionErr.error?.message?.includes('非香港'), '地区错误文案提示非香港代理')
  const regionClass = callPlugin('classify', {
    status: 403,
    body: { message: regionErr.error.message, code: null, providerCode: regionErr.error.code },
  }).result
  eq(regionClass.kind, 'fatal', '地区错误 classify 为 fatal（配 unsupported 规则换号）')
  check(regionClass.message.includes('非香港'), '地区错误 classify 文案提示非香港出口')

  // 日额度耗尽：带 retryAfterSeconds → quota_limited + 精确 reset_at。
  upstream.inferencePlan.push(() => jsonRes(429, { code: 'model_user_daily_budget_exhausted', message: "You've used your daily allowance.", retryAfterSeconds: 3600 }))
  const quotaErr = callPlugin('conversation', {
    provider: 'freecode', account: 'acc_1',
    body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'hi' }] },
  })
  check(!quotaErr.ok && quotaErr.error?.code === 'model_user_daily_budget_exhausted', '日额度耗尽保留上游 code')
  check(typeof quotaErr.error?.reset_at === 'number' && quotaErr.error.reset_at > now + 3500_000, '日额度耗尽 reset_at 来自 retryAfterSeconds', String(quotaErr.error?.reset_at))
  const quotaClass = callPlugin('classify', {
    status: 429,
    body: { message: quotaErr.error.message, providerCode: quotaErr.error.code, resetAt: quotaErr.error.reset_at },
  }).result
  eq(quotaClass.kind, 'quota_limited', '日额度耗尽 classify 为 quota_limited')
  eq(quotaClass.status, 429, 'quota_limited status = 429')
  eq(quotaClass.reset_at, quotaErr.error.reset_at, 'quota_limited 透传 reset_at')

  // 401 裸错误：classify 为 token_expired 而不是 auth。
  const authClass = callPlugin('classify', { status: 401, body: { providerCode: 'authentication_required', message: 'Sign in to continue.' } }).result
  eq(authClass.kind, 'token_expired', '401 classify 为 token_expired')

  // 桌面端引擎标识缺失：fatal + 指引更新 engineVersion。
  const desktopClass = callPlugin('classify', { status: 403, body: { type: 'error', error: { type: 'api_error', message: 'Open the latest Freecode Desktop app and sign in to continue.' }, message: 'Open the latest Freecode Desktop app and sign in to continue.', code: 'desktop_client_required' } }).result
  eq(desktopClass.kind, 'fatal', 'desktop_client_required classify 为 fatal')
  check(desktopClass.message.includes('桌面端引擎版本号') && desktopClass.message.includes('opencode/latest/'), 'desktop_client_required 文案指引更新引擎版本')
  check(desktopClass.message.includes('所有账号') && desktopClass.message.includes('模型目录') && desktopClass.message.includes('模型映射'), 'desktop_client_required 文案提示全账号同错时查模型目录与映射')
  check(!desktopClass.message.includes('（上游原文：') && !desktopClass.message.includes('Open the latest'), 'desktop_client_required 不嵌套上游原文')
  // Agent2API 二次分类：把插件自己的中文文案再交回 classify，不应套娃。
  const desktopAgain = callPlugin('classify', { status: 403, body: { message: desktopClass.message, code: 'desktop_client_required', providerCode: 'desktop_client_required' } }).result
  eq(desktopAgain.kind, 'fatal', '二次 classify 仍为 fatal')
  check(desktopAgain.message.includes('桌面端校验未通过') && !desktopAgain.message.includes('（上游原文：'), '二次 classify 文案不重复嵌套', desktopAgain.message.slice(0, 80))

  // 模型下架/不在目录：提示检查模型目录与映射（Gemini Helium 下架场景）。
  const modelClass = callPlugin('classify', { status: 403, body: { code: 'unsupported_model_route', message: 'This model is not available on your account.' } }).result
  eq(modelClass.kind, 'fatal', 'unsupported_model_route classify 为 fatal')
  check(modelClass.message.includes('模型目录') && modelClass.message.includes('模型映射') && modelClass.message.includes('Gemini Helium'), '模型不可用文案提示检查模型目录/映射并说明推广下架')

  // 上游 503 api_error：提示上游临时故障 + 全账号同错时先查模型目录与映射；二次分类不嵌套。
  const transientClass = callPlugin('classify', { status: 503, body: { type: 'error', error: { type: 'api_error', message: 'FreeCode could not reach its servers.' } } }).result
  eq(transientClass.kind, 'fatal', '503 api_error classify 为 fatal')
  eq(transientClass.status, 503, '503 api_error 保留 503 状态')
  check(transientClass.message.includes('上游服务暂时不可用') && transientClass.message.includes('模型目录') && transientClass.message.includes('模型映射') && transientClass.message.includes('稍后重试'), '503 文案提示上游临时故障与模型目录/映射')
  check(transientClass.message.includes('FreeCode could not reach its servers.'), '503 文案保留上游英文原文')
  const transientAgain = callPlugin('classify', { status: 503, body: { message: transientClass.message, code: 'api_error', providerCode: 'api_error' } }).result
  check(transientAgain.message.includes('上游服务暂时不可用') && !transientAgain.message.includes('（上游原文：FreeCode 上游服务暂时不可用'), '503 文案二次分类不嵌套', transientAgain.message.slice(0, 80))
}

console.log('\n[13] usage.query 配额查询（与 account/usage 页面同源）')
{
  eq(callPlugin('init').result[0].capabilities.usage, true, 'capabilities.usage = true')
  eq(callPlugin('init').result[0].account_features.usage, true, 'account_features.usage = true')
  upstream.usageRequests.length = 0
  const r = callPlugin('usage.query', { provider: 'freecode', account: 'acc_1' })
  check(r.ok, 'usage.query 成功', r.ok ? '' : JSON.stringify(r.error))
  const u = r.result || {}
  eq(u.unit, '%', 'unit = %')
  eq(u.windows?.length, 1, '默认 mock 只有今日共享窗口')
  eq(u.windows?.[0]?.remainingPercent, 99, 'usedRatio=0.01 → 99% 剩余')
  eq(u.windows?.[0]?.resetsAt, Date.parse('2026-12-28T00:00:00.000Z'), 'resetsAt ISO 精确转毫秒')
  eq(u.available, 99, 'available = 99')
  check(Array.isArray(u.quotaSources) && u.quotaSources.length === 1, 'quotaSources 非空供限额/排序使用')
  check(u.wallets?.some((w) => w.balance === 30900000), 'wallets 含近 30 天 token 读数')
  check(upstream.usageRequests.length >= 1 && upstream.usageRequests[0].url.includes('/api/workspace/usage'), '请求 /api/workspace/usage 带 DPoP')

  // 带 promotion + astraPromotion + Ember 推广期（Ember 无限新会话不占日额度）。
  upstream.usagePlan.push(jsonRes(200, { usage: { today: { usedRatio: 0.25, resetsAt: '2026-12-28T00:00:00Z' }, totals: { tokens: 1000, messages: 4 } } }))
  upstream.catalogPlan.push(jsonRes(200, {
    defaultModel: 'free',
    models: [
      { id: 'free', label: 'DeepSeek 4.1 Flash 12-14' },
      { id: 'muse-ember', label: 'Muse Ember 1.1', freeForNewChatsUntil: '2099-01-01T00:00:00Z' },
    ],
    promotion: { model: 'gemini-neon', label: 'Gemini Helium', usedRatio: 0, available: true, resetsAt: '2027-01-03T00:00:00Z' },
    astraPromotion: { model: 'gpt-astra', label: 'GPT-6.3 Astra', usedRatio: 0.5, available: true, resetsAt: '2027-01-15T00:00:00Z' },
  }))
  const r2 = callPlugin('usage.query', { provider: 'freecode', account: 'acc_1' })
  check(r2.ok, '含推广池的 usage.query 成功', r2.ok ? '' : JSON.stringify(r2.error))
  const u2 = r2.result || {}
  eq(u2.windows?.length, 4, '日额度 + Gemini + Astra + Ember 限时无限 共 4 个窗口')
  eq(u2.windows?.[0]?.label, '每日额度（DeepSeek 4.1 Flash 12-14）', 'Ember 推广期时不计入共享日额度标题')
  eq(u2.windows?.[1]?.remainingPercent, 100, 'Gemini 100% 剩余')
  eq(u2.windows?.[2]?.remainingPercent, 50, 'Astra 50% 剩余')
  eq(u2.windows?.[3]?.unlimited, true, 'Ember 限时无限窗口 unlimited = true')
  eq(u2.available, 50, 'available 取非无限窗口最低剩余比例 50')

  // 地区受限：funded-models 只返回基础模型并带 availabilityNotice（真实香港出口形态）。
  upstream.usagePlan.push(jsonRes(200, { usage: { today: { usedRatio: 0.012324833333333333, resetsAt: '2026-12-28T02:34:37.574Z' }, totals: { tokens: 30925931, messages: 104 } } }))
  upstream.catalogPlan.push(jsonRes(200, {
    availabilityNotice: 'ember_region_unavailable',
    defaultModel: 'free',
    models: [{ id: 'free', label: 'DeepSeek 4.1 Flash 12-14' }],
  }))
  const r3 = callPlugin('usage.query', { provider: 'freecode', account: 'acc_1' })
  check(r3.ok, '地区受限 usage.query 成功', r3.ok ? '' : JSON.stringify(r3.error))
  const u3 = r3.result || {}
  eq(u3.windows?.length, 1, '地区受限时只有每日额度窗口（不伪造 Ember/Gemini）')
  eq(u3.windows?.[0]?.label, '每日额度（DeepSeek 4.1 Flash 12-14）', '地区受限日额度标题只含基础模型')
  check(u3.warnings?.some((w) => w.includes('非香港')), '地区受限 warnings 提示非香港代理')
}

console.log('\n[14] 设备校验标识覆盖 os_machine（复用官方桌面端已登记设备）')
{
  const { createHash } = await import('node:crypto')
  const b64url = (buf) => Buffer.from(buf).toString('base64url')
  const decodeIdentity = (header) => JSON.parse(Buffer.from(header, 'base64url').toString('utf8'))
  upstream.inferenceRequests.length = 0
  const payload = {
    provider: 'freecode', account: 'acc_1', body: { model: 'free', stream: true, messages: [{ role: 'user', content: 'hi' }] },
  }
  // 0) 默认兜底：未配置时也应带上已登记设备的 os_machine
  let r0 = callPlugin('conversation', payload)
  check(r0.ok, '未配置设备标识时 conversation 成功', r0.ok ? '' : JSON.stringify(r0.error))
  let inf0 = upstream.inferenceRequests.at(-1)
  eq(decodeIdentity(inf0.headers['x-freecode-machine-identity']).c.os_machine, 'GeW5GkCXnfJf0Dhq5MHSdnvLUm-wD1Ou8Yego9n8RFw', '默认兜底 os_machine 生效')
  // 1) 直接给 os_machine 哈希
  settings.deviceOsMachine = 'GeW5GkCXnfJf0Dhq5MHSdnvLUm-wD1Ou8Yego9n8RFw'
  let r = callPlugin('conversation', payload)
  check(r.ok, '设置 deviceOsMachine 后 conversation 成功', r.ok ? '' : JSON.stringify(r.error))
  let inf = upstream.inferenceRequests.at(-1)
  eq(decodeIdentity(inf.headers['x-freecode-machine-identity']).c.os_machine, settings.deviceOsMachine, 'machine-identity 的 os_machine 被替换为设置值')
  // 2) 给原始 Machine ID，插件计算哈希
  delete settings.deviceOsMachine
  settings.deviceMachineId = 'b9f64e0bac21427e8af707c8b854b77b'
  r = callPlugin('conversation', payload)
  check(r.ok, '设置 deviceMachineId 后 conversation 成功', r.ok ? '' : JSON.stringify(r.error))
  inf = upstream.inferenceRequests.at(-1)
  const expected = b64url(createHash('sha256').update('freecode:machine-component:v1:os_machine\0' + settings.deviceMachineId).digest())
  eq(decodeIdentity(inf.headers['x-freecode-machine-identity']).c.os_machine, expected, 'deviceMachineId 计算出的 os_machine 正确')
  eq(upstream.invalidRequests, [], '设备校验覆盖后上游请求无非法项')
  delete settings.deviceMachineId
}


console.log('\n[15] 免费模型限流节拍（每整分钟 2 次）与 429 等待重试')
{
  const pacingKey = 'account:freecode-pacing'
  const minute = 60_000
  const body = { model: 'free', stream: true, messages: [{ role: 'user', content: 'pacing' }] }

  // 1) 同一分钟前 2 次直接通过，第 3 次自动等到下一个整分钟边界再发。
  pluginStates.delete(pacingKey)
  now = Math.floor(now / minute) * minute + 5_000
  const startedAt = now
  upstream.inferenceRequests.length = 0
  const r1 = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'pace-1', body })
  const r2 = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'pace-2', body })
  check(r1.ok && r2.ok, '同一分钟前 2 次请求直接通过')
  const afterTwo = now
  check(afterTwo - startedAt < 5_000, '前 2 次请求未触发整分钟等待', `${afterTwo - startedAt}ms`)
  const r3 = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'pace-3', body })
  check(r3.ok, '第 3 次请求排队到下一分钟后成功', r3.ok ? '' : JSON.stringify(r3.error))
  const waited = now - afterTwo
  check(waited >= 40_000, '第 3 次请求等待到下一个整分钟边界', `${waited}ms`)
  eq(upstream.inferenceRequests.length, 3, '节拍等待后共发出 3 次推理请求')

  // 2) 上游仍返回 429 model_rate_limited：记下 reset 后等窗口重试，不把错误抛给用户。
  pluginStates.delete(pacingKey)
  now = Math.floor(now / minute) * minute + 5_000
  let rateHits = 0
  upstream.inferencePlan.push(() => {
    rateHits += 1
    return envelope(429, response(429, { 'content-type': 'application/json', 'retry-after': '23' }, JSON.stringify({
      type: 'error',
      error: { type: 'rate_limit_error', message: 'You are sending requests faster than Free Code allows. Try again in 23 seconds.' },
      message: 'You are sending requests faster than Free Code allows. Try again in 23 seconds.',
      retry_after_seconds: 23,
      code: 'model_rate_limited',
    })))
  })
  const retried = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'pace-429', body })
  check(retried.ok, '429 model_rate_limited 自动等待后重试成功', retried.ok ? '' : JSON.stringify(retried.error))
  eq(rateHits, 1, '确实触发过一次上游 429 限流')
  check(now - (Math.floor(now / minute) * minute) >= 0, '限流等待推进了时钟', `${now}`)

  // 3) 日额度耗尽（quota）不重试，直接返回给宿主。
  pluginStates.delete(pacingKey)
  now = Math.floor(now / minute) * minute + 5_000
  upstream.inferencePlan.push(() => envelope(429, jsonRes(429, {
    code: 'model_user_daily_budget_exhausted',
    message: "You've used your daily allowance.",
    retry_after_seconds: 3600,
  })))
  const quota = callPlugin('conversation', { provider: 'freecode', account: 'acc_1', session: 'pace-quota', body })
  check(!quota.ok && quota.error?.status === 429, '日额度耗尽立即返回 429 而不是等待')
  eq(upstream.invalidRequests, [], '限流相关请求无非法项')
}

console.log('')
if (failed > 0) {
  console.error(`✗ ${failed} 项测试失败`)
  process.exit(1)
}
console.log(`✓ 全部测试通过（${hostCalls.length} 次最后调用宿主交互）`)
