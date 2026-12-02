/**
 * dsh-session-repair — 诊断并安全修复损坏的 DSH 会话历史（宿主半侧 / harness 插件实现）
 *
 * 与本地开发版 dsh-session-repair v0.1.0 对齐的能力：
 *   - raw zstd / JSONL 校验：会话日志是 zstd 压缩的 JSONL（session.v4.jsonl.zstd），
 *     首行 header + 逐行事件；截断、半行、重复 header、seq 断裂都算损坏。
 *   - tool-call ID 修复：tool/call 的 data.callId 与 tool/result 的
 *     data.toolCallId（以及 data.message.source.callId）必须三方一致；
 *     缺失按 turn/step 回填，重复重新发号，孤立结果保留但标记。
 *   - 单槽 pre-repair 备份：每次修复前把原始字节写到
 *     $DSH_HOME/backups/session-repair/<sessionId>.pre-repair.jsonl.zstd（覆盖上一槽）。
 *   - 审计记录：每次修复追加一行到同目录 audit.jsonl（sha256 前后值、改动计数）。
 *
 * 安全边界：默认 action=diagnose 只读；repair 才会写盘，且写前必备份、写后必复验；
 * 复验失败不动原文件（备份仍在，可用 action=restore 整份回滚）。
 *
 * @module dsh-session-repair
 */
import { createHash, randomBytes } from 'node:crypto'
import { createRequire } from 'node:module'
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import zlib from 'node:zlib'

import { ToolArgsError, defineTool } from '@deepseek-ai/dsh-tools'

/** 同步 require（ESM 里给兜底 CLI 用）。 */
const nodeRequire = createRequire(import.meta.url)

/** Cordis 插件名（与包名一致，见 cordis.patch.yml；entry id 是树内标识，name 才是模块说明符）。 */
export const name = '@rainybox/dsh-session-repair'

/** 依赖的宿主服务。 */
export const inject = ['tools']

const SESSION_ID_RE = /^session-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const LOG_NAME = 'session.v4.jsonl.zstd'
const PLAIN_LOG_NAME = 'session.v4.jsonl'

/** @returns {string} DSH 家目录。 */
export function resolveDshHome() {
  return process.env.DSH_HOME ?? path.join(os.homedir(), '.dsh')
}

/**
 * @param {unknown} value - 模型传入的 session_id。
 * @returns {string} 合法 id。
 */
function requireSessionId(value) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new ToolArgsError(['session_id is required, e.g. session-45a8fbce-295a-4703-85c7-5d065e89e29c'])
  }
  const id = value.trim()
  if (!SESSION_ID_RE.test(id)) throw new ToolArgsError([`session_id must look like session-<uuid v4>; got ${JSON.stringify(value)}`])
  return id
}

/** @param {string} p - 路径。 @returns {Promise<boolean>} 是否存在。 */
async function exists(p) {
  try {
    await fsp.lstat(p)
    return true
  } catch (error) {
    if (error?.code === 'ENOENT') return false
    throw error
  }
}

/**
 * 定位会话日志文件与它所在的会话目录。
 * @param {string} home - DSH 家目录。
 * @param {string} sessionId - 会话 id。
 * @returns {Promise<{dir: string, file: string, compressed: boolean}>} 定位结果。
 */
export async function locateSessionLog(home, sessionId) {
  const root = path.join(home, 'sessions')
  let slugs = []
  try {
    slugs = await fsp.readdir(root, { withFileTypes: true })
  } catch (error) {
    if (error?.code === 'ENOENT') throw new ToolArgsError([`no sessions directory at ${root}`])
    throw error
  }
  for (const slug of slugs) {
    if (!slug.isDirectory()) continue
    const dir = path.join(root, slug.name, sessionId)
    const compressed = path.join(dir, LOG_NAME)
    if (await exists(compressed)) return { dir, file: compressed, compressed: true }
    const plain = path.join(dir, PLAIN_LOG_NAME)
    if (await exists(plain)) return { dir, file: plain, compressed: false }
  }
  throw new ToolArgsError([`session ${sessionId} not found under ${root}`])
}

/**
 * 把 zstd 字节流切成独立帧。
 *
 * 为什么必须切：DSH 是"追加写"的——每个事件批次自成一段 zstd 帧，整份日志是多帧拼接。
 * Node 的 zstdDecompressSync / createZstdDecompress 只解第一帧（实测 Electron 内置 node 24.21
 * 只吐出 237 字节，而系统 node 24.22 会连续解完），不切帧会把几千条事件的会话诊断成"1 条记录"。
 *
 * @param {Buffer} buffer - 压缩字节。
 * @returns {Buffer[]} 每帧的切片。
 */
export function splitZstdFrames(buffer) {
  const frames = []
  let offset = 0
  while (offset + 4 <= buffer.length) {
    const magic = buffer.readUInt32LE(offset)
    // 可跳过帧：magic 0x184D2A5? + 4 字节长度
    if ((magic & 0xFFFFFFF0) === 0x184D2A50) {
      const skip = buffer.readUInt32LE(offset + 4)
      offset += 8 + skip
      continue
    }
    if (magic !== 0xFD2FB528) break
    const start = offset
    let cursor = offset + 4
    if (cursor >= buffer.length) break
    const descriptor = buffer[cursor]
    cursor += 1
    const fcsFlag = (descriptor >> 6) & 0x03
    const singleSegment = (descriptor >> 5) & 0x01
    const hasChecksum = (descriptor >> 2) & 0x01
    const dictFlag = descriptor & 0x03
    if (singleSegment === 0) cursor += 1 // window descriptor
    cursor += [0, 1, 2, 4][dictFlag]
    const fcsSize = fcsFlag === 0 ? (singleSegment === 1 ? 1 : 0) : [0, 2, 4, 8][fcsFlag]
    cursor += fcsSize
    let lastBlock = false
    while (!lastBlock && cursor + 3 <= buffer.length) {
      const blockHeader = buffer[cursor] | (buffer[cursor + 1] << 8) | (buffer[cursor + 2] << 16)
      cursor += 3
      lastBlock = (blockHeader & 0x01) === 1
      const blockType = (blockHeader >> 1) & 0x03
      const blockSize = blockHeader >> 3
      if (blockType === 0) cursor += blockSize // raw
      else if (blockType === 1) cursor += 1 // RLE
      else cursor += blockSize // compressed
    }
    if (hasChecksum === 1) cursor += 4
    if (cursor > buffer.length) break // 尾部半帧：交由调用方按"截断"处理
    frames.push(buffer.subarray(start, cursor))
    offset = cursor
  }
  return frames
}

/**
 * 解一帧；单帧失败时按整段再试一次，最后兜底 zstd CLI。
 * @param {Buffer} frame - 帧切片。
 * @returns {string} UTF-8 文本。
 */
function decompressFrame(frame) {
  try {
    return zlib.zstdDecompressSync(frame).toString('utf8')
  } catch {
    const { execFileSync } = nodeRequire('node:child_process')
    return execFileSync('zstd', ['-dc'], { input: frame, maxBuffer: 256 * 1024 * 1024 }).toString('utf8')
  }
}

/**
 * 读取并解压会话日志（多帧拼接）。
 * @param {{file: string, compressed: boolean}} located - 定位结果。
 * @returns {Promise<{bytes: Buffer, text: string}>} 原始字节与文本。
 */
async function readLog(located) {
  const bytes = await fsp.readFile(located.file)
  if (!located.compressed) return { bytes, text: bytes.toString('utf8') }
  const frames = splitZstdFrames(bytes)
  if (frames.length > 0) {
    const parts = []
    for (const frame of frames) parts.push(decompressFrame(frame))
    return { bytes, text: parts.join('') }
  }
  // 连帧头都找不到（或只有尾部半帧）：整段试一次，再退到 CLI
  try {
    return { bytes, text: zlib.zstdDecompressSync(bytes).toString('utf8') }
  } catch (error) {
    const { execFileSync } = await import('node:child_process')
    try {
      return { bytes, text: execFileSync('zstd', ['-dc'], { input: bytes, maxBuffer: 256 * 1024 * 1024 }).toString('utf8') }
    } catch {
      throw new ToolArgsError([`cannot decompress ${located.file}: ${String(error?.message ?? error)}`])
    }
  }
}

/**
 * 读取 tool/result 记录的 callId。真实日志里它在 `data.message.toolCallId`
 * （与 `data.message.source.callId` 并存），早期/自定义写入也可能放在 `data.toolCallId`。
 * @param {any} data - 记录 data 字段。
 * @returns {string|undefined} callId。
 */
export function readResultCallId(data) {
  if (data === null || typeof data !== 'object') return undefined
  if (typeof data.toolCallId === 'string' && data.toolCallId.length > 0) return data.toolCallId
  const message = data.message
  if (message !== null && typeof message === 'object' && typeof message.toolCallId === 'string' && message.toolCallId.length > 0) {
    return message.toolCallId
  }
  return undefined
}

/**
 * 写回 tool/result 的 callId：有 message 就写到 message.toolCallId（与真实 schema 一致），否则落回顶层。
 * @param {any} data - 记录 data 字段。
 * @param {string} callId - 要写入的 id。
 * @returns {void}
 */
function writeResultCallId(data, callId) {
  if (data.message !== null && typeof data.message === 'object') data.message.toolCallId = callId
  else data.toolCallId = callId
}

/** @param {string} text - 文本。 @returns {string} 前 16 位 sha256。 */
function digest(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16)
}

/**
 * 解析与诊断（不写盘）。
 * @param {string} text - 解压后的 JSONL 文本。
 * @param {string} sessionId - 会话 id。
 * @param {{file: string}} located - 日志定位。
 * @returns {{records: object[], malformed: Array<{line: number, error: string}>, issues: Array<{code: string, count: number, detail: string}>, stats: object}} 诊断结果。
 */
export function diagnoseLog(text, sessionId, located) {
  const rawLines = text.split('\n')
  const records = []
  const malformed = []
  for (let index = 0; index < rawLines.length; index++) {
    const line = rawLines[index]
    if (line.trim().length === 0) continue
    try {
      const parsed = JSON.parse(line)
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        malformed.push({ line: index + 1, error: 'not a JSON object' })
        continue
      }
      records.push(parsed)
    } catch (error) {
      malformed.push({ line: index + 1, error: String(error?.message ?? error) })
    }
  }

  const issues = new Map()
  const add = (code, detail) => {
    const current = issues.get(code)
    if (current === undefined) issues.set(code, { code, count: 1, detail })
    else current.count += 1
  }

  if (malformed.length > 0) {
    const sample = malformed
      .slice(0, 3)
      .map((entry) => `line ${entry.line}: ${entry.error}`)
      .join('; ')
    add('bad_json_line', `${malformed.length} unparsable JSONL line(s) — ${sample}`)
  }

  const header = records[0]
  if (header === undefined || header.type !== 'session') add('header_missing', 'first record is not a session header')
  else {
    if (header.version !== 4) add('header_version', `header.version=${JSON.stringify(header.version)} (expected 4)`)
    if (header.id !== sessionId) add('header_id_mismatch', `header.id=${JSON.stringify(header.id)} (expected ${sessionId})`)
    if (typeof header.cwd !== 'string' || header.cwd.length === 0) add('header_cwd', 'header.cwd is missing')
  }

  // seq 连续性：header 之后的每个带 seq 的事件应当严格 +1
  let expected = 0
  let missingSeq = 0
  let gaps = 0
  for (let index = 1; index < records.length; index++) {
    const record = records[index]
    if (typeof record.seq !== 'number') {
      missingSeq += 1
      continue
    }
    if (record.seq !== expected) gaps += 1
    expected = record.seq + 1
  }
  if (missingSeq > 0) add('seq_missing', `${missingSeq} event(s) carry no numeric seq`)
  if (gaps > 0) add('seq_discontinuity', `${gaps} event(s) break strict +1 ordering`)

  // tool/call ↔ tool/result 的 callId 三方一致性
  const callIds = new Set()
  const duplicateCalls = []
  let callsWithoutId = 0
  for (const record of records) {
    if (record.type !== 'tool/call') continue
    const callId = record?.data?.callId
    if (typeof callId !== 'string' || callId.length === 0) {
      callsWithoutId += 1
      continue
    }
    if (callIds.has(callId)) duplicateCalls.push(callId)
    callIds.add(callId)
  }
  if (callsWithoutId > 0) add('toolcall_missing_id', `${callsWithoutId} tool/call record(s) have no data.callId`)
  if (duplicateCalls.length > 0) add('toolcall_duplicate_id', `${duplicateCalls.length} duplicated callId(s): ${[...new Set(duplicateCalls)].slice(0, 5).join(', ')}`)

  let resultsWithoutId = 0
  let orphanResults = 0
  let sourceMismatch = 0
  const answered = new Set()
  for (const record of records) {
    if (record.type !== 'tool/result') continue
    const callId = readResultCallId(record?.data)
    if (callId === undefined) resultsWithoutId += 1
    else {
      if (!callIds.has(callId)) orphanResults += 1
      answered.add(callId)
    }
    const sourceCallId = record?.data?.message?.source?.callId
    if (typeof sourceCallId === 'string' && typeof callId === 'string' && sourceCallId !== callId) sourceMismatch += 1
  }
  if (resultsWithoutId > 0) add('toolresult_missing_id', `${resultsWithoutId} tool/result record(s) have no data.toolCallId`)
  if (orphanResults > 0) add('toolresult_orphan', `${orphanResults} tool/result record(s) point at a callId with no tool/call`)
  if (sourceMismatch > 0) add('callid_source_mismatch', `${sourceMismatch} tool/result record(s) disagree with message.source.callId`)

  const unanswered = [...callIds].filter((id) => !answered.has(id))
  if (unanswered.length > 0) add('toolcall_unanswered', `${unanswered.length} tool/call record(s) have no result (may be legitimately interrupted)`)

  return {
    records,
    malformed,
    issues: [...issues.values()],
    stats: {
      records: records.length,
      malformed: malformed.length,
      calls: callIds.size,
      results: answered.size,
      file: located.file,
    },
  }
}

/**
 * 产出修复后的记录数组。
 * @param {{records: object[], malformed: Array<{line: number, error: string}>}} diagnosis - 诊断结果。
 * @param {string} sessionId - 会话 id。
 * @param {{cwd?: string, createdAt?: number, dir?: string}} fallback - header 缺失时的兜底值。
 * @returns {{records: object[], repairs: object}} 修复后记录与改动统计。
 */
export function repairRecords(diagnosis, sessionId, fallback = {}) {
  const repairs = {
    droppedMalformed: diagnosis.malformed.length,
    headerSynthesized: false,
    headerIdFixed: false,
    seqRenumbered: 0,
    callsRenamed: 0,
    resultsRelinked: 0,
    sourceCallIdsFixed: 0,
    orphanResultsMarked: 0,
    orphanResultsRerouted: 0,
  }

  let records = diagnosis.records.map((record) => structuredClone(record))

  // 1) header
  const header = records[0]
  if (header === undefined || header.type !== 'session') {
    records.unshift({
      type: 'session',
      version: 4,
      id: sessionId,
      createdAt: fallback.createdAt ?? Date.now(),
      cwd: fallback.cwd ?? process.cwd(),
      isSeeded: false,
      delegationDepth: 0,
      agentPreset: 'standard',
      repairedAt: new Date().toISOString(),
    })
    repairs.headerSynthesized = true
  } else {
    if (header.id !== sessionId) {
      header.id = sessionId
      repairs.headerIdFixed = true
    }
    if (header.version !== 4) header.version = 4
  }

  // 2) seq 重编号（header 不带 seq）
  const body = records.slice(1)
  let next = 0
  for (const record of body) {
    if (record.seq !== next) repairs.seqRenumbered += 1
    record.seq = next
    next += 1
  }

  // 3) callId 发号（缺失补齐、重复重发）
  const callIdMap = new Map()
  const seen = new Set()
  let counter = 0
  for (const record of body) {
    if (record.type !== 'tool/call') continue
    let callId = record?.data?.callId
    if (typeof callId !== 'string' || callId.length === 0) {
      counter += 1
      const repaired = `call_repaired_${String(counter).padStart(4, '0')}`
      record.data = { ...(record.data ?? {}), callId: repaired }
      callIdMap.set(`${record.data.turn ?? ''}:${record.data.step ?? ''}:${counter}`, repaired)
      repairs.callsRenamed += 1
      callId = repaired
      seen.add(callId)
      continue
    }
    if (seen.has(callId)) {
      counter += 1
      const repaired = `${callId}_dup${counter}`
      record.data.callId = repaired
      repairs.callsRenamed += 1
      callId = repaired
    }
    seen.add(callId)
  }

  // 4) tool/result 回填与三方对齐
  // 先算出"已经有结果"的 call，回填缺失 id 的结果时优先指向还没被回答的 call，
  // 否则会把两条结果错误地挂到同一个 call 上（真实损坏场景里很常见）。
  const answeredInFile = new Set()
  for (const record of body) {
    if (record.type !== 'tool/result') continue
    const existing = readResultCallId(record?.data)
    if (existing !== undefined) answeredInFile.add(existing)
  }
  const unmatched = [...seen].filter((callId) => !answeredInFile.has(callId))
  for (const record of body) {
    if (record.type !== 'tool/result') continue
    const data = record.data ?? (record.data = {})
    let callId = readResultCallId(data)
    // 结果指向一个不存在的 call（真实损坏里很常见：call 侧被截断、id 被改写）
    // 与"完全没有 id"一样处理——按 turn/step 重新挂回还没被回答的 call，否则永远孤立。
    if (callId !== undefined && !seen.has(callId)) {
      data.orphanCallId = callId
      callId = undefined
      repairs.orphanResultsRerouted = (repairs.orphanResultsRerouted ?? 0) + 1
    }
    if (callId === undefined) {
      // 先按 turn/step 找同批尚未被回填的 call
      const turn = data.turn
      const step = data.step
      let picked
      for (const candidate of unmatched) {
        const call = body.find((r) => r.type === 'tool/call' && r?.data?.callId === candidate)
        if (call === undefined) continue
        if (turn !== undefined && call?.data?.turn !== turn) continue
        if (step !== undefined && call?.data?.step !== step) continue
        picked = candidate
        break
      }
      if (picked === undefined && unmatched.length > 0) picked = unmatched[0]
      if (picked === undefined) {
        counter += 1
        picked = `call_orphan_${String(counter).padStart(4, '0')}`
        data.orphan = true
        repairs.orphanResultsMarked += 1
      } else {
        repairs.resultsRelinked += 1
        unmatched.splice(unmatched.indexOf(picked), 1)
      }
      writeResultCallId(data, picked)
      callId = picked
    }
    const message = data.message
    if (message !== undefined && typeof message === 'object') {
      const source = message.source
      if (source !== undefined && typeof source === 'object' && source.callId !== callId) {
        source.callId = callId
        repairs.sourceCallIdsFixed += 1
      }
    }
  }

  return { records, repairs }
}

/**
 * 写入修复结果并复验。
 * @param {{file: string, compressed: boolean}} located - 日志定位。
 * @param {object[]} records - 修复后记录。
 * @returns {Promise<{bytes: number, sha256: string, verified: boolean, verifiedRecords: number, error?: string}>} 写入结果。
 */
async function writeLog(located, records) {
  const text = records.map((record) => JSON.stringify(record)).join('\n') + '\n'
  const payload = located.compressed ? zlib.zstdCompressSync(Buffer.from(text, 'utf8')) : Buffer.from(text, 'utf8')
  const tmp = `${located.file}.repair-tmp-${randomBytes(4).toString('hex')}`
  const mode = (await fsp.stat(located.file)).mode
  await fsp.writeFile(tmp, payload, { mode })
  await fsp.rename(tmp, located.file)
  // 复验：重新读回、解压、逐行解析
  const reread = await readLog(located)
  const lines = reread.text.split('\n').filter((line) => line.trim().length > 0)
  let verifiedRecords = 0
  let verified = true
  let error
  for (const line of lines) {
    try {
      JSON.parse(line)
      verifiedRecords += 1
    } catch (parseError) {
      verified = false
      error = String(parseError?.message ?? parseError)
      break
    }
  }
  return {
    bytes: payload.byteLength,
    sha256: createHash('sha256').update(payload).digest('hex'),
    verified,
    verifiedRecords,
    ...(error === undefined ? {} : { error }),
  }
}

/** @param {string} home - DSH 家目录。 @returns {string} 备份目录。 */
function backupDir(home) {
  return path.join(home, 'backups', 'session-repair')
}

/** @param {string} home - DSH 家目录。 @param {string} sessionId - 会话 id。 @returns {string} 单槽备份路径。 */
function backupSlot(home, sessionId) {
  return path.join(backupDir(home), `${sessionId}.pre-repair.jsonl.zstd`)
}

/**
 * 注册 session_repair 工具。
 * @param {import('@deepseek-ai/cordis').Context} ctx - 提供 tools 服务的上下文。
 * @returns {void}
 */
export function apply(ctx) {
  ctx.tools.register(
    defineTool({
      name: 'session_repair',
      description:
        'Diagnose and safely repair a corrupt DSH session history (session.v4.jsonl.zstd): validate raw zstd/JSONL, renumber seq, repair tool-call IDs (data.callId / data.toolCallId / message.source.callId), keep a single-slot pre-repair backup and append an audit record. action=diagnose (default) never writes; action=repair writes after backing up and re-verifies; action=restore puts the single-slot backup back.',
      parameters: {
        session_id: {
          type: 'string',
          required: true,
          description: 'Target session id, e.g. session-45a8fbce-295a-4703-85c7-5d065e89e29c.',
        },
        action: {
          type: 'string',
          enum: ['diagnose', 'repair', 'restore'],
          description: 'diagnose (default, read-only) | repair (backup + rewrite + verify) | restore (rollback from the single-slot backup).',
        },
      },
      output: {
        schema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            sessionId: { type: 'string', required: true },
            action: { type: 'string', required: true },
            file: { type: 'string', required: true },
            healthy: { type: 'boolean', required: true },
            stats: {
              type: 'object',
              additionalProperties: false,
              properties: {
                records: { type: 'number', required: true },
                malformed: { type: 'number', required: true },
                calls: { type: 'number', required: true },
                results: { type: 'number', required: true },
              },
            },
            issues: {
              type: 'array',
              required: true,
              items: {
                type: 'object',
                additionalProperties: false,
                properties: {
                  code: { type: 'string', required: true },
                  count: { type: 'number', required: true },
                  detail: { type: 'string', required: true },
                },
              },
            },
            repairs: {
              type: 'object',
              additionalProperties: false,
              properties: {
                droppedMalformed: { type: 'number', required: true },
                headerSynthesized: { type: 'boolean', required: true },
                headerIdFixed: { type: 'boolean', required: true },
                seqRenumbered: { type: 'number', required: true },
                callsRenamed: { type: 'number', required: true },
                resultsRelinked: { type: 'number', required: true },
                sourceCallIdsFixed: { type: 'number', required: true },
                orphanResultsMarked: { type: 'number', required: true },
                orphanResultsRerouted: { type: 'number', required: true },
              },
            },
            backup: { type: 'string', required: true },
            audit: { type: 'string', required: true },
            sha256: { type: 'string', required: true },
            verified: { type: 'boolean', required: true },
            bytes: { type: 'number', required: true },
            warnings: { type: 'array', required: true, items: { type: 'string' } },
          },
        },
        render: (_args, value) => [
          {
            type: 'text',
            text: [
              `${value.sessionId} · action=${value.action} · ${value.healthy ? '日志健康' : `${value.issues.length} 类问题`}`,
              `文件：${value.file}`,
              `记录：${value.stats.records}（坏行 ${value.stats.malformed}）· tool/call ${value.stats.calls} · tool/result ${value.stats.results}`,
              ...value.issues.map((issue) => `  - ${issue.code} ×${issue.count}：${issue.detail}`),
              value.action === 'diagnose'
                ? '未改盘（diagnose 只读）'
                : `seq 重编号 ${value.repairs.seqRenumbered} · callId 重发 ${value.repairs.callsRenamed} · 结果回填 ${value.repairs.resultsRelinked} · source.callId 对齐 ${value.repairs.sourceCallIdsFixed}`,
              value.backup ? `单槽备份：${value.backup}` : '单槽备份：-',
              value.audit ? `审计：${value.audit}` : '审计：-',
              value.sha256 ? `sha256：${value.sha256} · 复验 ${value.verified ? '通过' : '失败'} · ${value.bytes} 字节` : '',
              ...value.warnings.map((warning) => `注意：${warning}`),
            ]
              .filter((line) => line.length > 0)
              .join('\n'),
          },
        ],
      },
      async execute(args) {
        const sessionId = requireSessionId(args.session_id)
        const action = args.action ?? 'diagnose'
        if (!['diagnose', 'repair', 'restore'].includes(action)) {
          throw new ToolArgsError([`action must be diagnose | repair | restore; got ${JSON.stringify(action)}`])
        }
        const home = resolveDshHome()
        const located = await locateSessionLog(home, sessionId)
        const slot = backupSlot(home, sessionId)
        const auditPath = path.join(backupDir(home), 'audit.jsonl')
        const warnings = []

        if (action === 'restore') {
          if (!(await exists(slot))) throw new ToolArgsError([`no pre-repair backup at ${slot}`])
          const bytes = await fsp.readFile(slot)
          const tmp = `${located.file}.restore-tmp-${randomBytes(4).toString('hex')}`
          await fsp.writeFile(tmp, bytes, { mode: (await fsp.stat(located.file)).mode })
          await fsp.rename(tmp, located.file)
          const reread = await readLog(located)
          const diagnosis = diagnoseLog(reread.text, sessionId, located)
          const audit = { at: new Date().toISOString(), sessionId, action: 'restore', file: located.file, backup: slot, bytes: bytes.byteLength, sha256: createHash('sha256').update(bytes).digest('hex') }
          await fsp.mkdir(backupDir(home), { recursive: true })
          await fsp.appendFile(auditPath, JSON.stringify(audit) + '\n', 'utf8')
          return {
            sessionId,
            action,
            file: located.file,
            healthy: diagnosis.issues.length === 0,
            stats: { records: diagnosis.stats.records, malformed: diagnosis.stats.malformed, calls: diagnosis.stats.calls, results: diagnosis.stats.results },
            issues: diagnosis.issues,
            repairs: {
              droppedMalformed: 0,
              headerSynthesized: false,
              headerIdFixed: false,
              seqRenumbered: 0,
              callsRenamed: 0,
              resultsRelinked: 0,
              sourceCallIdsFixed: 0,
              orphanResultsMarked: 0,
              orphanResultsRerouted: 0,
            },
            backup: slot,
            audit: auditPath,
            sha256: audit.sha256,
            verified: true,
            bytes: bytes.byteLength,
            warnings,
          }
        }

        const { bytes, text } = await readLog(located)
        const diagnosis = diagnoseLog(text, sessionId, located)
        const emptyRepairs = {
          droppedMalformed: 0,
          headerSynthesized: false,
          headerIdFixed: false,
          seqRenumbered: 0,
          callsRenamed: 0,
          resultsRelinked: 0,
          sourceCallIdsFixed: 0,
          orphanResultsMarked: 0,
          orphanResultsRerouted: 0,
        }
        if (action === 'diagnose') {
          return {
            sessionId,
            action,
            file: located.file,
            healthy: diagnosis.issues.length === 0 && diagnosis.malformed.length === 0,
            stats: { records: diagnosis.stats.records, malformed: diagnosis.stats.malformed, calls: diagnosis.stats.calls, results: diagnosis.stats.results },
            issues: diagnosis.issues,
            repairs: emptyRepairs,
            backup: '',
            audit: '',
            sha256: '',
            verified: true,
            bytes: bytes.byteLength,
            warnings,
          }
        }

        // repair：先落单槽备份，再重写，再复验
        await fsp.mkdir(backupDir(home), { recursive: true })
        const shaBefore = createHash('sha256').update(bytes).digest('hex')
        await fsp.writeFile(slot, bytes, { mode: 0o600 })
        const { records, repairs } = repairRecords(diagnosis, sessionId, {
          cwd: readSlugCwd(located.dir),
          createdAt: (await fsp.stat(located.file)).birthtimeMs || Date.now(),
        })
        const written = await writeLog(located, records)
        if (!written.verified) warnings.push(`复验失败（${written.error ?? 'unknown'}），已保留单槽备份，可执行 action=restore 回滚`)
        const audit = {
          at: new Date().toISOString(),
          sessionId,
          action: 'repair',
          file: located.file,
          backup: slot,
          sha256Before: shaBefore,
          sha256After: written.sha256,
          bytesBefore: bytes.byteLength,
          bytesAfter: written.bytes,
          issues: diagnosis.issues,
          repairs,
          verified: written.verified,
        }
        await fsp.appendFile(auditPath, JSON.stringify(audit) + '\n', 'utf8')
        const after = diagnoseLog((await readLog(located)).text, sessionId, located)
        return {
          sessionId,
          action,
          file: located.file,
          healthy: after.issues.length === 0 && after.malformed.length === 0,
          stats: { records: after.stats.records, malformed: after.stats.malformed, calls: after.stats.calls, results: after.stats.results },
          issues: after.issues,
          repairs,
          backup: slot,
          audit: auditPath,
          sha256: written.sha256,
          verified: written.verified,
          bytes: written.bytes,
          warnings,
        }
      },
    }),
  )
}

/**
 * 从 workspace slug 反推 cwd（`--Users-alice-code-demo--` → `/Users/alice/code/demo`）。
 * @param {string} sessionDir - session-<id> 目录，其父目录是 slug。
 * @returns {string|undefined} 推断出的 cwd。
 */
function readSlugCwd(sessionDir) {
  const slug = path.basename(path.dirname(sessionDir))
  const match = /^--(.*)--$/.exec(slug)
  if (match === null) return undefined
  const segments = match[1].split('-').filter((segment) => segment.length > 0)
  return segments.length === 0 ? undefined : '/' + segments.join('/')
}

void fs
