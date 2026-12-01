import { createHash, timingSafeEqual } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { config } from './config.ts'
import { audit } from './audit.ts'
import { rateLimit } from './ratelimit.ts'
import { clientIp } from './protocol.ts'
import { createDirectory, type DirectoryUser } from './directory.ts'

/**
 * SCIM 2.0 只读目录:资源拼装 + 查询参数解析 + HTTP 端点(令牌鉴权/路由见 index.ts)
 */

/** SCIM 2.0 核心 User schema */
export const SCIM_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User'
/** 企业扩展(工号/部门) */
export const SCIM_ENTERPRISE_SCHEMA = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'
/** ListResponse 消息 schema */
export const SCIM_LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse'
/** Error 消息 schema */
export const SCIM_ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error'

export interface ScimUserResource {
  schemas: string[]
  id: string
  externalId: string
  userName: string
  name: { formatted: string }
  displayName: string
  active: boolean
  emails?: Array<{ value: string; primary: boolean }>
  phoneNumbers?: Array<{ value: string; primary: boolean }>
  meta: { resourceType: 'User'; location: string }
  [SCIM_ENTERPRISE_SCHEMA]: { employeeNumber: string; department: string }
}

export interface ScimListResource {
  schemas: string[]
  totalResults: number
  itemsPerPage: number
  startIndex: number
  Resources: ScimUserResource[]
}

/** 过滤器语法不被支持(调用方应转成 SCIM 400,而不是静默忽略) */
export class ScimFilterError extends Error {
  constructor(message = 'unsupported SCIM filter') {
    super(message)
    this.name = 'ScimFilterError'
  }
}

/** 只接受 `attribute eq "value"`,属性限 userName/externalId */
const FILTER_RE = /^(userName|externalId)\s+eq\s+"([^"\\]*)"$/i

/**
 * 单个用户 → SCIM User 资源。
 * id/userName/externalId 统一取 sub(工号),便于下游按任一标识对账。
 * location 里的 sub 做 URL 编码,与路由侧 handleScimUser 的 decodeURIComponent 配对
 * (sub 含 / % 空格等字符时 location 才合法)。
 * 无邮箱/手机号时不输出对应字段(SCIM 客户端按"键不存在"判断,而不是空数组)。
 */
export function toScimUser(u: DirectoryUser, baseUrl: string): ScimUserResource {
  const base = baseUrl.replace(/\/+$/, '')
  const r: ScimUserResource = {
    schemas: [SCIM_USER_SCHEMA, SCIM_ENTERPRISE_SCHEMA],
    id: u.sub,
    externalId: u.sub,
    userName: u.sub,
    name: { formatted: u.name },
    displayName: u.name,
    // 只有明确的 'active' 才算启用:未知/缺失状态按离职处理,比 `!== 'disabled'` 更安全
    // (拼错的状态值、旧目录的 null 都不会被误当成在职账号)
    active: u.status === 'active',
    meta: { resourceType: 'User', location: `${base}/scim/v2/Users/${encodeURIComponent(u.sub)}` },
    [SCIM_ENTERPRISE_SCHEMA]: { employeeNumber: u.sub, department: u.dept }
  }
  if (u.email) r.emails = [{ value: u.email, primary: true }]
  if (u.mobile) r.phoneNumbers = [{ value: u.mobile, primary: true }]
  return r
}

/** 分页结果 → SCIM ListResponse(调用方负责先按 filter 过滤、再排序) */
export function toScimList(
  users: DirectoryUser[],
  opts: { startIndex: number; count: number; baseUrl: string }
): ScimListResource {
  // startIndex 是 1 基;count 为 0 表示只要总数不要条目
  const startIndex = Math.max(1, Math.trunc(opts.startIndex))
  const count = Math.max(0, Math.trunc(opts.count))
  const page = users.slice(startIndex - 1, startIndex - 1 + count)
  return {
    schemas: [SCIM_LIST_SCHEMA],
    totalResults: users.length,
    itemsPerPage: page.length,
    startIndex,
    Resources: page.map((u) => toScimUser(u, opts.baseUrl))
  }
}

/** 非负整数参数:非法/空一律回落默认值(SCIM 容忍客户端乱填分页参数) */
function intParam(raw: string | null, def: number): number {
  if (raw === null || raw.trim() === '') return def
  const n = Number(raw)
  return Number.isInteger(n) ? n : def
}

/** startIndex 默认 1(1 基,<1 回落 1);count 默认 100,<1 回落 100,上限 500 */
export function parsePagination(url: URL): { startIndex: number; count: number } {
  const s = intParam(url.searchParams.get('startIndex'), 1)
  const c = intParam(url.searchParams.get('count'), 100)
  return {
    startIndex: s < 1 ? 1 : s,
    count: c < 1 ? 100 : Math.min(c, 500)
  }
}

/**
 * 解析 `filter=userName eq "10001"`。
 * 只支持 userName/externalId 的 eq;其余语法抛 ScimFilterError(不静默忽略)。
 * 值不做任何反转义、原样返回 —— 调用方必须用严格相等比较,绝不拼进 LDAP 过滤器,
 * 因此值里的 `*` 只会当作普通字符,匹配不到任何人。
 */
export function parseFilter(url: URL): { attribute: 'userName' | 'externalId'; value: string } | null {
  const raw = url.searchParams.get('filter')
  if (raw === null) return null
  const m = FILTER_RE.exec(raw.trim())
  if (!m) throw new ScimFilterError(`unsupported SCIM filter: ${raw}`)
  // SCIM 属性名大小写不敏感,统一回规范写法,保证返回类型收敛
  const attribute = m[1].toLowerCase() === 'username' ? 'userName' : 'externalId'
  return { attribute, value: m[2] }
}

// ---- HTTP 层:令牌鉴权 + 只读端点 ----

/** 全量员工目录(SCIM 同步用);模块级单例,与 protocol.ts 的实例各自独立 */
const directory = createDirectory()

/** SCIM 响应(protocol.ts 的同名助手未导出,这里本地保留一份) */
function json(res: ServerResponse, status: number, payload: unknown, headers?: Record<string, string>): void {
  res.writeHead(status, { 'Content-Type': 'application/scim+json; charset=utf-8', ...headers })
  res.end(JSON.stringify(payload))
}

/** SCIM 错误响应体(status 按规范用字符串);scimType 仅在 invalidFilter 等场景出现 */
function scimError(
  res: ServerResponse,
  status: number,
  detail: string,
  opts: { headers?: Record<string, string>; scimType?: string } = {}
): void {
  const body: { schemas: string[]; status: string; scimType?: string; detail: string } = {
    schemas: [SCIM_ERROR_SCHEMA],
    status: String(status),
    ...(opts.scimType ? { scimType: opts.scimType } : {}),
    detail
  }
  json(res, status, body, opts.headers)
}

/**
 * 校验 `Authorization: Bearer <token>`。
 * - 未配置令牌 → disabled(调用方必须 503,绝不放行);
 * - 头缺失/格式错误/令牌不符 → missing(不区分原因,避免给探测者更多信息);
 * - 比较用常量时间,长度不同直接判不匹配。
 */
export function checkServiceToken(header: string | undefined, expected: string): 'ok' | 'missing' | 'disabled' {
  const want = expected.trim()
  if (want === '') return 'disabled'
  const givenToken = parseBearerToken(header)
  if (givenToken === null) return 'missing'
  const given = Buffer.from(givenToken, 'utf-8')
  const expectedBuf = Buffer.from(want, 'utf-8')
  if (given.length !== expectedBuf.length) return 'missing'
  return timingSafeEqual(given, expectedBuf) ? 'ok' : 'missing'
}

// ---- 两级限流:一级挡洪泛(鉴权前·按 IP),二级是真实配额(鉴权后·按令牌哈希) ----
//
// 绝不能合成一个桶:SSO_TRUST_PROXY 默认关闭时,后置反代场景下 clientIp() 恒为反代地址,
// 全公司共用一个 IP。若未鉴权与已鉴权流量同桶,任何人每分钟 60 个无效请求就能把合法 IM
// 的同步配额吃光(全公司永久 429)。因此:
//   - 鉴权前只做「挡洪泛」:300 次/分钟/IP,阈值刻意远大于真实配额,不承担业务配额职责;
//   - 鉴权通过后才计「真实配额」:60 次/分钟/令牌,与任何未鉴权流量完全隔离;
//   - 503(未配置令牌)只有鉴权前这一级:此时不存在令牌,没有二级桶可分担。

/** 鉴权前 IP 桶:只挡洪泛(反代场景下全公司共用一个 IP,阈值必须远大于真实配额) */
const PREAUTH_LIMIT_PER_MIN = 300
/** 鉴权后令牌桶:真实业务配额 */
const AUTH_LIMIT_PER_MIN = 60
/** 两级限流共用的窗口长度(429 的 Retry-After 与之一致) */
const RATE_WINDOW_MS = 60_000

/** 从 Authorization 头取 Bearer 令牌原文(checkServiceToken 与二级分桶共用同一份解析) */
function parseBearerToken(header: string | undefined): string | null {
  // 认证方案大小写不敏感(RFC 6750),但必须带非空令牌
  const m = /^Bearer\s+(\S+)$/i.exec((header ?? '').trim())
  return m ? m[1] : null
}

/** 二级桶的键:sha256(令牌) 前 16 个 hex 字符(不可逆,避免明文令牌进 Map/日志/内存 dump) */
function tokenBucketKey(token: string): string {
  return `scim:auth:${createHash('sha256').update(token, 'utf-8').digest('hex').slice(0, 16)}`
}

/**
 * 429 审计节流:同一个 IP 同一个 60 秒窗口最多写一条。
 * audit() 是 appendFileSync,而 429 正是最容易被刷的路径——不节流的话审计文件本身
 * 就成了放大攻击面。值是「该 IP 最近一次写审计的窗口号」(epoch 分钟),
 * Map 有界:条目达到上限时先清掉非当前窗口的项,仍满(单窗口 5000+ IP 的洪水)则整体清空。
 */
const RATE_AUDIT_MAX_ENTRIES = 5000
const lastRateAuditWindow = new Map<string, number>()

function auditRateLimited(ip: string, now: number): void {
  const windowNo = Math.floor(now / RATE_WINDOW_MS)
  if (lastRateAuditWindow.get(ip) === windowNo) return
  if (lastRateAuditWindow.size >= RATE_AUDIT_MAX_ENTRIES) {
    for (const [key, w] of lastRateAuditWindow) {
      if (w !== windowNo) lastRateAuditWindow.delete(key)
    }
    if (lastRateAuditWindow.size >= RATE_AUDIT_MAX_ENTRIES) lastRateAuditWindow.clear()
  }
  lastRateAuditWindow.set(ip, windowNo)
  audit({ event: 'scim_users', ok: false, ip, detail: '请求过于频繁' })
}

/** 429:审计按窗口节流,响应统一带 Retry-After */
function rejectRateLimited(res: ServerResponse, ip: string): void {
  auditRateLimited(ip, Date.now())
  scimError(res, 429, '请求过于频繁,请稍后再试', { headers: { 'Retry-After': '60' } })
}

/**
 * 统一前置检查:鉴权前 IP 洪泛桶 → 令牌/方法 → 鉴权后令牌配额桶;已写出响应时返回 true。
 * 两级桶的分工与顺序见上方常量区注释,切勿合并成一个桶。
 */
function preflight(req: IncomingMessage, res: ServerResponse, ip: string): boolean {
  if (!rateLimit(`scim:preauth:${ip}`, PREAUTH_LIMIT_PER_MIN, RATE_WINDOW_MS)) {
    rejectRateLimited(res, ip)
    return true
  }
  const state = checkServiceToken(req.headers.authorization, config.scimToken)
  if (state === 'disabled') {
    audit({ event: 'scim_users', ok: false, ip, detail: 'SCIM 未启用(未配置 SSO_SCIM_TOKEN)' })
    scimError(res, 503, 'SCIM 接口未启用')
    return true
  }
  if (state === 'missing') {
    audit({ event: 'scim_users', ok: false, ip, detail: '服务令牌缺失或无效' })
    scimError(res, 401, '缺少或无效的服务令牌', { headers: { 'WWW-Authenticate': 'Bearer realm="scim"' } })
    return true
  }
  // 只读:除 GET 外一律 405(HEAD/POST/PUT/PATCH/DELETE 都不放行)
  if (req.method !== 'GET') {
    audit({ event: 'scim_users', ok: false, ip, detail: `不支持的方法:${req.method ?? ''}` })
    scimError(res, 405, 'SCIM 只读接口仅支持 GET', { headers: { Allow: 'GET' } })
    return true
  }
  // 已鉴权:用令牌哈希计真实配额。未鉴权流量在上面的 IP 桶已被拦下,永不进入这个桶
  const token = parseBearerToken(req.headers.authorization) ?? ''
  if (!rateLimit(tokenBucketKey(token), AUTH_LIMIT_PER_MIN, RATE_WINDOW_MS)) {
    rejectRateLimited(res, ip)
    return true
  }
  return false
}

/** GET /scim/v2/ServiceProviderConfig:声明只读能力(写操作全部 unsupported) */
export async function handleScimServiceProviderConfig(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const ip = clientIp(req)
  if (preflight(req, res, ip)) return
  audit({ event: 'scim_users', ok: true, ip, detail: 'serviceProviderConfig' })
  json(res, 200, {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
    patch: { supported: false },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 500 },
    changePassword: { supported: false },
    // 未实现 sortBy/排序参数:声明 unsupported,避免客户端按 supported 传 sortBy 后被静默忽略
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [{ type: 'oauthbearertoken', name: 'Service Token', primary: true }]
  })
}

/** GET /scim/v2/Users:分页 + userName/externalId 精确过滤 */
export async function handleScimUsers(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
  const ip = clientIp(req)
  if (preflight(req, res, ip)) return

  const { startIndex, count } = parsePagination(url)
  let filter: { attribute: 'userName' | 'externalId'; value: string } | null = null
  try {
    filter = parseFilter(url)
  } catch (err) {
    if (!(err instanceof ScimFilterError)) {
      audit({ event: 'scim_users', ok: false, ip, detail: `过滤器解析失败:${(err as Error).message}` })
      scimError(res, 500, '服务内部错误')
      return
    }
    audit({ event: 'scim_users', ok: false, ip, detail: `不支持的过滤器:${err.message}` })
    scimError(res, 400, '不支持的过滤器语法,仅支持 userName/externalId eq', { scimType: 'invalidFilter' })
    return
  }

  // parseFilter 的结果落成 const:let filter 在箭头函数闭包里会丢失非空收窄(TS),
  // 别名同时表明它是"精确匹配"用的过滤器(attribute 可为 userName/externalId,值都对应 sub)
  const exact = filter
  try {
    const users = await directory.list()
    // 不支持 filter 时返回全量;支持时按 sub 精确匹配(externalId 与 userName 同义)
    const matched = exact ? users.filter((u) => u.sub === exact.value) : users
    const page = toScimList(matched, { startIndex, count, baseUrl: config.issuer })
    audit({ event: 'scim_users', ok: true, ip, detail: `startIndex=${page.startIndex} count=${count} total=${page.totalResults}` })
    json(res, 200, page)
  } catch (err) {
    audit({ event: 'scim_users', ok: false, ip, detail: `目录读取失败:${(err as Error).message}` })
    scimError(res, 500, '目录读取失败')
  }
}

/** GET /scim/v2/Users/{id}:按 sub 查单个用户,找不到 404 */
export async function handleScimUser(req: IncomingMessage, res: ServerResponse, _url: URL, id: string): Promise<void> {
  const ip = clientIp(req)
  if (preflight(req, res, ip)) return

  // 路由传原始片段、这里解码:畸形百分号必须落成 SCIM 400,不能抛给 index.ts 变成 HTML 500
  let sub: string
  try {
    sub = decodeURIComponent(id)
  } catch {
    audit({ event: 'scim_users', ok: false, ip, detail: `路径编码非法:id=${id}` })
    scimError(res, 400, '用户标识的 URL 编码非法')
    return
  }

  try {
    const user = (await directory.list()).find((u) => u.sub === sub)
    if (!user) {
      audit({ event: 'scim_users', ok: false, ip, detail: `用户不存在:id=${sub}` })
      scimError(res, 404, '用户不存在')
      return
    }
    audit({ event: 'scim_users', ok: true, ip, detail: `id=${sub}` })
    json(res, 200, toScimUser(user, config.issuer))
  } catch (err) {
    audit({ event: 'scim_users', ok: false, ip, detail: `目录读取失败:${(err as Error).message}` })
    scimError(res, 500, '目录读取失败')
  }
}
