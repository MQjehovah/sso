import type { DirectoryUser } from './directory.ts'

/**
 * SCIM 2.0 只读目录:资源拼装 + 查询参数解析(纯函数,无 IO/无 HTTP)
 * 鉴权与路由见后续任务的 HTTP 层;本模块只负责把 DirectoryUser 翻译成 SCIM 资源。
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
