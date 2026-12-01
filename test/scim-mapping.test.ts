import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { DirectoryUser } from '../src/directory.ts'

// audit() 会追加写 ${SSO_DATA_DIR}/audit.jsonl;先定死临时目录,再动态导入 scim.ts
// (config.dataDir 与 audit.ts 的 auditPath 都是导入时求值,静态 import 会污染仓库 ./data)。
const dataDir = mkdtempSync(join(tmpdir(), 'sso-scim-unit-'))
process.env.SSO_DATA_DIR = dataDir
const {
  toScimUser, toScimList, parsePagination, parseFilter, ScimFilterError,
  SCIM_ENTERPRISE_SCHEMA, SCIM_ERROR_SCHEMA, checkServiceToken,
  handleScimUser, handleScimUsers
} = await import('../src/scim.ts')

after(() => rmSync(dataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }))

const BASE = 'https://sso.company.internal'
const 张三: DirectoryUser = { sub: '10001', name: '张三', dept: '平台组', email: 'a@b.c', mobile: '13800000001', dingtalkUserId: '10001', status: 'active' }
const 李四: DirectoryUser = { sub: '10002', name: '李四', dept: '业务组', dingtalkUserId: '10002', status: 'disabled' }

/** 构造带查询串的 SCIM Users 请求 URL */
function usersUrl(query = ''): URL {
  return new URL(`${BASE}/scim/v2/Users${query}`)
}

/** filter 值按 URL 规范编码,避免手写百分号 */
function filterUrl(filter: string): URL {
  return usersUrl(`?filter=${encodeURIComponent(filter)}`)
}

/** 5 个连续工号的用户,用于分页断言 */
function fiveUsers(): DirectoryUser[] {
  return ['1', '2', '3', '4', '5'].map((n) => ({
    sub: `1000${n}`,
    name: `用户${n}`,
    dept: '平台组',
    dingtalkUserId: `1000${n}`,
    status: 'active'
  }))
}

test('toScimUser:id/userName/externalId 都是工号', () => {
  const r = toScimUser(张三, BASE)
  assert.equal(r.id, '10001')
  assert.equal(r.userName, '10001')
  assert.equal(r.externalId, '10001')
})

test('toScimUser:姓名映射到 name.formatted 与 displayName', () => {
  const r = toScimUser(张三, BASE)
  assert.equal(r.name.formatted, '张三')
  assert.equal(r.displayName, '张三')
})

test('toScimUser:active 由 status 决定', () => {
  assert.equal(toScimUser(张三, BASE).active, true)
})

test('toScimUser:enterprise 扩展带工号与部门', () => {
  const r = toScimUser(张三, BASE)
  assert.equal(r[SCIM_ENTERPRISE_SCHEMA].employeeNumber, '10001')
  assert.equal(r[SCIM_ENTERPRISE_SCHEMA].department, '平台组')
})

test('toScimUser:meta.location 指向单个用户资源', () => {
  const r = toScimUser(张三, BASE)
  assert.equal(r.meta.location, 'https://sso.company.internal/scim/v2/Users/10001')
  assert.equal(r.meta.resourceType, 'User')
})

test('toScimUser:baseUrl 尾部斜杠不会拼出双斜杠', () => {
  const r = toScimUser(张三, `${BASE}/`)
  assert.equal(r.meta.location, 'https://sso.company.internal/scim/v2/Users/10001')
})

test('toScimUser:location 里的 sub 做 URL 编码(路由侧再 decodeURIComponent)', () => {
  const r = toScimUser({ ...张三, sub: 'a/b' }, BASE)
  assert.ok(r.meta.location.endsWith('/Users/a%2Fb'), r.meta.location)
})

test('toScimUser:有邮箱/手机号时各返回一个 primary 值', () => {
  const r = toScimUser(张三, BASE)
  assert.deepEqual(r.emails, [{ value: 'a@b.c', primary: true }])
  assert.deepEqual(r.phoneNumbers, [{ value: '13800000001', primary: true }])
})

test('toScimUser:没有邮箱/手机号时不出现在资源里(不给空数组)', () => {
  const r = toScimUser(李四, BASE)
  assert.equal('emails' in r, false)
  assert.equal('phoneNumbers' in r, false)
})

test('toScimUser:禁用账号 active 为 false', () => {
  assert.equal(toScimUser(李四, BASE).active, false)
})

test('toScimList:按 startIndex/count 切片并带总数', () => {
  const r = toScimList(fiveUsers(), { startIndex: 2, count: 2, baseUrl: BASE })
  assert.equal(r.Resources.length, 2)
  assert.equal(r.totalResults, 5)
  assert.equal(r.itemsPerPage, 2)
  assert.equal(r.startIndex, 2)
  assert.equal(r.Resources[0].id, '10002')
})

test('toScimList:startIndex 超出总数时返回空页但总数不变', () => {
  const r = toScimList(fiveUsers(), { startIndex: 99, count: 100, baseUrl: BASE })
  assert.equal(r.Resources.length, 0)
  assert.equal(r.itemsPerPage, 0)
  assert.equal(r.totalResults, 5)
})

test('parsePagination:无参数时 startIndex=1、count=100', () => {
  assert.deepEqual(parsePagination(usersUrl()), { startIndex: 1, count: 100 })
})

test('parsePagination:count=0 视为非法,取默认 100', () => {
  assert.deepEqual(parsePagination(usersUrl('?count=0')), { startIndex: 1, count: 100 })
})

test('parsePagination:count 上限 500', () => {
  assert.deepEqual(parsePagination(usersUrl('?count=1000')), { startIndex: 1, count: 500 })
})

test('parsePagination:count=abc 视为非法,取默认 100', () => {
  assert.deepEqual(parsePagination(usersUrl('?count=abc')), { startIndex: 1, count: 100 })
})

test('parsePagination:startIndex=0 回落到 1', () => {
  assert.deepEqual(parsePagination(usersUrl('?startIndex=0')), { startIndex: 1, count: 100 })
})

test('parsePagination:合法参数原样生效', () => {
  assert.deepEqual(parsePagination(usersUrl('?startIndex=3&count=20')), { startIndex: 3, count: 20 })
})

test('parseFilter:解析 userName eq "10001"', () => {
  assert.deepEqual(parseFilter(filterUrl('userName eq "10001"')), { attribute: 'userName', value: '10001' })
})

test('parseFilter:解析 externalId eq "10001"', () => {
  assert.deepEqual(parseFilter(filterUrl('externalId eq "10001"')), { attribute: 'externalId', value: '10001' })
})

test('parseFilter:未支持的操作符或属性一律报错,不静默忽略', () => {
  for (const f of ['name eq "x"', 'userName co "1"', 'name co "x"', 'userName eq "a\\"b"']) {
    assert.throws(
      () => parseFilter(filterUrl(f)),
      (e: unknown) => e instanceof ScimFilterError,
      `应拒绝过滤器: ${f}`
    )
  }
})

test('parseFilter:无 filter 参数返回 null', () => {
  assert.equal(parseFilter(usersUrl()), null)
})

test('parseFilter:值里的 * 原样保留,由调用方做精确相等比较', () => {
  assert.deepEqual(parseFilter(filterUrl('userName eq "*"')), { attribute: 'userName', value: '*' })
})

test('未配置令牌时接口处于禁用态', () => {
  assert.equal(checkServiceToken('Bearer x', ''), 'disabled')
})
test('缺失或格式错误的 Authorization 视为 missing', () => {
  assert.equal(checkServiceToken(undefined, 'tok'), 'missing')
  assert.equal(checkServiceToken('Basic tok', 'tok'), 'missing')
  assert.equal(checkServiceToken('Bearer', 'tok'), 'missing')
})
test('令牌正确返回 ok,错误返回 missing(不区分原因)', () => {
  assert.equal(checkServiceToken('Bearer tok', 'tok'), 'ok')
  assert.equal(checkServiceToken('Bearer tok2', 'tok'), 'missing')
  assert.equal(checkServiceToken('Bearer tok', 'tok2'), 'missing')
})

/** 最小 fake ServerResponse:只记录 handler 写出的状态、头与响应体 */
function fakeRes(): {
  res: import('node:http').ServerResponse
  status: number
  headers: Record<string, unknown>
  body: string
} {
  const cap = {
    res: undefined as unknown as import('node:http').ServerResponse,
    status: 0,
    headers: {} as Record<string, unknown>,
    body: ''
  }
  const res = {
    writeHead(status: number, headers?: Record<string, unknown>) {
      cap.status = status
      Object.assign(cap.headers, headers)
      return res
    },
    end(body?: string) {
      cap.body = body ?? ''
    }
  }
  cap.res = res as unknown as import('node:http').ServerResponse
  return cap
}

/** 最小 fake IncomingMessage:SCIM 处理函数只读 method / headers / socket.remoteAddress */
function fakeReq(opts: { method?: string; authorization?: string; ip?: string } = {}): import('node:http').IncomingMessage {
  const headers: Record<string, string> = {}
  if (opts.authorization !== undefined) headers.authorization = opts.authorization
  return {
    method: opts.method ?? 'GET',
    headers,
    socket: { remoteAddress: opts.ip ?? '127.0.0.1' }
  } as unknown as import('node:http').IncomingMessage
}

/** 单测用的合法服务令牌(≥16 字符,否则 config.scimToken 按误配处理成空串) */
const TEST_TOKEN = 'unit-test-scim-token'

/** 在测试期间临时改 SSO_SCIM_TOKEN,结束后恢复 */
async function withToken(token: string | undefined, fn: () => Promise<void>): Promise<void> {
  const prev = process.env.SSO_SCIM_TOKEN
  if (token === undefined) delete process.env.SSO_SCIM_TOKEN
  else process.env.SSO_SCIM_TOKEN = token
  try {
    await fn()
  } finally {
    if (prev === undefined) delete process.env.SSO_SCIM_TOKEN
    else process.env.SSO_SCIM_TOKEN = prev
  }
}

test('handleScimUser:畸形百分号路径返回 400 SCIM 错误体,而不是 HTML 500', async () => {
  await withToken(TEST_TOKEN, async () => {
    const cap = fakeRes()
    await handleScimUser(
      fakeReq({ authorization: `Bearer ${TEST_TOKEN}` }),
      cap.res,
      usersUrl(),
      '%'
    )
    assert.equal(cap.status, 400)
    const body = JSON.parse(cap.body) as { schemas: string[]; status: string; detail: string }
    assert.ok(body.schemas.includes(SCIM_ERROR_SCHEMA), cap.body)
    assert.equal(body.status, '400')
    assert.ok(body.detail, cap.body)
  })
})

test('handleScimUsers:未配置令牌 → 503(先于目录读取失败,不是 500)', async () => {
  await withToken(undefined, async () => {
    // 显式钉住前提:目录文件确实不存在,否则这条用例证明不了「503 先于目录读取失败」
    assert.equal(existsSync('./data/users.json'), false)
    const cap = fakeRes()
    await handleScimUsers(fakeReq({ ip: '10.0.0.1' }), cap.res, usersUrl())
    assert.equal(cap.status, 503)
    const body = JSON.parse(cap.body) as { schemas: string[]; status: string }
    assert.ok(body.schemas.includes(SCIM_ERROR_SCHEMA), cap.body)
    assert.equal(body.status, '503')
  })
})

/** 读临时审计文件,统计指定 IP 的「请求过于频繁」条数(验证 429 审计节流) */
function rateLimitedAuditCount(ip: string): number {
  const path = join(dataDir, 'audit.jsonl')
  if (!existsSync(path)) return 0
  return readFileSync(path, 'utf-8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as { ip?: string; detail?: string })
    .filter((e) => e.ip === ip && (e.detail ?? '').includes('请求过于频繁')).length
}

test('鉴权前 IP 桶只挡洪泛:300 次/分钟,第 301 次才 429', async () => {
  await withToken(TEST_TOKEN, async () => {
    const originalLog = console.log
    console.log = () => {} // audit() 会逐条打日志,这里静音
    try {
      const ip = '10.255.255.41' // 独占 key,不与其它用例共享限流窗口
      // 300 次内只受洪泛桶约束,之后仍走令牌校验(无令牌)→ 401
      for (let i = 0; i < 300; i++) {
        const cap = fakeRes()
        await handleScimUsers(fakeReq({ ip }), cap.res, usersUrl())
        assert.equal(cap.status, 401, `第 ${i + 1} 次未鉴权请求应仍为 401`)
      }
      const over = fakeRes()
      await handleScimUsers(fakeReq({ ip }), over.res, usersUrl())
      assert.equal(over.status, 429)
      assert.equal(String(over.headers['Retry-After']), '60')
      const body = JSON.parse(over.body) as { schemas: string[]; status: string }
      assert.ok(body.schemas.includes(SCIM_ERROR_SCHEMA), over.body)
      assert.equal(body.status, '429')
    } finally {
      console.log = originalLog
    }
  })
})

test('两级桶隔离:未鉴权流量不吃合法令牌配额;429 审计每 IP 每窗口只记 1 条', async () => {
  const quotaToken = 'unit-test-scim-token-quota' // 独占令牌哈希桶
  await withToken(quotaToken, async () => {
    const originalLog = console.log
    console.log = () => {}
    try {
      const ip = '10.255.255.42'
      // 1) 未鉴权流量(未触发 300 的洪泛阈值):只影响 IP 桶,不碰令牌配额
      for (let i = 0; i < 59; i++) {
        const cap = fakeRes()
        await handleScimUsers(fakeReq({ ip }), cap.res, usersUrl())
        assert.equal(cap.status, 401)
      }
      // 2) 合法令牌仍有完整的 60 次配额(目录读取失败会落 500,与限流无关,只断言不是 429)
      for (let i = 0; i < 60; i++) {
        const cap = fakeRes()
        await handleScimUsers(fakeReq({ ip, authorization: `Bearer ${quotaToken}` }), cap.res, usersUrl())
        assert.notEqual(cap.status, 429, `第 ${i + 1} 次合法请求不应被限流`)
      }
      // 3) 第 61 次起 429;继续刷仍是 429(不消耗令牌桶,只写一条审计)
      for (let i = 0; i < 4; i++) {
        const cap = fakeRes()
        await handleScimUsers(fakeReq({ ip, authorization: `Bearer ${quotaToken}` }), cap.res, usersUrl())
        assert.equal(cap.status, 429)
        assert.equal(String(cap.headers['Retry-After']), '60')
      }
      // 4) 429 审计节流:该 IP 本窗口只应有一条「请求过于频繁」
      assert.equal(rateLimitedAuditCount(ip), 1)
    } finally {
      console.log = originalLog
    }
  })
})

