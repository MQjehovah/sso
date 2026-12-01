# SSO SCIM 只读目录接口 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给现有 SSO 增加一套 SCIM 2.0 只读接口，让公司 IM 能拿到全量人员与部门，而不需要自己接 LDAP。

**Architecture:** 在 `DirectoryProvider` 上补一个 `list()`（文件目录直接读数组，LDAP 用 paged subtree search），新增 `src/scim.ts` 做 SCIM 资源映射与 HTTP 处理，在 `src/index.ts` 挂 `/scim/v2/*` 路由，用环境变量里的服务令牌鉴权。全程不引入 Web 框架，沿用 `node:http`。

**Tech Stack:** Node ≥ 22.18（原生类型擦除）、TypeScript、`node:http`、`node:test`、`ldapts`

**Spec:** `E:\workspace_im\docs\superpowers\specs\2026-12-01-internal-im-design.md`（§6.9 与 §13）

## Global Constraints

- Node ≥ 22.18；所有 npm 脚本已内置 `--experimental-strip-types`，不要增删其它标志。
- ESM（`"type": "module"`），import 必须带 `.ts` 后缀，沿用现有文件的风格。
- 不引入任何 Web 框架或新依赖；`ldapts`、`jose`、`nodemailer` 之外不加包。
- 用户可见文案用中文；代码注释用中文，与现有文件一致。
- 目录数据是**只读**的：不得新增 POST/PATCH/DELETE 处理，不得写回目录。
- 现有 111 个单元测试与 145 条烟测断言必须全部继续通过。
- 令牌比较必须 constant-time，且**未配置令牌时接口必须拒绝**（503），不能放行。
- SCIM 的 `id` 与 `userName` 都用工号（`DirectoryUser.sub`）；`active = status === 'active'`（未知或缺失的 status 一律视为停用）；`department` 取自 `DirectoryUser.dept`。

## Review Focus

1. `count` / `startIndex` 的异常输入（`0`、负数、`abc`、`100000`）——任何客户端都不该让接口返回全量、崩溃或 500。
2. `filter` 里的通配与注入（`userName eq "*"`、`userName eq "a" or 1=1`）——SCIM 过滤器只做内存里的工号精确比较，绝不拼进 LDAP 过滤器；`*` 必须返回 0 条，而不是全部。
3. 目录里出现空 `sub` 或重复 `sub`——分页必须稳定，且不得产生两个相同 `id` 的资源。
4. 被禁用账号的 `active` 必须是 `false`——IM 的离职下线完全依赖这个字段。
5. 未配置 `SSO_SCIM_TOKEN` 或令牌错误时的响应——必须分别返回 503 与 401，且不得泄露任何目录内容。

---

## File Structure

| 文件 | 职责 |
|---|---|
| `src/directory.ts`（改） | `DirectoryProvider.list()` 及两个实现；只负责"读出全量员工" |
| `src/scim.ts`（新） | SCIM 资源映射（纯函数）+ HTTP 处理 + 令牌校验 |
| `src/config.ts`（改） | 新增 `scimToken` 配置读取 |
| `src/index.ts`（改） | `/scim/v2/*` 路由 |
| `test/directory-list.test.ts`（新） | `list()` 的单元测试（文件目录实现） |
| `test/scim-mapping.test.ts`（新） | SCIM 映射、分页、过滤器、令牌校验的单元测试 |
| `test/run-smoke.mjs`（改） | SCIM 端点的 HTTP 端到端断言 |
| `clients.example.json`、`.env.example`、`README.md`（改） | `im` 客户端注册与服务令牌文档 |

---

### Task 1: DirectoryProvider.list()

**Files:**
- Modify: `src/directory.ts:25-31`（接口）、`:85-120`（LdapDirectory）、`:127-146`（FileDirectory）
- Test: `test/directory-list.test.ts`（新建）

**Interfaces:**
- Produces: `DirectoryProvider.list(): Promise<DirectoryUser[]>` —— 返回全量员工，按 `sub` 升序，已应用 `applyProfileOverrides`，且**不含 `passwordHash`**。
- Produces: `export class FileDirectory implements DirectoryProvider`（现在未导出，为测试改为导出）。

- [ ] **Step 1: 写失败测试**

```ts
// test/directory-list.test.ts
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

process.env.FILE_USERS_PATH = 'test/data/users.json'
const { FileDirectory } = await import('../src/directory.ts')

const fixture = JSON.parse(readFileSync('test/data/users.json', 'utf-8')) as Array<{ sub: string }>

test('list() 返回目录里的全部员工', async () => {
  const users = await new FileDirectory().list()
  assert.equal(users.length, fixture.length)
})

test('list() 按 sub 升序,分页才稳定', async () => {
  const subs = (await new FileDirectory().list()).map((u) => u.sub)
  assert.deepEqual(subs, [...subs].sort())
})

test('list() 不得泄漏文件目录里的 passwordHash', async () => {
  const users = await new FileDirectory().list()
  assert.ok(users.every((u) => !('passwordHash' in u)))
})
```

- [ ] **Step 2: 跑测试确认失败**

Run: `node --experimental-strip-types --test test/directory-list.test.ts`
Expected: FAIL —— `FileDirectory` 未导出，或 `list is not a function`

- [ ] **Step 3: 实现**

接口加一行：

```ts
  /** 全量员工(SCIM 同步用):按 sub 升序,不含密码材料 */
  list(): Promise<DirectoryUser[]>
```

`FileDirectory`：把 `users()` 的返回值映射为 `DirectoryUser`（显式丢弃 `passwordHash`），按 `sub` 排序后返回，并对每条应用 `applyProfileOverrides`。

`LdapDirectory`：与现有 `search()` 同样的 bind/search/unbind 结构，但 filter 用 `(${a.sub}=*)`（只取有工号的条目），`paged: { pageSize: 500 }` 让 ldapts 自动翻页，把全部 `searchEntries` 用 `mapLdapEntry` 映射，应用 overrides 后按 `sub` 排序。**不要**只取第一条。

- [ ] **Step 4: 跑测试确认通过**

Run: `node --experimental-strip-types --test test/directory-list.test.ts`
Expected: PASS（3 个用例）

- [ ] **Step 5: 提交**

```bash
git add src/directory.ts test/directory-list.test.ts
git commit -m "feat(directory): 新增 list() 供 SCIM 全量同步使用"
```

---

### Task 2: SCIM 资源映射与参数解析（纯函数）

**Files:**
- Create: `src/scim.ts`
- Test: `test/scim-mapping.test.ts`

**Interfaces:**
- Produces:

```ts
export const SCIM_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User'
export const SCIM_ENTERPRISE_SCHEMA = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'
export const SCIM_LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse'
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

export function toScimUser(u: DirectoryUser, baseUrl: string): ScimUserResource
export function toScimList(users: DirectoryUser[], opts: { startIndex: number; count: number; baseUrl: string }): ScimListResource
export function parsePagination(url: URL): { startIndex: number; count: number }
export function parseFilter(url: URL): { attribute: 'userName' | 'externalId'; value: string } | null
export class ScimFilterError extends Error
```

- [ ] **Step 1: 写失败测试**

```ts
// test/scim-mapping.test.ts
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { toScimUser, toScimList, parsePagination, parseFilter, ScimFilterError, SCIM_ENTERPRISE_SCHEMA } from '../src/scim.ts'
import type { DirectoryUser } from '../src/directory.ts'

const BASE = 'https://sso.company.internal'
const 张三: DirectoryUser = { sub: '10001', name: '张三', dept: '平台组', email: 'a@b.c', mobile: '13800000001', dingtalkUserId: '10001', status: 'active' }
const 李四: DirectoryUser = { sub: '10002', name: '李四', dept: '业务组', dingtalkUserId: '10002', status: 'disabled' }
```

断言（逐条写成独立 `test()`）：

- `toScimUser` 的 `id` / `userName` / `externalId` 都等于 `'10001'`；`name.formatted === '张三'`；`displayName === '张三'`；`active === true`。
- enterprise 扩展里的 `employeeNumber === '10001'`、`department === '平台组'`（用 `SCIM_ENTERPRISE_SCHEMA` 常量取值）。
- `meta.location === 'https://sso.company.internal/scim/v2/Users/10001'`，`meta.resourceType === 'User'`。
- 没有邮箱/手机号时**不出现** `emails` / `phoneNumbers` 键（`'emails' in r === false`），不返回空数组。
- 禁用账号 `active === false`。
- `toScimList`：传 5 个用户、`startIndex: 2, count: 2` → `Resources.length === 2`、`totalResults === 5`、`itemsPerPage === 2`、`startIndex === 2`、`Resources[0].id` 是第 2 个用户的 id。
- `toScimList`：`startIndex: 99` → `Resources.length === 0`、`itemsPerPage === 0`、`totalResults === 5`。
- `parsePagination`：无参数 → `{ startIndex: 1, count: 100 }`；`count=0` → 100；`count=1000` → 500；`count=abc` → 100；`startIndex=0` → 1。
- `parseFilter`：`?filter=userName%20eq%20%2210001%22` → `{ attribute: 'userName', value: '10001' }`。
- `parseFilter`：`externalId eq "10001"` 同样可解析。
- `parseFilter`：`name eq "x"`、`userName co "1"`、带转义引号的 `userName eq "a\"b"` → 抛 `ScimFilterError`（不静默忽略）。
- `parseFilter`：无 `filter` 参数 → `null`。
- `parseFilter`：`userName eq "*"` 能解析出 `{ attribute: 'userName', value: '*' }`（值原样保留，由调用方用**精确相等**比较，因此不会匹配任何人）。

- [ ] **Step 2: 跑测试确认失败**

Run: `node --experimental-strip-types --test test/scim-mapping.test.ts`
Expected: FAIL —— 无法解析 `../src/scim.ts`

- [ ] **Step 3: 实现 `src/scim.ts` 的映射与解析部分**

- `parsePagination`：`startIndex` 默认 1，非法或 <1 时取 1；`count` 默认 100，非法或 <1 时取 100，上限 500。
- `parseFilter`：只接受 `/^(userName|externalId)\s+eq\s+"([^"\\]*)"$/i` 这一种形式；不匹配时抛 `ScimFilterError`。**值不做任何反转义**，保持原样返回——调用方用**严格相等**比较（绝不会拼进 LDAP 过滤器）。
- `toScimUser` / `toScimList`：按上面接口定义拼装；`baseUrl` 尾部斜杠要去掉，location 拼成 `${baseUrl}/scim/v2/Users/${u.sub}`。

- [ ] **Step 4: 跑测试确认通过**

Run: `node --experimental-strip-types --test test/scim-mapping.test.ts`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add src/scim.ts test/scim-mapping.test.ts
git commit -m "feat(scim): SCIM 资源映射与分页/过滤器解析"
```

---

### Task 3: SCIM HTTP 端点、令牌鉴权与路由

**Files:**
- Modify: `src/scim.ts`（追加 HTTP 处理）
- Modify: `src/config.ts:109` 附近（新增 `scimToken`）
- Modify: `src/index.ts:31-51`（路由）
- Test: `test/scim-mapping.test.ts`（追加令牌校验用例）

**Interfaces:**
- Consumes: Task 1 的 `directory.list()`、Task 2 的 `toScimList` / `toScimUser` / `parsePagination` / `parseFilter` / `ScimFilterError`
- Produces:

```ts
export function checkServiceToken(header: string | undefined, expected: string): 'ok' | 'missing' | 'disabled'
export async function handleScimServiceProviderConfig(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse): Promise<void>
export async function handleScimUsers(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, url: URL): Promise<void>
export async function handleScimUser(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, url: URL, id: string): Promise<void>
```

- [ ] **Step 1: 写失败测试（令牌校验）**

```ts
import { checkServiceToken } from '../src/scim.ts'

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
```

- [ ] **Step 2: 跑测试确认失败**

Run: `node --experimental-strip-types --test test/scim-mapping.test.ts`
Expected: FAIL —— `checkServiceToken` 未导出

- [ ] **Step 3: 实现**

`src/config.ts` 加：

```ts
  /** SCIM 只读目录接口的服务令牌;空串=未启用(接口返回 503) */
  get scimToken(): string {
    return (process.env.SSO_SCIM_TOKEN ?? '').trim()
  },
```

`src/scim.ts` 的 HTTP 部分（每个处理函数都按这个顺序）：

1. `checkServiceToken` —— `disabled` → 503、`missing` → 401（附 `WWW-Authenticate: Bearer realm="scim"`）。错误响应体统一 `{ schemas: [SCIM_ERROR_SCHEMA], status: '<status>', detail: '<中文说明>' }`。
2. 方法不是 GET → 405 + `Allow: GET`。
3. 限流：`rateLimit('scim:' + ip, 60, 60_000)` 失败 → 429。`ip` 用 `clientIp(req)`（从 `protocol.ts` 导入）。
4. 业务处理。
5. 每次请求写 `audit({ event: 'scim_users', ok, ip, detail })`，`detail` 记 `startIndex/count/total` 或失败原因。

`handleScimUsers`：`parsePagination` → `parseFilter`（`ScimFilterError` → 400，响应体加 `scimType: 'invalidFilter'`）→ `directory.list()` → 有 filter 时按 `sub` 精确匹配（`externalId` 同义）→ `toScimList`。

`handleScimUser`：`directory.list()` 后按 `sub` 查找，找不到 → 404 + `SCIM_ERROR_SCHEMA`。

`handleScimServiceProviderConfig`：返回 `patch/bulk/changePassword/etag` 全部 `supported: false`，`filter: { supported: true, maxResults: 500 }`，`sort: { supported: false }`（实现不做排序，声明必须如实），`authenticationSchemes: [{ type: 'oauthbearertoken', name: 'Service Token', primary: true }]`。

`src/index.ts` 加三条路由（放在 `/userinfo` 之后）：

```ts
  if (path === '/scim/v2/ServiceProviderConfig') return handleScimServiceProviderConfig(req, res)
  if (path === '/scim/v2/Users') return handleScimUsers(req, res, url)
  if (path.startsWith('/scim/v2/Users/')) return handleScimUser(req, res, url, decodeURIComponent(path.slice('/scim/v2/Users/'.length)))
```

- [ ] **Step 4: 跑测试与类型检查**

Run: `node --experimental-strip-types --test test/scim-mapping.test.ts`
Expected: PASS
Run: `npm run typecheck`
Expected: 无错误

- [ ] **Step 5: 提交**

```bash
git add src/scim.ts src/config.ts src/index.ts test/scim-mapping.test.ts
git commit -m "feat(scim): 只读 SCIM 端点与服务令牌鉴权"
```

---

### Task 4: 烟测覆盖 SCIM 端点

**Files:**
- Modify: `test/run-smoke.mjs:224-237`（spawn 的 env）、`:240` 之后（断言）

**Interfaces:**
- Consumes: Task 3 的 HTTP 端点；env `SSO_SCIM_TOKEN`

- [ ] **Step 1: 写失败断言**

在 spawn 的 env 里加 `SSO_SCIM_TOKEN: 'test-scim-token'`。

在健康检查之后追加（用现有 `assert(name, cond)` 与 `fetch`）：

- 不带令牌 `GET /scim/v2/Users` → 401
- 错误令牌 → 401
- 正确令牌 → 200，`totalResults === fixture.length`，`Resources[0].userName === '10001'`
- `10002` 的 `active === false`（fixture 里 `10002` 是 disabled）
- `?startIndex=2&count=1` → `Resources.length === 1`、`startIndex === 2`
- `?filter=userName eq "10001"`（URL 编码后）→ 1 条结果
- `?filter=userName eq "*"`（URL 编码后）→ 200 且 `totalResults === 0`（通配符不得当模糊匹配用）
- `?filter=name eq "x"` → 400 且 `scimType === 'invalidFilter'`
- `GET /scim/v2/Users/10001` → 200；`GET /scim/v2/Users/99999` → 404
- `GET /scim/v2/ServiceProviderConfig` → 200 且 `patch.supported === false`
- `POST /scim/v2/Users` → 405

fixture 的员工条数从 `test/data/users.json` 读取，不写死数字。

- [ ] **Step 2: 跑烟测确认失败**

Run: `npm run test:smoke`
Expected: FAIL —— SCIM 断言不通过或 404

- [ ] **Step 3: 让断言通过**

若失败，修 `src/scim.ts` 或路由——**不要**通过放宽断言来通过。

- [ ] **Step 4: 跑全部测试**

Run: `npm test`
Expected: 全部 PASS（原 111 个 + 新增）
Run: `npm run test:smoke`
Expected: 全部 PASS（原 145 条 + 新增）

- [ ] **Step 5: 提交**

```bash
git add test/run-smoke.mjs
git commit -m "test(scim): 端到端覆盖鉴权、分页、过滤与只读约束"
```

---

### Task 5: 注册 IM 客户端与文档

**Files:**
- Modify: `clients.example.json`
- Modify: `.env.example`
- Modify: `README.md:34-84`（环境变量表）、`:151-174`（接口清单）
- Modify: `clients.json`（本地实配置文件，不入版本库）

**Interfaces:**
- Produces: 客户端 `client_id = "im"`，公共客户端 + PKCE，供 IM 走授权码登录。

- [ ] **Step 1: 在 `clients.example.json` 加客户端**

```json
{
  "client_id": "im",
  "public": true,
  "name": "公司 IM",
  "redirect_uris": [
    "https://im.xzrobot.com/api/auth/oidc/callback",
    "http://127.0.0.1:8095/api/auth/oidc/callback"
  ],
  "post_logout_redirect_uris": ["https://im.xzrobot.com/"],
  "default_role": "user",
  "refresh_ttl_hours": 12,
  "dept_role_map": { "平台组": "admin" }
}
```

不得出现 `client_secret` 字段（公共客户端配了密钥会启动失败）。

- [ ] **Step 2: 同步到本地 `clients.json` 并确认域名**

`clients.json` 已 gitignore。把同样的对象加入其 `clients` 数组。
实际域名若不是 `im.xzrobot.com`，先向需求方确认后替换；`127.0.0.1:8095` 是 Electron 回环端口占位，实施时可改。

- [ ] **Step 3: 生成并写入服务令牌**

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

写入 SSO 的 `.env` 的 `SSO_SCIM_TOKEN`，同一个值交给 IM 侧配置。

- [ ] **Step 4: 文档**

- `.env.example` 加 `SSO_SCIM_TOKEN=`（注释说明：留空则 SCIM 接口返回 503）。
- `README.md` 环境变量表加一行；接口清单加三行（`/scim/v2/Users`、`/scim/v2/Users/{id}`、`/scim/v2/ServiceProviderConfig`）。
- README 新增一小节说明：只读、只支持 `userName eq "..."` / `externalId eq "..."` 两种过滤（精确匹配、大小写敏感）、字段映射（`userName`=工号、`active`=`status === 'active'`（未知视为停用）、`department`=`dept`）、以及 `FILE_USERS_PATH` 缺失时 `/scim/v2/Users` 返回 500 的运维提示。

- [ ] **Step 5: 启动验证**

Run: `npm run check:strict-config`
Expected: 通过
Run: `npm start`（或本地已有的启动方式），然后
`curl -H "Authorization: Bearer $SSO_SCIM_TOKEN" http://127.0.0.1:8091/scim/v2/Users?count=1`
Expected: 200，返回 `totalResults` 与一条 `Resources`；不带令牌时 401

- [ ] **Step 6: 提交**

```bash
git add clients.example.json .env.example README.md
git commit -m "feat(scim): 注册 im 客户端并补充文档"
```

---

## 完成标准

- `npm test`、`npm run test:smoke`、`npm run typecheck`、`npm run check:strict-config` 全部通过。
- IM 侧用 `SSO_SCIM_TOKEN` 能拿到全量人员，且禁用账号 `active: false`。
- 无令牌、错误令牌、未配置令牌三种情况分别返回 401 / 401 / 503。
- 任何写操作返回 405。
