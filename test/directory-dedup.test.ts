import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { DirectoryUser } from '../src/directory.ts'

/**
 * 目录脏数据处理:空 sub(含纯空白)与重复 sub。
 * 用临时夹具注入 FILE_USERS_PATH,再动态 import(config.fileUsersPath 在导入时求值)。
 * 独立测试文件 = 独立进程,不受 directory-list.test.ts 的模块缓存影响。
 */
const dir = mkdtempSync(join(tmpdir(), 'sso-dir-dedup-'))
const fixturePath = join(dir, 'users.json')
writeFileSync(
  fixturePath,
  JSON.stringify([
    { sub: '10003', name: '王五', dept: '平台组', dingtalkUserId: '10003', status: 'active' },
    { sub: '', name: '空工号甲', dept: '平台组', dingtalkUserId: '', status: 'active' },
    { sub: '   ', name: '空工号乙', dept: '平台组', dingtalkUserId: '', status: 'active' },
    { sub: '10001', name: '张三(首条)', dept: '平台组', dingtalkUserId: '10001', status: 'active' },
    { sub: '10001', name: '张三(重复)', dept: '业务组', dingtalkUserId: '10001', status: 'disabled' },
    { sub: '10002', name: '李四', dept: '业务组', dingtalkUserId: '10002', status: 'disabled' }
  ])
)
process.env.FILE_USERS_PATH = fixturePath
const { FileDirectory } = await import('../src/directory.ts')

after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }))

/** 跑一次 list() 并捕获 console.warn(生产上用它记录丢了多少条脏数据) */
async function listCapturingWarns(): Promise<{ users: DirectoryUser[]; warns: string[] }> {
  const warns: string[] = []
  const original = console.warn
  console.warn = (...args: unknown[]) => {
    warns.push(args.map((a) => String(a)).join(' '))
  }
  try {
    const users = await new FileDirectory().list()
    return { users, warns }
  } finally {
    console.warn = original
  }
}

test('list() 过滤 sub 为空或纯空白的条目,并告警丢失条数', async () => {
  const { users, warns } = await listCapturingWarns()
  assert.deepEqual(users.map((u) => u.sub), ['10001', '10002', '10003'])
  assert.ok(
    warns.some((w) => w.includes('sub 为空的目录条目') && w.includes('2')),
    `应告警丢了 2 条空 sub:warns=${JSON.stringify(warns)}`
  )
})

test('list() 按 sub 去重,保留首条并告警重复条数', async () => {
  const { users, warns } = await listCapturingWarns()
  const first = users.find((u) => u.sub === '10001')
  assert.equal(first?.name, '张三(首条)')
  assert.equal(first?.dept, '平台组')
  assert.ok(
    warns.some((w) => w.includes('sub 重复') && w.includes('1')),
    `应告警丢了 1 条重复 sub:warns=${JSON.stringify(warns)}`
  )
})

test('list() 清洗后仍保持 sub 升序(分页稳定)', async () => {
  const subs = (await new FileDirectory().list()).map((u) => u.sub)
  assert.deepEqual(subs, [...subs].sort())
  assert.equal(new Set(subs).size, subs.length)
})
