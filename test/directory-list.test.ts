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
