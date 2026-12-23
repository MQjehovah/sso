import { test } from 'node:test'
import assert from 'node:assert/strict'
import { embeddedQrDonePage } from '../src/render.ts'

test('嵌入式扫码完成页通过 postMessage 回传 JSON 字符串授权码', () => {
  const html = embeddedQrDonePage({
    code: 'code-123',
    state: 'state-456',
    targetOrigin: 'https://ai.xzrobot.com'
  })
  assert.match(html, /window\.parent\.postMessage\(/)
  assert.ok(html.includes('"https://ai.xzrobot.com"'))
  assert.ok(html.includes('rosiwit-sso:qr-complete'))
  assert.ok(html.includes('code-123'))
  assert.ok(html.includes('state-456'))
  // 扫码成功页不应跳出 iframe（不能出现 top.location）
  assert.ok(!html.includes('top.location'))
})

test('嵌入式扫码完成页对 state 做内联脚本转义（防 </script> 注入）', () => {
  const html = embeddedQrDonePage({
    code: 'c',
    state: '</script><script>alert(1)</script>',
    targetOrigin: 'https://ai.xzrobot.com'
  })
  assert.ok(!html.includes('</script><script>alert(1)'))
  assert.ok(html.includes('\\u003c/script\\u003e'))
})
