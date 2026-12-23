import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { config } from './config.ts'
import { loadClients } from './clients.ts'
import {
  handleAuthorize, handleAuthorizeContinue, handleAuthorizeSwitch, handleDiscovery, handleDingtalkCallback, handleDingtalkStart,
  handleEmbeddedBridge, handleEmbeddedConfig, handleEmbeddedPassword, handleEmbeddedQrStart, handleEmbeddedStart,
  handleHome,
  handleJwks, handleLoginPage, handleLogout, handlePasswordLogin,
  handleProfile, handleProfileLogout, handleProfilePassword, handleProfileSwitch, handleResetConfirm, handleResetPage, handleResetRequest,
  handleToken, handleUserinfo
} from './protocol.ts'
import { HttpError } from './errors.ts'
import { handleScimServiceProviderConfig, handleScimUser, handleScimUsers } from './scim.ts'

function html(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' })
  res.end(body)
}

function json(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' })
  res.end(JSON.stringify(payload))
}

async function route(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', config.issuer)
  const path = url.pathname

  if (path === '/healthz') return json(res, 200, { status: 'ok' })

  if (path === '/') return handleHome(req, res)

  if (path === '/.well-known/openid-configuration') return handleDiscovery(res)
  if (path === '/.well-known/jwks.json') return handleJwks(res)

  if (path === '/authorize') return handleAuthorize(req, res, url)
  if (path === '/authorize/continue' && req.method === 'POST') return handleAuthorizeContinue(req, res)
  if (path === '/authorize/switch' && req.method === 'POST') return handleAuthorizeSwitch(req, res)
  if (path === '/login' && req.method === 'GET') return handleLoginPage(req, res, url)
  if (path === '/login/password' && req.method === 'POST') return handlePasswordLogin(req, res, url)
  if (path === '/dingtalk/start') return handleDingtalkStart(res, url)
  if (path === '/dingtalk/callback') return handleDingtalkCallback(req, res, url)
  if (path === '/embedded/config' && req.method === 'GET') return handleEmbeddedConfig(req, res, url)
  if (path === '/embedded/start' && req.method === 'POST') return handleEmbeddedStart(req, res)
  if (path === '/embedded/password' && req.method === 'POST') return handleEmbeddedPassword(req, res)
  if (path === '/embedded/qr' && req.method === 'GET') return handleEmbeddedQrStart(req, res, url)
  if (path === '/embedded/bridge' && req.method === 'GET') return handleEmbeddedBridge(req, res, url)
  if (path === '/token' && req.method === 'POST') return handleToken(req, res)
  if (path === '/userinfo') return handleUserinfo(req, res)
  if (path === '/scim/v2/ServiceProviderConfig') return handleScimServiceProviderConfig(req, res)
  if (path === '/scim/v2/Users') return handleScimUsers(req, res, url)
  if (path.startsWith('/scim/v2/Users/')) return handleScimUser(req, res, url, path.slice('/scim/v2/Users/'.length))
  if (path === '/logout') return handleLogout(req, res, url)
  if (path === '/profile') return handleProfile(req, res)
  if (path === '/profile/password' && req.method === 'POST') return handleProfilePassword(req, res)
  if (path === '/profile/logout' && req.method === 'POST') return handleProfileLogout(req, res)
  if (path === '/profile/switch' && req.method === 'POST') return handleProfileSwitch(req, res)
  if (path === '/reset' && req.method === 'GET') return handleResetPage(res)
  if (path === '/reset/request' && req.method === 'POST') return handleResetRequest(req, res)
  if (path === '/reset/confirm' && req.method === 'POST') return handleResetConfirm(req, res)

  html(res, 404, 'Not Found')
}

const server = createServer((req, res) => {
  route(req, res).catch((err: unknown) => {
    const status = err instanceof HttpError ? err.status : 500
    if (!res.headersSent) {
      if (req.url?.startsWith('/token') || req.url?.startsWith('/userinfo')) {
        json(res, status, { error: (err as Error).message })
      } else {
        html(res, status, `服务错误:${(err as Error).message}`)
      }
    } else {
      res.destroy()
    }
  })
})

// 启动自检:必需配置与客户端注册文件必须在监听端口前校验(弱配置直接退出,不占用端口)
const issuer = config.issuer
loadClients()

server.listen(config.port, '0.0.0.0', () => {
  console.log(`[sso] 统一认证服务已启动 ${issuer}(端口 ${config.port})`)
  const provider = process.env.LDAP_URL ? 'OpenLDAP' : '文件目录(开发模式)'
  console.log(`[sso] 用户目录:${provider} · 认证:钉钉扫码 + 账号密码(LDAP bind)`)
})

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => server.close(() => process.exit(0)))
}
