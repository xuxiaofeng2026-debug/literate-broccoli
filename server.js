/**
 * OVO 聊天室 Web 版 —— 后端服务（官方服务器反向代理模式）
 *
 * 把所有 /api/* 请求转发到官方 OVO 服务器，自动注入 sharecode 与 X-OVO-Client，
 * 透传 X-Token（含 URL 参数 _t 兼容发布平台网关），解决浏览器跨域问题。
 * 代理图片资源 /data/uploads/*。
 *
 * 健壮性：官方服务器偶发抖动时自动重试（多 IP 轮换，均为真实请求）；
 * 不缓存、不伪造、不降级，连不上就如实返回错误。
 *
 * 零依赖：仅使用 Node.js 内置模块。
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const dns = require('dns');

const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const PORT = process.env.PORT || 3000;

const HOST = 'a9dff57310a1c009a.app.workbuddy.host';
const UPSTREAM = 'https://' + HOST;
const BACKUP_IPS = ['120.53.95.193', '120.53.70.50']; // 官方两个解析 IP，重试时轮换
const SHARE_CODE = '2AADU6GCOD';
const CLIENT_KEY = 'OVO-CLIENT-9f3a7c1e5b284d06a7c3e1f0b95d4821';
// 《ovo-chatslo 服务端接口文档》3.0.30 中仅支持 GET 的接口。
// 浏览器→本服务统一 POST body（发布网关限制 URL 参数），本服务→官方按文档还原 GET+query。
// 双方法接口（/profile、/settings、/moments、/typing、/vnotif、/vacc）由前端 body 里的
// __method 标记决定，不放进这个集合。
const GET_APIS = new Set([
  '/api/health', '/api/email_my', '/api/users', '/api/notifications',
  '/api/friends', '/api/friend_reqs', '/api/blocks',
  '/api/group_list', '/api/group_info', '/api/group_qr_join',
  '/api/vfeed', '/api/vfav_list', '/api/videos_of',
  '/api/announcement', '/api/admin_list', '/api/admin_banned',
  '/api/checkin_my', '/api/checkin_rank', '/api/coin_my',
  '/api/newyear', '/api/newyear_messages', '/api/e2e_keys',
  '/api/sticker_list', '/api/sticker_mine', '/api/sticker_pack_list', '/api/font_list',
  '/api/history', '/api/stream', '/api/bin',
]);
// Cookie 保持（文档：sharecode 首次请求换 Cookie，后续带上更稳）
let COOKIES = {};
function cookieHeader() { return Object.keys(COOKIES).map(k => k + '=' + COOKIES[k]).join('; '); }
function absorbCookies(list) {
  if (!list) return;
  for (const c of (Array.isArray(list) ? list : [list])) {
    const kv = String(c).split(';')[0];
    const i = kv.indexOf('=');
    if (i > 0) COOKIES[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
  }
}
const RETRY = 3;          // 最多尝试次数（真实请求，不缓存、不伪造结果）
const TIMEOUT = 10000;    // 单次超时（毫秒）
const sleep = ms => new Promise(r => setTimeout(r, ms));
// 每次启动清掉历史缓存文件（不保留任何旧数据兜底）
try { fs.unlinkSync(path.join(ROOT, 'data', 'apicache.json')); } catch (e) {}

function mime(p) {
  const ext = path.extname(p).toLowerCase();
  return ({ '.html':'text/html; charset=utf-8', '.js':'application/javascript; charset=utf-8', '.css':'text/css; charset=utf-8', '.json':'application/json; charset=utf-8', '.png':'image/png', '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.gif':'image/gif', '.webp':'image/webp', '.svg':'image/svg+xml', '.ico':'image/x-icon', '.mp3':'audio/mpeg', '.mp4':'video/mp4', '.woff':'font/woff', '.woff2':'font/woff2', '.ttf':'font/ttf', '.otf':'font/otf' })[ext] || 'application/octet-stream';
}
function serveStatic(req, res, pathname) {
  let rel = decodeURIComponent(pathname);
  if (rel === '/' || rel === '') rel = '/index.html';
  const file = path.join(PUBLIC, path.normalize(rel).replace(/^(\.\.[\/\\])+/, ''));
  if (!file.startsWith(PUBLIC)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404, {'Content-Type':'text/plain; charset=utf-8'}); return res.end('404 Not Found'); }
    res.writeHead(200, { 'Content-Type': mime(file), 'Cache-Control': 'no-cache' });
    res.end(data);
  });
}

/* 单次转发（内部），返回 {buf, ct, status} 或 reject */
function once(targetUrl, method, headers, bodyBuf, useIp) {
  return new Promise((resolve, reject) => {
    const u = new URL(targetUrl);
    const options = {
      hostname: useIp || u.hostname, port: 443, path: u.pathname + u.search,
      method, headers, timeout: TIMEOUT,
      servername: HOST, // 指定 IP 时仍用域名做 SNI / Host 校验
    };
    const r = https.request(options, upstreamRes => {
      absorbCookies(upstreamRes.headers['set-cookie']);
      const chunks = [];
      upstreamRes.on('data', c => chunks.push(c));
      upstreamRes.on('end', () => resolve({ buf: Buffer.concat(chunks), ct: upstreamRes.headers['content-type'] || '', status: upstreamRes.statusCode || 200 }));
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('官方服务器响应超时')));
    if (bodyBuf && (method === 'POST' || method === 'PUT' || method === 'PATCH')) r.end(bodyBuf);
    else r.end();
  });
}

/* 带重试的转发：超时/网络失败自动换 IP 重试 */
async function proxy(targetUrl, req, res, opts = {}) {
  // 读取请求体（代理转发前先把 body 收集好，重试时复用）
  let bodyBuf = null;
  if (opts.json || opts.rawBody) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    bodyBuf = Buffer.concat(chunks);
  }
  // 文档接口的方法与参数还原：
  // 前端统一 POST JSON body；若为 GET 接口（__method:'GET' 或 GET_APIS 命中），
  // 参数还原到 query 并用 GET 转发；否则去掉 __method 后按 POST JSON 转发。
  let forwardMethod = req.method;
  if (opts.json && bodyBuf && bodyBuf.length) {
    try {
      const params = JSON.parse(bodyBuf.toString('utf8'));
      const wantGet = params.__method === 'GET' || GET_APIS.has(new URL(targetUrl).pathname);
      delete params.__method;
      if (wantGet) {
        forwardMethod = 'GET';
        const tu = new URL(targetUrl);
        for (const k of Object.keys(params)) {
          if (params[k] !== undefined && params[k] !== null && params[k] !== '') {
            tu.searchParams.set(k, typeof params[k] === 'object' ? JSON.stringify(params[k]) : params[k]);
          }
        }
        targetUrl = tu.toString();
        bodyBuf = null;
      } else {
        bodyBuf = Buffer.from(JSON.stringify(params)); // 去掉 __method
      }
    } catch (e) { /* 非 JSON（如上传裸字节）保持原样 */ }
  } else if (opts.json && GET_APIS.has(new URL(targetUrl).pathname)) {
    forwardMethod = 'GET';
  }

  const headers = {
    'Accept': 'application/json',
    'User-Agent': 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Mobile Safari/537.36',
    'Referer': UPSTREAM + '/',
    'X-OVO-Client': CLIENT_KEY,
    'Host': HOST,
  };
  // 鉴权双发：官方服务器真实接口认 X-Token，接口文档写 Authorization: Bearer。
  // 浏览器侧因发布网关剥离自定义头，统一用 _t 传 token，这里两种头都带上以兼容。
  let bearer = '';
  if (opts.token) bearer = opts.token;
  else if (req.headers['x-token']) bearer = req.headers['x-token'];
  else if (req.headers['authorization']) bearer = req.headers['authorization'].replace(/^Bearer\s+/i, '');
  if (bearer) {
    headers['X-Token'] = bearer;                   // 官方服务器实际鉴权
    headers['Authorization'] = 'Bearer ' + bearer; // 接口文档鉴权，兼容官方日后按文档更新
  }
  // 上传接口文档要求 X-File-Name 头（透传）
  if (req.headers['x-file-name']) headers['X-File-Name'] = req.headers['x-file-name'];
  if (bodyBuf && req.headers['content-type']) headers['Content-Type'] = req.headers['content-type'];
  // 文档约定：sharecode 换回的 Cookie 后续带上更稳
  const ck = cookieHeader();
  if (ck) headers['Cookie'] = ck;
  // 文档推荐：/api/xxx 失败时再试 /0.php/xxx
  const altTargetUrl = targetUrl.includes('/api/') ? targetUrl.replace('/api/', '/0.php/') : '';

  let lastErr = null, result = null;
  for (let i = 0; i < RETRY; i++) {
    const useIp = i === 0 ? null : BACKUP_IPS[(i - 1) % BACKUP_IPS.length];
    try {
      result = await once(targetUrl, forwardMethod, headers, bodyBuf, useIp);
      // 官方偶尔返回 5xx 或限流 JSON，也视为失败重试
      const txt = result.buf.toString('utf8');
      if (result.status >= 500 || /"error"\s*:\s*"[^"]*(超时|频繁|稍后|限流|繁忙)/.test(txt)) {
        throw new Error('上游返回异常: ' + result.status);
      }
      lastErr = null;
      break;
    } catch (e) {
      lastErr = e;
      result = null;
      if (i < RETRY - 1) await sleep(300 * (i + 1)); // 递增退避，跨越抖动窗口
    }
  }
  // 文档：/api/xxx 失败时自动再试 /0.php/xxx（结构一致）
  if (!result && altTargetUrl) {
    for (let j = 0; j < 2; j++) {
      try {
        result = await once(altTargetUrl, forwardMethod, headers, bodyBuf, BACKUP_IPS[j % BACKUP_IPS.length]);
        lastErr = null;
        break;
      } catch (e) { lastErr = e; result = null; if (j === 0) await sleep(300); }
    }
  }

  if (!result) {
    // 官方服务器确实连不上：如实返回错误，不用缓存或任何模拟数据顶替
    res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' });
    const reason = lastErr && lastErr.message ? lastErr.message : '官方服务器暂时无法连接';
    return res.end(JSON.stringify({ ok: false, code: 502, error: '官方服务器暂时无法连接：' + reason + '，请稍后重试' }));
  }

  let { buf, ct, status } = result;
  if (opts.binary) {
    if (buf.length > 3 && buf[0] === 0x89 && buf[1] === 0x50) ct = 'image/png';
    else if (buf.length > 3 && buf[0] === 0xFF && buf[1] === 0xD8) ct = 'image/jpeg';
    else if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46) ct = 'image/gif';
    else if (buf.length > 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') ct = 'image/webp';
    else ct = mime(req.url.split('?')[0]);
  }
  if (!ct) ct = 'application/json; charset=utf-8';
  res.writeHead(status, {
    'Content-Type': ct,
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': '*',
    'Access-Control-Allow-Methods': '*',
    'Cache-Control': 'no-cache'
  });
  res.end(buf);
}

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'*','Access-Control-Allow-Methods':'*'});
    return res.end();
  }
  const u = new URL(req.url, 'http://x');
  const p = u.pathname;

  if (p.startsWith('/data/uploads/') || p.startsWith('/uploads/')) {
    const target = UPSTREAM + p + (u.search ? u.search + '&sharecode=' + SHARE_CODE : '?sharecode=' + SHARE_CODE);
    return proxy(target, req, res, { binary: true, rawBody: true });
  }
  if (p.startsWith('/api/')) {
    let tokenFromQuery = '';
    const search = u.searchParams;
    if (search.has('_t')) { tokenFromQuery = search.get('_t') || ''; search.delete('_t'); }
    const qs = search.toString();
    const target = UPSTREAM + p + (qs ? qs + '&sharecode=' + SHARE_CODE : '?sharecode=' + SHARE_CODE);
    return proxy(target, req, res, { json: true, token: tokenFromQuery });
  }
  if (p.startsWith('/oauth/') || p.startsWith('/oapi/')) {
    const target = UPSTREAM + p + (u.search ? u.search + '&sharecode=' + SHARE_CODE : '?sharecode=' + SHARE_CODE);
    return proxy(target, req, res, { json: false, rawBody: true });
  }
  serveStatic(req, res, p);
});
server.listen(PORT, '0.0.0.0', () => console.log(`OVO Web 代理服务已启动: http://0.0.0.0:${PORT} -> ${UPSTREAM} (重试${RETRY}次, 无缓存/无模拟)`));
