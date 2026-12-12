/**
 * Worker B — 验证侧
 *
 * 职责（严格按用户设定的顺序，缺一不可）：
 *   1. 验签（公钥）+ exp + 群白名单 + 限流
 *   2. Turnstile 服务端校验
 *   3. Telegram 登录校验（hash + auth_date 新鲜度 + id 与签名内 userid 比对）
 *   4. 解除禁言
 *
 * 硬失败：三步全过才解禁。任何一步失败都拒绝，不降级、不放行。
 *
 * 安全边界：B 只有公钥，无法签发链接。即使泄露也只能伪造「指向某 userid」的链接，
 * 而该链接必须通过 Telegram 登录且 login id 与签名内 userid 一致 —— 无法冒充他人。
 *
 * 与 Worker A 共用同一个 bot，因此持有同一个 BOT_TOKEN。
 * 注意：本 worker 不设 webhook（一个 bot 只能设一个，已指向 Worker A）。
 *
 * secrets: BOT_TOKEN, TURNSTILE_SECRET
 * vars:    TURNSTILE_SITE_KEY, SIGN_PUBLIC_KEY_B64, BOT_USERNAME,
 *          ALLOWED_CHAT_IDS, LOGIN_MAX_AGE_SECONDS, RATE_LIMIT_WINDOW_SECONDS,
 *          RATE_LIMIT_MAX
 */

export interface Env {
  BOT_TOKEN: string;
  TURNSTILE_SECRET: string;
  TURNSTILE_SITE_KEY: string;
  SIGN_PUBLIC_KEY_B64: string;
  BOT_USERNAME: string;
  ALLOWED_CHAT_IDS: string;
  LOGIN_MAX_AGE_SECONDS: string;
  RATE_LIMIT_WINDOW_SECONDS: string;
  RATE_LIMIT_MAX: string;
}

const enc = new TextEncoder();

/* ------------------------------------------------------------------ *
 * 工具
 * ------------------------------------------------------------------ */

function b64uDecodeToBytes(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function num(v: string | undefined, fallback: number): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function allowedChats(env: Env): Set<string> {
  const out = new Set<string>();
  for (const rawLine of String(env.ALLOWED_CHAT_IDS ?? "").split("\n")) {
    // 注释按「行」处理：行内 # 之后整段丢弃。
    // 不能先按空白切分再判断 # —— 那样 "# 生产群" 会被切成 "生产群"
    // 这个假 ID，于是「白名单为空」的安全阀永远不触发。
    const line = rawLine.split("#")[0];
    for (const tok of line.split(/[\s,]+/)) {
      const t = tok.trim();
      if (t) out.add(t);
    }
  }
  return out;
}

/* ------------------------------------------------------------------ *
 * 1. 验签（只用公钥）
 * ------------------------------------------------------------------ */

async function importPublicKey(env: Env): Promise<CryptoKey> {
  const der = b64uDecodeToBytes(env.SIGN_PUBLIC_KEY_B64);
  return crypto.subtle.importKey(
    "spki",
    der as unknown as BufferSource,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
}

interface Payload {
  /** chat id —— 决定在哪个群解禁 */
  c: number;
  u: number;
  iat: number;
  exp: number;
  n: string;
  /** 群名（多群场景），已由 Worker A 净化；渲染时仍须 HTML 转义 */
  t?: string;
}

type Step =
  | { ok: true; payload: Payload }
  | { ok: false; reason: string };

async function verifyToken(env: Env, token: unknown): Promise<Step> {
  if (typeof token !== "string" || token.length === 0 || token.length > 4096) {
    return { ok: false, reason: "链接格式无效" };
  }
  const dot = token.indexOf(".");
  if (dot <= 0 || dot === token.length - 1) {
    return { ok: false, reason: "链接格式无效" };
  }

  const body = token.slice(0, dot);

  let sig: Uint8Array;
  try {
    sig = b64uDecodeToBytes(token.slice(dot + 1));
  } catch {
    return { ok: false, reason: "签名编码无效" };
  }
  if (sig.length !== 64) return { ok: false, reason: "签名长度无效" };

  let key: CryptoKey;
  try {
    key = await importPublicKey(env);
  } catch {
    return { ok: false, reason: "服务端签名公钥配置错误" };
  }

  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sig as unknown as BufferSource,
      enc.encode(body) as unknown as BufferSource,
    );
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: "链接签名无效" };

  let payload: Payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(b64uDecodeToBytes(body)));
  } catch {
    return { ok: false, reason: "链接内容无效" };
  }
  if (
    typeof payload.c !== "number" ||
    typeof payload.u !== "number" ||
    typeof payload.iat !== "number" ||
    typeof payload.exp !== "number"
  ) {
    return { ok: false, reason: "链接内容无效" };
  }

  const now = Math.floor(Date.now() / 1000);
  // 容忍 60s 时钟偏差，但不允许来自未来
  if (payload.iat > now + 60) return { ok: false, reason: "链接尚未生效" };
  if (payload.exp <= now) return { ok: false, reason: "链接已过期，请联系群管理员" };

  return { ok: true, payload };
}

/* ------------------------------------------------------------------ *
 * 2. Turnstile 服务端校验
 * ------------------------------------------------------------------ */

async function verifyTurnstile(env: Env, token: unknown, ip: string | null): Promise<boolean> {
  if (!env.TURNSTILE_SECRET || !env.TURNSTILE_SITE_KEY) return false;
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) return false;

  const form = new URLSearchParams();
  form.set("secret", env.TURNSTILE_SECRET);
  form.set("response", token);
  if (ip) form.set("remoteip", ip);

  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  if (!res.ok) return false;

  const data: any = await res.json().catch(() => null);
  return Boolean(data && data.success === true);
}

/* ------------------------------------------------------------------ *
 * 3. Telegram 登录校验
 *
 * hash = hex(HMAC-SHA256(data_check_string, SHA256(bot_token)))
 * data_check_string = 除 hash 外所有字段按字母序拼成 "key=value"，用 \n 连接
 * ------------------------------------------------------------------ */

type LoginStep =
  | { ok: true; id: number }
  | { ok: false; reason: string };

/**
 * 只校验登录数据本身的真实性与新鲜度，**不做 id 比对**。
 * id 比对必须在签名校验之后 —— 要比对的对象就在签名里。
 */
async function verifyTelegramLogin(env: Env, data: any): Promise<LoginStep> {
  if (!data || typeof data !== "object") {
    return { ok: false, reason: "未收到 Telegram 登录数据" };
  }

  const id = Number(data.id);
  if (!Number.isFinite(id)) {
    return { ok: false, reason: "Telegram 登录数据缺少用户 id" };
  }

  if (typeof data.hash !== "string" || data.hash.length !== 64) {
    return { ok: false, reason: "Telegram 登录数据缺少签名" };
  }
  if (!Number.isFinite(Number(data.auth_date))) {
    return { ok: false, reason: "Telegram 登录数据缺少 auth_date" };
  }

  // data_check_string：排除 hash 和 signature，其余按 key 字母序、以 \n 连接。
  // signature 是 Bot API 8.0 起新增的字段，不参与签名；若不存在，排除它是无副作用的。
  const checkString = Object.keys(data)
    .filter((k) => k !== "hash" && k !== "signature")
    .filter((k) => data[k] !== undefined && data[k] !== null)
    .map((k) => `${k}=${data[k]}`)
    .sort()
    .join("\n");

  try {
    const secretBytes = await crypto.subtle.digest("SHA-256", enc.encode(env.BOT_TOKEN));
    const key = await crypto.subtle.importKey(
      "raw",
      secretBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const computed = toHex(
      await crypto.subtle.sign("HMAC", key, enc.encode(checkString) as unknown as BufferSource),
    );

    if (computed.length !== data.hash.length) {
      return { ok: false, reason: "Telegram 登录数据签名无效" };
    }
    let diff = 0;
    for (let i = 0; i < computed.length; i++) {
      diff |= computed.charCodeAt(i) ^ data.hash.charCodeAt(i);
    }
    if (diff !== 0) {
      console.error(
        "TGLOGIN_MISMATCH " +
          JSON.stringify({ fields: Object.keys(data), checkString }),
      );
      return { ok: false, reason: "Telegram 登录数据签名无效" };
    }
  } catch {
    return { ok: false, reason: "Telegram 登录校验失败" };
  }

  // auth_date 新鲜度：不查的话被截获的登录数据可无限重放
  const maxAge = num(env.LOGIN_MAX_AGE_SECONDS, 600);
  const age = Math.floor(Date.now() / 1000) - Number(data.auth_date);
  if (age > maxAge) {
    return { ok: false, reason: "Telegram 登录数据已过期，请重新验证" };
  }
  if (age < -60) {
    return { ok: false, reason: "Telegram 登录数据时间异常" };
  }

  return { ok: true, id };
}

/* ------------------------------------------------------------------ *
 * 限流（进程内，isolate 回收后失效，best-effort）
 * ------------------------------------------------------------------ */

const rateBuckets = new Map<string, number[]>();

function rateLimited(env: Env, chatId: number, userId: number): boolean {
  const windowSec = num(env.RATE_LIMIT_WINDOW_SECONDS, 60);
  const max = num(env.RATE_LIMIT_MAX, 3);
  const cutoff = Date.now() - windowSec * 1000;

  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets) {
      const kept = v.filter((t) => t > cutoff);
      if (kept.length === 0) rateBuckets.delete(k);
      else rateBuckets.set(k, kept);
    }
  }

  // 按 (群, 用户) 分桶：同一个用户可能同时在多个群里被禁言，
  // 若只按 userId 分桶，他在 A 群的尝试会挤占 B 群的额度。
  const key = `${chatId}:${userId}`;
  const hits = (rateBuckets.get(key) ?? []).filter((t) => t > cutoff);
  if (hits.length >= max) {
    rateBuckets.set(key, hits);
    return true;
  }
  hits.push(Date.now());
  rateBuckets.set(key, hits);
  return false;
}

/* ------------------------------------------------------------------ *
 * Telegram API —— 解禁
 * ------------------------------------------------------------------ */

async function unmute(env: Env, chatId: number, userId: number): Promise<boolean> {
  const res = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/restrictChatMember`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      user_id: userId,
      permissions: {
        can_send_messages: true,
        can_send_media_messages: true,
        can_send_polls: true,
        can_send_other_messages: true,
        can_add_web_page_previews: true,
        can_change_info: false,
        can_invite_users: false,
        can_pin_messages: false,
        can_manage_topics: false,
      },
      until_date: 0,
    }),
  });
  if (!res.ok) return false;
  const data: any = await res.json().catch(() => null);
  return Boolean(data && data.ok === true);
}

/* ------------------------------------------------------------------ *
 * 登录页
 * ------------------------------------------------------------------ */

interface GroupInfo {
  /** 已验证的群名（可能为空） */
  title?: string;
  /** 已验证的群 id（用于回退显示） */
  chatId?: number;
}

function html(env: Env, group: GroupInfo = {}): string {
  const siteKey = escapeHtml(env.TURNSTILE_SITE_KEY ?? "");
  const bot = escapeHtml(env.BOT_USERNAME ?? "");

  // 多群场景：告诉用户"这条链接是哪个群的"。
  // 群名来自已验签的 payload；即便如此渲染前仍要 HTML 转义 ——
  // 群名由群管理员设置，属于不可信输入。
  let groupLine = "";
  if (group.title) {
    groupLine = `<div class="grp">你正在验证的是：<b>${escapeHtml(group.title)}</b></div>`;
  } else if (typeof group.chatId === "number" && Number.isFinite(group.chatId)) {
    const tail = String(Math.abs(group.chatId)).slice(-4);
    groupLine = `<div class="grp">你正在验证的是：群组 …${escapeHtml(tail)}</div>`;
  }
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>人机验证</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
         margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#f6f7f9; color:#1c1e21; padding:20px; }
  .card { background:#fff; padding:30px; border-radius:14px; width:min(380px,92vw);
          box-shadow:0 1px 3px rgba(0,0,0,.08),0 8px 24px rgba(0,0,0,.06); text-align:center; }
  h1 { font-size:18px; margin:0 0 8px; }
  p  { font-size:13px; color:#65676b; margin:0 0 18px; line-height:1.7; }
  .step { display:none; margin-top:18px; padding-top:18px; border-top:1px solid #e4e6eb; }
  .step.on { display:block; }
  .step h2 { font-size:14px; margin:0 0 12px; font-weight:600; }
  .lbl { font-size:12px; color:#868e96; margin:0 0 8px; }
  #msg { font-size:13px; margin-top:18px; min-height:20px; line-height:1.6; }
  .ok{color:#1a7f37} .err{color:#c92a2a} .wait{color:#65676b}
  #tgt { min-height:44px; display:flex; align-items:center; justify-content:center; }
  .grp{margin:0 0 14px;padding:8px 12px;border-radius:8px;background:#f0f4ff;color:#3b5bdb;font-size:13px;word-break:break-word}
  @media (prefers-color-scheme: dark) {
    .grp{background:#1e2740;color:#8ab4f8}
    body{background:#18191a;color:#e4e6eb}
    .card{background:#242526;box-shadow:none;border:1px solid #3a3b3c}
    p{color:#b0b3b8} .step{border-color:#3a3b3c}
  }
</style>
<link rel="preconnect" href="https://telegram.org">
<link rel="dns-prefetch" href="https://telegram.org">
</head>
<body>
<div class="card">
  <h1>人机验证</h1>
  <p>两步验证都通过后，你将获得在群组中发言的权限。</p>
  ${groupLine}

  <div class="step on" id="s1">
    <h2>第 1 步 · 人机验证</h2>
    <div class="lbl">请完成下方验证</div>
    <div id="ts-widget"></div>
  </div>

  <div class="step" id="s2">
    <h2>第 2 步 · 确认你的 Telegram 账号</h2>
    <div class="lbl" id="tglbl">正在加载登录组件…</div>
    <div id="tgt"></div>
  </div>

  <div id="msg"></div>
</div>

<script>
// 注意：这段必须定义在 turnstile 的 script 标签「之前」。
// 反过来的话，async 脚本可能在 onTsLoad 定义之前就 load 完并触发 onload，
// 结果 onTsLoad is not defined，组件静默不渲染。
let busy = false;
let loginBtnRendered = false;
let tsRendered = false;
let tsToken = null;   // Turnstile token，onTsPass 里存下来给 onTgAuth 用
const T = new URLSearchParams(location.search).get('t');
const BOT = ${JSON.stringify(bot)};

function setMsg(t, c) {
  const el = document.getElementById('msg');
  el.textContent = t;
  el.className = c;
}

function showStep(id) {
  document.querySelectorAll('.step').forEach(function (e) {
    e.classList.toggle('on', e.id === id);
  });
}

// ---- 第 1 步：Turnstile ----
function renderTs() {
  // api.js 可能已就绪（onload 早于本脚本执行），也可能尚未到达
  if (tsRendered || !window.turnstile) return;
  tsRendered = true;
  window.turnstile.render('#ts-widget', {
    sitekey: ${JSON.stringify(siteKey)},
    callback: onTsPass,
    'expired-callback': function () { setMsg('人机验证已过期，请刷新页面', 'err'); },
    'error-callback': function () { setMsg('人机验证组件加载失败，请刷新页面', 'err'); },
    theme: 'auto'
  });
}

// 轮询等待 api.js 就绪，然后渲染。
//
// 不走 script 标签的 onload：内联事件属性会被包成 function(event){ ... }，
// 写 onload="onTsLoad" 只是求值一个引用、不会调用，必须写 onTsLoad()；
// 而且 async 脚本的执行时机与内联脚本的相对顺序不保证。
// 轮询同时覆盖「已缓存先加载完」和「稍后才到达」两种情况。
(function waitForTurnstile(attempt) {
  if (tsRendered) return;
  if (window.turnstile) { renderTs(); return; }
  if (attempt > 200) {  // ~20s
    setMsg('人机验证组件加载失败，请刷新页面', 'err');
    return;
  }
  setTimeout(function () { waitForTurnstile(attempt + 1); }, 100);
})(0);

// ---- 并行下载第 2 步的登录组件 ----
//
// 不要等 Turnstile 通过才开始下载 telegram-widget.js —— 那样 telegram.org
// 的延迟会整个压在第 2 步上（TLS 握手就要 0.3s，慢链路能到几秒甚至几十秒）。
//
// 这里在页面加载时就开始下载并渲染，但 #s2 是隐藏的，用户看不到；
// 等 onTsPass 里 showStep('s2') 时组件通常已经就绪，第 2 步瞬间出现。
//
// 隐藏只是视觉效果 —— 能不能解禁由服务端决定，见 handleVerify：
// 它固定要求 ts（Turnstile）和 tg（Telegram 登录）两者都有效，
// 所以即使有人把 #s2 手动显示出来，拿不到真正的 Turnstile token
// 也过不了第 1 步（tsToken 为 null -> verifyTurnstile 直接 false）。
renderLoginButton();

function onTsPass(token) {
  if (busy) return;
  tsToken = token;
  showStep('s2');
  setMsg('人机验证已通过，请继续第 2 步', 'wait');
  renderLoginButton();
}

// ---- 第 2 步：Telegram 登录按钮 ----
function renderLoginButton() {
  if (loginBtnRendered) return;
  loginBtnRendered = true;

  const box = document.getElementById('tgt');
  const lbl = document.getElementById('tglbl');
  const s = document.createElement('script');
  s.async = true;
  s.id = 'tg-widget';
  s.src = 'https://telegram.org/js/telegram-widget.js?22';

  // telegram.org 在部分网络（尤其国内直连）会慢到几秒甚至几十秒。
  // 不定时反馈的话，用户会看到「请点击下方按钮」而下方空空如也 —— 以为页面坏了。
  let settled = false;
  const slowTimer = setTimeout(function () {
    if (!settled) lbl.textContent = '登录组件加载较慢，请稍候…（telegram.org 直连可能很慢）';
  }, 5000);

  s.onload = function () {
    settled = true;
    clearTimeout(slowTimer);
    lbl.textContent = '请点击下方按钮，授权本站验证你的账号';
  };

  s.onerror = function () {
    settled = true;
    clearTimeout(slowTimer);
    lbl.textContent = '登录组件加载失败：无法访问 telegram.org。请检查网络（可能需要代理）后刷新页面重试。';
  };

  s.setAttribute('data-telegram-login', BOT);
  s.setAttribute('data-size', 'large');
  s.setAttribute('data-radius', '12');
  // 必须写成 onTgAuth(user)，不能只写 onTgAuth。
  // telegram-widget.js 用 __parseFunction 把它包成 (function(user){ ...你写的... }) 再 eval：
  // 写裸名字只会求值一个引用、永远不会被调用（和 onload="onTsLoad" 是同一类坑）。
  s.setAttribute('data-onauth', 'onTgAuth(user)');
  box.appendChild(s);
}

async function onTgAuth(user) {
  if (busy) return;
  busy = true;
  setMsg('正在提交…', 'wait');

  try {
    const r = await fetch('/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ t: T, ts: tsToken, tg: user })
    });
    // 响应不是 JSON 就说明请求根本没到 Worker —— 典型情况是被 Cloudflare 的
    // 挑战页拦下了（换 IP / 换浏览器指纹会让已通过的盾失效）。这时必须给出
    // 与业务失败不同的提示，否则用户只会说「点了没反应」，无从排查。
    let d = {};
    let notJson = false;
    try {
      d = await r.json();
    } catch (e) {
      notJson = true;
    }

    if (d.ok) {
      setMsg('✅ 验证成功，请回到群组发言。', 'ok');
      return;
    }
    if (notJson) {
      setMsg('❌ 请求被安全验证拦下了（换了网络或浏览器会出现这种情况）。'
        + '请刷新本页面重试。', 'err');
    } else {
      // 硬失败：任何一步不过都不放行
      setMsg('❌ ' + (d.error || '验证失败'), 'err');
    }
    busy = false;
    window.turnstile && window.turnstile.reset('#ts-widget');
    showStep('s1');
  } catch (e) {
    setMsg('❌ 网络错误，请刷新页面重试', 'err');
    busy = false;
  }
}
</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script>
</body>
</html>`;
}

/* ------------------------------------------------------------------ *
 * /verify
 * ------------------------------------------------------------------ */

async function handleVerify(env: Env, request: Request): Promise<Response> {
  const rec: Record<string, unknown> = { ev: "verify" };
  const fail = (step2: string, error: string, extra: Record<string, unknown> = {}, status = 400) => {
    console.log("verify", JSON.stringify({ ...rec, ok: false, step: step2, error, ...extra, status }));
    return json({ ok: false, error }, status);
  };

  let body: any;
  try {
    body = await request.json();
  } catch {
    return fail("parse", "请求格式无效");
  }
  rec.has_ts = typeof body?.ts === "string" && body.ts.length > 0;
  rec.has_tg = Boolean(body?.tg && typeof body.tg === "object");

  // 顺序按设计固定：Turnstile → Telegram 登录 → 验签。
  // 硬失败：任一步不过都拒绝，不降级、不放行。

  // --- 1. Turnstile ---
  const ip = request.headers.get("cf-connecting-ip");
  const tsOk = await verifyTurnstile(env, body?.ts, ip);
  if (!tsOk) return fail("turnstile", "人机验证未通过，请刷新页面重试");

  // --- 2. Telegram 登录（校验数据真实性与新鲜度，暂不比对 id） ---
  const login = await verifyTelegramLogin(env, body?.tg);
  if (!login.ok) return fail("telegram_login", login.reason);
  rec.login_id = login.id;

  // --- 3. 验签 + exp + 群白名单 ---
  const step = await verifyToken(env, body?.t);
  if (!step.ok) return fail("token", step.reason);

  const chatId = step.payload.c;
  const userId = step.payload.u;
  rec.chat_id = chatId;
  rec.user_id = userId;

  if (!allowedChats(env).has(String(chatId))) {
    return fail("whitelist", "链接不属于受支持的群组");
  }

  // --- 4. 登录账号必须就是链接指向的那个人 ---
  if (login.id !== userId) {
    return fail("identity", "登录账号与链接不匹配");
  }

  // --- 5. 限流 ---
  if (rateLimited(env, chatId, userId)) {
    return fail("rate_limit", "操作过于频繁，请稍后再试", {}, 429);
  }

  // --- 6. 解禁 ---
  const ok = await unmute(env, chatId, userId);
  if (!ok) return fail("unmute", "操作失败，请稍后再试或联系群管理员", {}, 500);

  console.log("verify", JSON.stringify({ ...rec, ok: true, step: "done", status: 200 }));
  return json({ ok: true });
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

/* ------------------------------------------------------------------ *
 * 入口
 * ------------------------------------------------------------------ */

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/verify" && request.method === "POST") {
      try {
        return await handleVerify(env, request);
      } catch (e: any) {
        console.error("verify_failed", String(e?.message ?? e));
        return json({ ok: false, error: "服务器错误，请稍后再试" }, 500);
      }
    }

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      if (!env.TURNSTILE_SITE_KEY) return new Response("server misconfigured", { status: 500 });

      // 展示群名之前必须先验签。
      // 否则任何人都能构造 ?t=<随便编的 payload> 让页面显示任意群名
      // （例如"你正在验证：XX 官方群"），拿来做诱导。
      // 验签不过就不显示群信息，页面本身照常渲染（后续提交仍会失败）。
      let group: GroupInfo = {};
      try {
        const step = await verifyToken(env, url.searchParams.get("t"));
        if (step.ok) group = { title: step.payload.t, chatId: step.payload.c };
      } catch {
        // 纯展示用途，失败静默降级
      }

      return new Response(html(env, group), {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
          // 不要设 Cross-Origin-Opener-Policy: same-origin
          // telegram-widget.js 依赖 popup 跨窗口通信，设了会静默失效
          // 如需 COOP，只能用 same-origin-allow-popups
        },
      });
    }

    return new Response("not found", { status: 404 });
  },
};