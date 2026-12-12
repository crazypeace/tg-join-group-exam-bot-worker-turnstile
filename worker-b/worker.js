var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });
const enc = new TextEncoder();
function b64uDecodeToBytes(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - s.length % 4);
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
__name(b64uDecodeToBytes, "b64uDecodeToBytes");
function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(toHex, "toHex");
function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
__name(escapeHtml, "escapeHtml");
function num(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
__name(num, "num");
function allowedChats(env) {
  const out = /* @__PURE__ */ new Set();
  for (const rawLine of String(env.ALLOWED_CHAT_IDS ?? "").split("\n")) {
    const line = rawLine.split("#")[0];
    for (const tok of line.split(/[\s,]+/)) {
      const t = tok.trim();
      if (t) out.add(t);
    }
  }
  return out;
}
__name(allowedChats, "allowedChats");
async function importPublicKey(env) {
  const der = b64uDecodeToBytes(env.SIGN_PUBLIC_KEY_B64);
  return crypto.subtle.importKey(
    "spki",
    der,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
}
__name(importPublicKey, "importPublicKey");
async function verifyToken(env, token) {
  if (typeof token !== "string" || token.length === 0 || token.length > 4096) {
    return { ok: false, reason: "\u94FE\u63A5\u683C\u5F0F\u65E0\u6548" };
  }
  const dot = token.indexOf(".");
  if (dot <= 0 || dot === token.length - 1) {
    return { ok: false, reason: "\u94FE\u63A5\u683C\u5F0F\u65E0\u6548" };
  }
  const body = token.slice(0, dot);
  let sig;
  try {
    sig = b64uDecodeToBytes(token.slice(dot + 1));
  } catch {
    return { ok: false, reason: "\u7B7E\u540D\u7F16\u7801\u65E0\u6548" };
  }
  if (sig.length !== 64) return { ok: false, reason: "\u7B7E\u540D\u957F\u5EA6\u65E0\u6548" };
  let key;
  try {
    key = await importPublicKey(env);
  } catch {
    return { ok: false, reason: "\u670D\u52A1\u7AEF\u7B7E\u540D\u516C\u94A5\u914D\u7F6E\u9519\u8BEF" };
  }
  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sig,
      enc.encode(body)
    );
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: "\u94FE\u63A5\u7B7E\u540D\u65E0\u6548" };
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(b64uDecodeToBytes(body)));
  } catch {
    return { ok: false, reason: "\u94FE\u63A5\u5185\u5BB9\u65E0\u6548" };
  }
  if (typeof payload.c !== "number" || typeof payload.u !== "number" || typeof payload.iat !== "number" || typeof payload.exp !== "number") {
    return { ok: false, reason: "\u94FE\u63A5\u5185\u5BB9\u65E0\u6548" };
  }
  const now = Math.floor(Date.now() / 1e3);
  if (payload.iat > now + 60) return { ok: false, reason: "\u94FE\u63A5\u5C1A\u672A\u751F\u6548" };
  if (payload.exp <= now) return { ok: false, reason: "\u94FE\u63A5\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u8054\u7CFB\u7FA4\u7BA1\u7406\u5458" };
  return { ok: true, payload };
}
__name(verifyToken, "verifyToken");
async function verifyTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET || !env.TURNSTILE_SITE_KEY) return false;
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) return false;
  const form = new URLSearchParams();
  form.set("secret", env.TURNSTILE_SECRET);
  form.set("response", token);
  if (ip) form.set("remoteip", ip);
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString()
  });
  if (!res.ok) return false;
  const data = await res.json().catch(() => null);
  return Boolean(data && data.success === true);
}
__name(verifyTurnstile, "verifyTurnstile");
async function verifyTelegramLogin(env, data) {
  if (!data || typeof data !== "object") {
    return { ok: false, reason: "\u672A\u6536\u5230 Telegram \u767B\u5F55\u6570\u636E" };
  }
  const id = Number(data.id);
  if (!Number.isFinite(id)) {
    return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u7F3A\u5C11\u7528\u6237 id" };
  }
  if (typeof data.hash !== "string" || data.hash.length !== 64) {
    return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u7F3A\u5C11\u7B7E\u540D" };
  }
  if (!Number.isFinite(Number(data.auth_date))) {
    return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u7F3A\u5C11 auth_date" };
  }
  const checkString = Object.keys(data).filter((k) => k !== "hash" && k !== "signature").filter((k) => data[k] !== void 0 && data[k] !== null).map((k) => `${k}=${data[k]}`).sort().join("\n");
  try {
    const secretBytes = await crypto.subtle.digest("SHA-256", enc.encode(env.BOT_TOKEN));
    const key = await crypto.subtle.importKey(
      "raw",
      secretBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const computed = toHex(
      await crypto.subtle.sign("HMAC", key, enc.encode(checkString))
    );
    if (computed.length !== data.hash.length) {
      return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u7B7E\u540D\u65E0\u6548" };
    }
    let diff = 0;
    for (let i = 0; i < computed.length; i++) {
      diff |= computed.charCodeAt(i) ^ data.hash.charCodeAt(i);
    }
    if (diff !== 0) {
      console.error(
        "TGLOGIN_MISMATCH " + JSON.stringify({ fields: Object.keys(data), checkString })
      );
      return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u7B7E\u540D\u65E0\u6548" };
    }
  } catch {
    return { ok: false, reason: "Telegram \u767B\u5F55\u6821\u9A8C\u5931\u8D25" };
  }
  const maxAge = num(env.LOGIN_MAX_AGE_SECONDS, 600);
  const age = Math.floor(Date.now() / 1e3) - Number(data.auth_date);
  if (age > maxAge) {
    return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u9A8C\u8BC1" };
  }
  if (age < -60) {
    return { ok: false, reason: "Telegram \u767B\u5F55\u6570\u636E\u65F6\u95F4\u5F02\u5E38" };
  }
  return { ok: true, id };
}
__name(verifyTelegramLogin, "verifyTelegramLogin");
const rateBuckets = /* @__PURE__ */ new Map();
function rateLimited(env, chatId, userId) {
  const windowSec = num(env.RATE_LIMIT_WINDOW_SECONDS, 60);
  const max = num(env.RATE_LIMIT_MAX, 3);
  const cutoff = Date.now() - windowSec * 1e3;
  if (rateBuckets.size > 5e3) {
    for (const [k, v] of rateBuckets) {
      const kept = v.filter((t) => t > cutoff);
      if (kept.length === 0) rateBuckets.delete(k);
      else rateBuckets.set(k, kept);
    }
  }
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
__name(rateLimited, "rateLimited");
async function unmute(env, chatId, userId) {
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
        can_manage_topics: false
      },
      until_date: 0
    })
  });
  if (!res.ok) return false;
  const data = await res.json().catch(() => null);
  return Boolean(data && data.ok === true);
}
__name(unmute, "unmute");
function html(env, group = {}) {
  const siteKey = escapeHtml(env.TURNSTILE_SITE_KEY ?? "");
  const bot = escapeHtml(env.BOT_USERNAME ?? "");
  let groupLine = "";
  if (group.title) {
    groupLine = `<div class="grp">\u4F60\u6B63\u5728\u9A8C\u8BC1\u7684\u662F\uFF1A<b>${escapeHtml(group.title)}</b></div>`;
  } else if (typeof group.chatId === "number" && Number.isFinite(group.chatId)) {
    const tail = String(Math.abs(group.chatId)).slice(-4);
    groupLine = `<div class="grp">\u4F60\u6B63\u5728\u9A8C\u8BC1\u7684\u662F\uFF1A\u7FA4\u7EC4 \u2026${escapeHtml(tail)}</div>`;
  }
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>\u4EBA\u673A\u9A8C\u8BC1</title>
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
  <h1>\u4EBA\u673A\u9A8C\u8BC1</h1>
  <p>\u4E24\u6B65\u9A8C\u8BC1\u90FD\u901A\u8FC7\u540E\uFF0C\u4F60\u5C06\u83B7\u5F97\u5728\u7FA4\u7EC4\u4E2D\u53D1\u8A00\u7684\u6743\u9650\u3002</p>
  ${groupLine}

  <div class="step on" id="s1">
    <h2>\u7B2C 1 \u6B65 \xB7 \u4EBA\u673A\u9A8C\u8BC1</h2>
    <div class="lbl">\u8BF7\u5B8C\u6210\u4E0B\u65B9\u9A8C\u8BC1</div>
    <div id="ts-widget"></div>
  </div>

  <div class="step" id="s2">
    <h2>\u7B2C 2 \u6B65 \xB7 \u786E\u8BA4\u4F60\u7684 Telegram \u8D26\u53F7</h2>
    <div class="lbl" id="tglbl">\u6B63\u5728\u52A0\u8F7D\u767B\u5F55\u7EC4\u4EF6\u2026</div>
    <div id="tgt"></div>
  </div>

  <div id="msg"></div>
</div>

<script>
// \u6CE8\u610F\uFF1A\u8FD9\u6BB5\u5FC5\u987B\u5B9A\u4E49\u5728 turnstile \u7684 script \u6807\u7B7E\u300C\u4E4B\u524D\u300D\u3002
// \u53CD\u8FC7\u6765\u7684\u8BDD\uFF0Casync \u811A\u672C\u53EF\u80FD\u5728 onTsLoad \u5B9A\u4E49\u4E4B\u524D\u5C31 load \u5B8C\u5E76\u89E6\u53D1 onload\uFF0C
// \u7ED3\u679C onTsLoad is not defined\uFF0C\u7EC4\u4EF6\u9759\u9ED8\u4E0D\u6E32\u67D3\u3002
let busy = false;
let loginBtnRendered = false;
let tsRendered = false;
let tsToken = null;   // Turnstile token\uFF0ConTsPass \u91CC\u5B58\u4E0B\u6765\u7ED9 onTgAuth \u7528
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

// ---- \u7B2C 1 \u6B65\uFF1ATurnstile ----
function renderTs() {
  // api.js \u53EF\u80FD\u5DF2\u5C31\u7EEA\uFF08onload \u65E9\u4E8E\u672C\u811A\u672C\u6267\u884C\uFF09\uFF0C\u4E5F\u53EF\u80FD\u5C1A\u672A\u5230\u8FBE
  if (tsRendered || !window.turnstile) return;
  tsRendered = true;
  window.turnstile.render('#ts-widget', {
    sitekey: ${JSON.stringify(siteKey)},
    callback: onTsPass,
    'expired-callback': function () { setMsg('\u4EBA\u673A\u9A8C\u8BC1\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u5237\u65B0\u9875\u9762', 'err'); },
    'error-callback': function () { setMsg('\u4EBA\u673A\u9A8C\u8BC1\u7EC4\u4EF6\u52A0\u8F7D\u5931\u8D25\uFF0C\u8BF7\u5237\u65B0\u9875\u9762', 'err'); },
    theme: 'auto'
  });
}

// \u8F6E\u8BE2\u7B49\u5F85 api.js \u5C31\u7EEA\uFF0C\u7136\u540E\u6E32\u67D3\u3002
//
// \u4E0D\u8D70 script \u6807\u7B7E\u7684 onload\uFF1A\u5185\u8054\u4E8B\u4EF6\u5C5E\u6027\u4F1A\u88AB\u5305\u6210 function(event){ ... }\uFF0C
// \u5199 onload="onTsLoad" \u53EA\u662F\u6C42\u503C\u4E00\u4E2A\u5F15\u7528\u3001\u4E0D\u4F1A\u8C03\u7528\uFF0C\u5FC5\u987B\u5199 onTsLoad()\uFF1B
// \u800C\u4E14 async \u811A\u672C\u7684\u6267\u884C\u65F6\u673A\u4E0E\u5185\u8054\u811A\u672C\u7684\u76F8\u5BF9\u987A\u5E8F\u4E0D\u4FDD\u8BC1\u3002
// \u8F6E\u8BE2\u540C\u65F6\u8986\u76D6\u300C\u5DF2\u7F13\u5B58\u5148\u52A0\u8F7D\u5B8C\u300D\u548C\u300C\u7A0D\u540E\u624D\u5230\u8FBE\u300D\u4E24\u79CD\u60C5\u51B5\u3002
(function waitForTurnstile(attempt) {
  if (tsRendered) return;
  if (window.turnstile) { renderTs(); return; }
  if (attempt > 200) {  // ~20s
    setMsg('\u4EBA\u673A\u9A8C\u8BC1\u7EC4\u4EF6\u52A0\u8F7D\u5931\u8D25\uFF0C\u8BF7\u5237\u65B0\u9875\u9762', 'err');
    return;
  }
  setTimeout(function () { waitForTurnstile(attempt + 1); }, 100);
})(0);

// ---- \u5E76\u884C\u4E0B\u8F7D\u7B2C 2 \u6B65\u7684\u767B\u5F55\u7EC4\u4EF6 ----
//
// \u4E0D\u8981\u7B49 Turnstile \u901A\u8FC7\u624D\u5F00\u59CB\u4E0B\u8F7D telegram-widget.js \u2014\u2014 \u90A3\u6837 telegram.org
// \u7684\u5EF6\u8FDF\u4F1A\u6574\u4E2A\u538B\u5728\u7B2C 2 \u6B65\u4E0A\uFF08TLS \u63E1\u624B\u5C31\u8981 0.3s\uFF0C\u6162\u94FE\u8DEF\u80FD\u5230\u51E0\u79D2\u751A\u81F3\u51E0\u5341\u79D2\uFF09\u3002
//
// \u8FD9\u91CC\u5728\u9875\u9762\u52A0\u8F7D\u65F6\u5C31\u5F00\u59CB\u4E0B\u8F7D\u5E76\u6E32\u67D3\uFF0C\u4F46 #s2 \u662F\u9690\u85CF\u7684\uFF0C\u7528\u6237\u770B\u4E0D\u5230\uFF1B
// \u7B49 onTsPass \u91CC showStep('s2') \u65F6\u7EC4\u4EF6\u901A\u5E38\u5DF2\u7ECF\u5C31\u7EEA\uFF0C\u7B2C 2 \u6B65\u77AC\u95F4\u51FA\u73B0\u3002
//
// \u9690\u85CF\u53EA\u662F\u89C6\u89C9\u6548\u679C \u2014\u2014 \u80FD\u4E0D\u80FD\u89E3\u7981\u7531\u670D\u52A1\u7AEF\u51B3\u5B9A\uFF0C\u89C1 handleVerify\uFF1A
// \u5B83\u56FA\u5B9A\u8981\u6C42 ts\uFF08Turnstile\uFF09\u548C tg\uFF08Telegram \u767B\u5F55\uFF09\u4E24\u8005\u90FD\u6709\u6548\uFF0C
// \u6240\u4EE5\u5373\u4F7F\u6709\u4EBA\u628A #s2 \u624B\u52A8\u663E\u793A\u51FA\u6765\uFF0C\u62FF\u4E0D\u5230\u771F\u6B63\u7684 Turnstile token
// \u4E5F\u8FC7\u4E0D\u4E86\u7B2C 1 \u6B65\uFF08tsToken \u4E3A null -> verifyTurnstile \u76F4\u63A5 false\uFF09\u3002
renderLoginButton();

function onTsPass(token) {
  if (busy) return;
  tsToken = token;
  showStep('s2');
  setMsg('\u4EBA\u673A\u9A8C\u8BC1\u5DF2\u901A\u8FC7\uFF0C\u8BF7\u7EE7\u7EED\u7B2C 2 \u6B65', 'wait');
  renderLoginButton();
}

// ---- \u7B2C 2 \u6B65\uFF1ATelegram \u767B\u5F55\u6309\u94AE ----
function renderLoginButton() {
  if (loginBtnRendered) return;
  loginBtnRendered = true;

  const box = document.getElementById('tgt');
  const lbl = document.getElementById('tglbl');
  const s = document.createElement('script');
  s.async = true;
  s.id = 'tg-widget';
  s.src = 'https://telegram.org/js/telegram-widget.js?22';

  // telegram.org \u5728\u90E8\u5206\u7F51\u7EDC\uFF08\u5C24\u5176\u56FD\u5185\u76F4\u8FDE\uFF09\u4F1A\u6162\u5230\u51E0\u79D2\u751A\u81F3\u51E0\u5341\u79D2\u3002
  // \u4E0D\u5B9A\u65F6\u53CD\u9988\u7684\u8BDD\uFF0C\u7528\u6237\u4F1A\u770B\u5230\u300C\u8BF7\u70B9\u51FB\u4E0B\u65B9\u6309\u94AE\u300D\u800C\u4E0B\u65B9\u7A7A\u7A7A\u5982\u4E5F \u2014\u2014 \u4EE5\u4E3A\u9875\u9762\u574F\u4E86\u3002
  let settled = false;
  const slowTimer = setTimeout(function () {
    if (!settled) lbl.textContent = '\u767B\u5F55\u7EC4\u4EF6\u52A0\u8F7D\u8F83\u6162\uFF0C\u8BF7\u7A0D\u5019\u2026\uFF08telegram.org \u76F4\u8FDE\u53EF\u80FD\u5F88\u6162\uFF09';
  }, 5000);

  s.onload = function () {
    settled = true;
    clearTimeout(slowTimer);
    lbl.textContent = '\u8BF7\u70B9\u51FB\u4E0B\u65B9\u6309\u94AE\uFF0C\u6388\u6743\u672C\u7AD9\u9A8C\u8BC1\u4F60\u7684\u8D26\u53F7';
  };

  s.onerror = function () {
    settled = true;
    clearTimeout(slowTimer);
    lbl.textContent = '\u767B\u5F55\u7EC4\u4EF6\u52A0\u8F7D\u5931\u8D25\uFF1A\u65E0\u6CD5\u8BBF\u95EE telegram.org\u3002\u8BF7\u68C0\u67E5\u7F51\u7EDC\uFF08\u53EF\u80FD\u9700\u8981\u4EE3\u7406\uFF09\u540E\u5237\u65B0\u9875\u9762\u91CD\u8BD5\u3002';
  };

  s.setAttribute('data-telegram-login', BOT);
  s.setAttribute('data-size', 'large');
  s.setAttribute('data-radius', '12');
  // \u5FC5\u987B\u5199\u6210 onTgAuth(user)\uFF0C\u4E0D\u80FD\u53EA\u5199 onTgAuth\u3002
  // telegram-widget.js \u7528 __parseFunction \u628A\u5B83\u5305\u6210 (function(user){ ...\u4F60\u5199\u7684... }) \u518D eval\uFF1A
  // \u5199\u88F8\u540D\u5B57\u53EA\u4F1A\u6C42\u503C\u4E00\u4E2A\u5F15\u7528\u3001\u6C38\u8FDC\u4E0D\u4F1A\u88AB\u8C03\u7528\uFF08\u548C onload="onTsLoad" \u662F\u540C\u4E00\u7C7B\u5751\uFF09\u3002
  s.setAttribute('data-onauth', 'onTgAuth(user)');
  box.appendChild(s);
}

async function onTgAuth(user) {
  if (busy) return;
  busy = true;
  setMsg('\u6B63\u5728\u63D0\u4EA4\u2026', 'wait');

  try {
    const r = await fetch('/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ t: T, ts: tsToken, tg: user })
    });
    // \u54CD\u5E94\u4E0D\u662F JSON \u5C31\u8BF4\u660E\u8BF7\u6C42\u6839\u672C\u6CA1\u5230 Worker \u2014\u2014 \u5178\u578B\u60C5\u51B5\u662F\u88AB Cloudflare \u7684
    // \u6311\u6218\u9875\u62E6\u4E0B\u4E86\uFF08\u6362 IP / \u6362\u6D4F\u89C8\u5668\u6307\u7EB9\u4F1A\u8BA9\u5DF2\u901A\u8FC7\u7684\u76FE\u5931\u6548\uFF09\u3002\u8FD9\u65F6\u5FC5\u987B\u7ED9\u51FA
    // \u4E0E\u4E1A\u52A1\u5931\u8D25\u4E0D\u540C\u7684\u63D0\u793A\uFF0C\u5426\u5219\u7528\u6237\u53EA\u4F1A\u8BF4\u300C\u70B9\u4E86\u6CA1\u53CD\u5E94\u300D\uFF0C\u65E0\u4ECE\u6392\u67E5\u3002
    let d = {};
    let notJson = false;
    try {
      d = await r.json();
    } catch (e) {
      notJson = true;
    }

    if (d.ok) {
      setMsg('\u2705 \u9A8C\u8BC1\u6210\u529F\uFF0C\u8BF7\u56DE\u5230\u7FA4\u7EC4\u53D1\u8A00\u3002', 'ok');
      return;
    }
    if (notJson) {
      setMsg('\u274C \u8BF7\u6C42\u88AB\u5B89\u5168\u9A8C\u8BC1\u62E6\u4E0B\u4E86\uFF08\u6362\u4E86\u7F51\u7EDC\u6216\u6D4F\u89C8\u5668\u4F1A\u51FA\u73B0\u8FD9\u79CD\u60C5\u51B5\uFF09\u3002'
        + '\u8BF7\u5237\u65B0\u672C\u9875\u9762\u91CD\u8BD5\u3002', 'err');
    } else {
      // \u786C\u5931\u8D25\uFF1A\u4EFB\u4F55\u4E00\u6B65\u4E0D\u8FC7\u90FD\u4E0D\u653E\u884C
      setMsg('\u274C ' + (d.error || '\u9A8C\u8BC1\u5931\u8D25'), 'err');
    }
    busy = false;
    window.turnstile && window.turnstile.reset('#ts-widget');
    showStep('s1');
  } catch (e) {
    setMsg('\u274C \u7F51\u7EDC\u9519\u8BEF\uFF0C\u8BF7\u5237\u65B0\u9875\u9762\u91CD\u8BD5', 'err');
    busy = false;
  }
}
<\/script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer><\/script>
</body>
</html>`;
}
__name(html, "html");
async function handleVerify(env, request) {
  const rec = { ev: "verify" };
  const fail = /* @__PURE__ */ __name((step2, error, extra = {}, status = 400) => {
    console.log("verify", JSON.stringify({ ...rec, ok: false, step: step2, error, ...extra, status }));
    return json({ ok: false, error }, status);
  }, "fail");
  let body;
  try {
    body = await request.json();
  } catch {
    return fail("parse", "\u8BF7\u6C42\u683C\u5F0F\u65E0\u6548");
  }
  rec.has_ts = typeof body?.ts === "string" && body.ts.length > 0;
  rec.has_tg = Boolean(body?.tg && typeof body.tg === "object");
  const ip = request.headers.get("cf-connecting-ip");
  const tsOk = await verifyTurnstile(env, body?.ts, ip);
  if (!tsOk) return fail("turnstile", "\u4EBA\u673A\u9A8C\u8BC1\u672A\u901A\u8FC7\uFF0C\u8BF7\u5237\u65B0\u9875\u9762\u91CD\u8BD5");
  const login = await verifyTelegramLogin(env, body?.tg);
  if (!login.ok) return fail("telegram_login", login.reason);
  rec.login_id = login.id;
  const step = await verifyToken(env, body?.t);
  if (!step.ok) return fail("token", step.reason);
  const chatId = step.payload.c;
  const userId = step.payload.u;
  rec.chat_id = chatId;
  rec.user_id = userId;
  if (!allowedChats(env).has(String(chatId))) {
    return fail("whitelist", "\u94FE\u63A5\u4E0D\u5C5E\u4E8E\u53D7\u652F\u6301\u7684\u7FA4\u7EC4");
  }
  if (login.id !== userId) {
    return fail("identity", "\u767B\u5F55\u8D26\u53F7\u4E0E\u94FE\u63A5\u4E0D\u5339\u914D");
  }
  if (rateLimited(env, chatId, userId)) {
    return fail("rate_limit", "\u64CD\u4F5C\u8FC7\u4E8E\u9891\u7E41\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5", {}, 429);
  }
  const ok = await unmute(env, chatId, userId);
  if (!ok) return fail("unmute", "\u64CD\u4F5C\u5931\u8D25\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5\u6216\u8054\u7CFB\u7FA4\u7BA1\u7406\u5458", {}, 500);
  console.log("verify", JSON.stringify({ ...rec, ok: true, step: "done", status: 200 }));
  return json({ ok: true });
}
__name(handleVerify, "handleVerify");
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" }
  });
}
__name(json, "json");
var index_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/verify" && request.method === "POST") {
      try {
        return await handleVerify(env, request);
      } catch (e) {
        console.error("verify_failed", String(e?.message ?? e));
        return json({ ok: false, error: "\u670D\u52A1\u5668\u9519\u8BEF\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5" }, 500);
      }
    }
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      if (!env.TURNSTILE_SITE_KEY) return new Response("server misconfigured", { status: 500 });
      let group = {};
      try {
        const step = await verifyToken(env, url.searchParams.get("t"));
        if (step.ok) group = { title: step.payload.t, chatId: step.payload.c };
      } catch {
      }
      return new Response(html(env, group), {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer"
          // 不要设 Cross-Origin-Opener-Policy: same-origin
          // telegram-widget.js 依赖 popup 跨窗口通信，设了会静默失效
          // 如需 COOP，只能用 same-origin-allow-popups
        }
      });
    }
    return new Response("not found", { status: 404 });
  }
};
export {
  index_default as default
};
