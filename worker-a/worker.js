var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });
const enc = new TextEncoder();
const TTL = /* @__PURE__ */ __name((env) => {
  const n = Number(env.VERIFY_TTL_SECONDS || "900");
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 900;
}, "TTL");
const SKIP_BELOW = /* @__PURE__ */ __name((env) => {
  const raw = env.SKIP_USER_ID_BELOW;
  if (raw === void 0 || raw === null || String(raw).trim() === "") return Infinity;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : Infinity;
}, "SKIP_BELOW");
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
function isGroup(chat) {
  return chat?.type === "group" || chat?.type === "supergroup";
}
__name(isGroup, "isGroup");
function shouldLeaveChat(env, chat) {
  const type = chat?.type;
  if (type !== "group" && type !== "supergroup" && type !== "channel") return false;
  if (String(env.AUTO_LEAVE_UNSUPPORTED ?? "").toLowerCase() === "false") return false;
  const allowed = allowedChats(env);
  if (allowed.size === 0) {
    console.error("autoleave_skipped_empty_whitelist", chat.id);
    return false;
  }
  return !allowed.has(String(chat.id));
}
__name(shouldLeaveChat, "shouldLeaveChat");
async function leaveIfUnsupported(env, chat, source) {
  if (!shouldLeaveChat(env, chat)) return false;
  console.log("autoleave", source, chat.id, chat.type, chat.title ?? "");
  const r = await tg(env, "leaveChat", { chat_id: chat.id });
  if (r?.ok !== true) console.error("autoleave_failed", chat.id);
  return r?.ok === true;
}
__name(leaveIfUnsupported, "leaveIfUnsupported");
function b64uEncode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
__name(b64uEncode, "b64uEncode");
function b64uDecodeToBytes(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - s.length % 4);
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
__name(b64uDecodeToBytes, "b64uDecodeToBytes");
async function importPrivateKey(env) {
  const der = b64uDecodeToBytes(env.SIGN_PRIVATE_KEY_B64);
  return crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
}
__name(importPrivateKey, "importPrivateKey");
const GROUP_TITLE_MAX = 64;
function sanitizeGroupTitle(raw) {
  if (typeof raw !== "string") return void 0;
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "").replace(/\s+/g, " ").trim();
  if (!cleaned) return void 0;
  return cleaned.slice(0, GROUP_TITLE_MAX);
}
__name(sanitizeGroupTitle, "sanitizeGroupTitle");
function randomNonce() {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return b64uEncode(b);
}
__name(randomNonce, "randomNonce");
async function signPayload(env, p) {
  const key = await importPrivateKey(env);
  const body = b64uEncode(enc.encode(JSON.stringify(p)));
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      enc.encode(body)
    )
  );
  return `${body}.${b64uEncode(sig)}`;
}
__name(signPayload, "signPayload");
async function issueLink(env, chatId, userId, groupTitle) {
  const now = Math.floor(Date.now() / 1e3);
  const title = sanitizeGroupTitle(groupTitle);
  const payload = {
    c: chatId,
    u: userId,
    iat: now,
    exp: now + TTL(env),
    n: randomNonce(),
    // 仅在有值时带上，避免无谓地拉长链接
    ...title ? { t: title } : {}
  };
  const token = await signPayload(env, payload);
  const base = env.WORKER_B_URL.replace(/\/+$/, "");
  return `${base}/?t=${token}`;
}
__name(issueLink, "issueLink");
async function tg(env, method, payload) {
  const res = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await res.json().catch(() => null);
  if (!data || data.ok !== true) {
    console.error("telegram_api_failed", method, JSON.stringify(data?.description ?? data));
  }
  return data;
}
__name(tg, "tg");
function fullMute() {
  return {
    can_send_messages: false,
    can_send_media_messages: false,
    can_send_polls: false,
    can_send_other_messages: false,
    can_add_web_page_previews: false,
    can_change_info: false,
    can_invite_users: false,
    can_pin_messages: false,
    can_manage_topics: false
  };
}
__name(fullMute, "fullMute");
async function mute(env, chatId, userId) {
  await tg(env, "restrictChatMember", {
    chat_id: chatId,
    user_id: userId,
    permissions: fullMute(),
    until_date: 0
  });
}
__name(mute, "mute");
function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
__name(escapeHtml, "escapeHtml");
function displayName(user) {
  const full = `${user?.first_name ?? ""} ${user?.last_name ?? ""}`.trim();
  return full || user?.username || "\u65B0\u6210\u5458";
}
__name(displayName, "displayName");
async function sendEphemeral(env, chatId, userId, text, url) {
  return tg(env, "sendMessage", {
    chat_id: chatId,
    text,
    parse_mode: "HTML",
    disable_web_page_preview: true,
    ephemeral_message_parameters: { receiver_user_id: userId },
    reply_markup: {
      inline_keyboard: [[{ text: "\u5B8C\u6210\u4EBA\u673A\u9A8C\u8BC1", url }]]
    }
  });
}
__name(sendEphemeral, "sendEphemeral");
async function admitMembers(env, chat, members) {
  if (!isGroup(chat)) return;
  if (members.length === 0) return;
  if (!allowedChats(env).has(String(chat.id))) return;
  const groupTitle = chat.title;
  const skipBelow = SKIP_BELOW(env);
  for (const member of members) {
    if (member.is_bot) continue;
    if (typeof member.id === "number" && member.id < skipBelow) continue;
    await mute(env, chat.id, member.id);
    const url = await issueLink(env, chat.id, member.id, groupTitle);
    const minutes = Math.round(TTL(env) / 60);
    await sendEphemeral(
      env,
      chat.id,
      member.id,
      `\u{1F44B} \u6B22\u8FCE <b>${escapeHtml(displayName(member))}</b>\uFF01

\u5B8C\u6210\u4EBA\u673A\u9A8C\u8BC1\u540E\u5373\u53EF\u53D1\u8A00\uFF08<b>${minutes} \u5206\u949F</b>\u5185\u6709\u6548\uFF09\uFF1A`,
      url
    );
  }
}
__name(admitMembers, "admitMembers");
async function handleNewMembers(env, msg) {
  await admitMembers(env, msg.chat, msg.new_chat_members ?? []);
}
__name(handleNewMembers, "handleNewMembers");
function isInChat(cm) {
  if (!cm) return false;
  const s = cm.status;
  if (s === "creator" || s === "administrator" || s === "member") return true;
  if (s === "restricted") return cm.is_member !== false;
  return false;
}
__name(isInChat, "isInChat");
async function handleChatMember(env, cm) {
  const chat = cm?.chat;
  const newMem = cm?.new_chat_member;
  const oldMem = cm?.old_chat_member;
  if (!chat || !newMem?.user) return;
  const wasOut = !isInChat(oldMem);
  const isIn = isInChat(newMem);
  if (!(wasOut && isIn)) return;
  await admitMembers(env, chat, [newMem.user]);
}
__name(handleChatMember, "handleChatMember");
async function handleCallbackQuery(env, cq) {
  await tg(env, "answerCallbackQuery", {
    callback_query_id: cq.id,
    text: "\u94FE\u63A5\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u5728\u7FA4\u5185\u8054\u7CFB\u7BA1\u7406\u5458\u3002",
    show_alert: false
  });
}
__name(handleCallbackQuery, "handleCallbackQuery");
function chatOfUpdate(update) {
  return update?.message?.chat ?? update?.edited_message?.chat ?? update?.channel_post?.chat ?? update?.my_chat_member?.chat ?? update?.chat_member?.chat ?? update?.chat_join_request?.chat ?? update?.callback_query?.message?.chat ?? null;
}
__name(chatOfUpdate, "chatOfUpdate");
async function handleWebhook(env, update) {
  let inChat = true;
  if (update.my_chat_member) {
    const st = update.my_chat_member?.new_chat_member?.status;
    inChat = st === "member" || st === "administrator" || st === "restricted";
  }
  const chat = chatOfUpdate(update);
  if (inChat && chat) {
    const source = update.my_chat_member ? "my_chat_member" : "any_update";
    if (await leaveIfUnsupported(env, chat, source)) return;
  }
  if (update.chat_join_request) return;
  if (update.my_chat_member) return;
  if (update.callback_query) {
    await handleCallbackQuery(env, update.callback_query);
    return;
  }
  if (update.chat_member) {
    await handleChatMember(env, update.chat_member);
    return;
  }
  if (update.message?.new_chat_members) {
    if (update.message.chat?.type !== "supergroup") {
      await handleNewMembers(env, update.message);
    }
    return;
  }
}
__name(handleWebhook, "handleWebhook");
async function setHook(env, requestUrl) {
  const origin = new URL(requestUrl).origin;
  const target = `${origin}/webhook`;
  const res = await fetch(
    `https://api.telegram.org/bot${env.BOT_TOKEN}/setWebhook`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        url: target,
        secret_token: env.TG_WEBHOOK_SECRET,
        allowed_updates: [
          "chat_member",
          // 超群的成员状态变化 —— 入群检测的主路径。
          // 群开启「隐藏成员列表」后 new_chat_members 会被 Telegram
          // 抑制，只有 chat_member 照常推送。
          "message",
          // 基础群的 new_chat_members + 自动退群的「我还在群里」信号
          "my_chat_member",
          // bot 自己被拉进群 / 提权 / 被踢 —— 自动退群靠它
          "callback_query"
          // 群里残留的 v1 按钮，只做应答
        ]
      })
    }
  );
  const data = await res.json().catch(() => null);
  if (!data || data.ok !== true) {
    return json({ ok: false, error: data?.description ?? "setWebhook \u5931\u8D25" }, 502);
  }
  const info = await fetch(
    `https://api.telegram.org/bot${env.BOT_TOKEN}/getWebhookInfo`
  ).then((r) => r.json()).catch(() => null);
  return json({
    ok: true,
    set_url: target,
    pending_update_count: info?.result?.pending_update_count ?? null,
    last_error_message: info?.result?.last_error_message ?? null
  });
}
__name(setHook, "setHook");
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
    if (url.pathname === "/sethook") {
      if (request.method !== "POST" && request.method !== "GET") {
        return json({ ok: false, error: "method not allowed" }, 405);
      }
      if (!env.TG_WEBHOOK_SECRET) {
        return json({ ok: false, error: "TG_WEBHOOK_SECRET \u672A\u914D\u7F6E" }, 500);
      }
      try {
        return await setHook(env, request.url);
      } catch (e) {
        return json({ ok: false, error: String(e?.message ?? e) }, 500);
      }
    }
    if (request.method !== "POST" || url.pathname !== "/webhook") {
      return new Response("not found", { status: 404 });
    }
    if (!env.TG_WEBHOOK_SECRET) {
      return new Response("server misconfigured", { status: 500 });
    }
    const headerSecret = request.headers.get("x-telegram-bot-api-secret-token");
    const querySecret = url.searchParams.get("secret");
    if (headerSecret !== env.TG_WEBHOOK_SECRET && querySecret !== env.TG_WEBHOOK_SECRET) {
      return new Response("forbidden", { status: 403 });
    }
    let update;
    try {
      update = await request.json();
    } catch {
      return new Response("bad request", { status: 400 });
    }
    try {
      await handleWebhook(env, update);
    } catch (e) {
      console.error("handle_update_failed", String(e?.message ?? e));
    }
    return new Response("ok");
  }
};
export {
  index_default as default
};
