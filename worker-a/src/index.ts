/**
 * Worker A — 信任根（签发侧）
 *
 * 职责：
 *   1. 接收 Telegram webhook，校验 secret_token
 *   2. 新成员进群 -> 禁言
 *   3. 签发链接 (ECDSA P-256) -> 发 ephemeral message（只有该成员可见）
 *   4. 处理 callback_query
 *
 * 与 Worker B 共用同一个 bot（合并 bot 的结果），因此持有同一个 BOT_TOKEN。
 * 但 webhook 只能指向其中一个 —— 必须是 Worker A。
 *
 * secrets: BOT_TOKEN, TG_WEBHOOK_SECRET, SIGN_PRIVATE_KEY_B64
 * vars:    WORKER_B_URL, ALLOWED_CHAT_IDS, VERIFY_TTL_SECONDS
 */

export interface Env {
  BOT_TOKEN: string;
  TG_WEBHOOK_SECRET: string;
  SIGN_PRIVATE_KEY_B64: string;
  WORKER_B_URL: string;
  ALLOWED_CHAT_IDS: string;
  VERIFY_TTL_SECONDS: string;
  /** 设成 "false" 可关闭「非白名单群自动退群」。不设 = 开启 */
  AUTO_LEAVE_UNSUPPORTED: string;
  /**
   * 老账号豁免：user id 小于此值的新成员跳过处理（不禁言、不发验证消息）。
   * Telegram 的 user id 按注册顺序递增、不可自选，所以「id 小」=「注册早」。
   * 判定是严格的「<」：恰好等于该值的账号仍会被处理。
   * 没有默认值：未设置 / 0 / 非法值 → 功能不生效（所有新成员都处理）。
   */
  SKIP_USER_ID_BELOW: string;
}

const enc = new TextEncoder();

const TTL = (env: Env): number => {
  const n = Number(env.VERIFY_TTL_SECONDS || "900");
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 900;
};

/**
 * 老账号豁免阈值。
 * 返回 0 表示功能关闭：下面 `id < skipBelow` 判断恒假 → 无人被跳过 → 所有新成员都处理。
 *
 * 不能返回 Infinity！`member.id < Infinity` 恒真 → 把所有人都 continue 掉，
 * 入群流程（禁言 + 发验证链接）整体失效。这就是「设 0 / 设为空 → 不触发验证」的根因。
 */
const SKIP_BELOW = (env: Env): number => {
  const raw = env.SKIP_USER_ID_BELOW;
  if (raw === undefined || raw === null || String(raw).trim() === "") return 0;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
};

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

function isGroup(chat: any): boolean {
  return chat?.type === "group" || chat?.type === "supergroup";
}


/**
 * 判断 bot 是否应该退出这个群。
 *
 * 三道闸，任何一道不放行都返回 false（= 不退出）。
 * 这个功能的失败方向必须永远是「留在群里什么都不做」——
 * 退出去容易，把 bot 重新加回来难。
 */
function shouldLeaveChat(env: Env, chat: any): boolean {
  // 闸 1：只处理群 / 超级群 / 频道。
  // 私聊同样会收到 my_chat_member（用户拉黑或解除拉黑时），
  // 对私聊调 leaveChat 是错的，channel DM 更是明确不支持退出。
  const type = chat?.type;
  if (type !== "group" && type !== "supergroup" && type !== "channel") return false;

  // 闸 2：总开关。默认开启，显式设成 "false" 才关闭。
  if (String(env.AUTO_LEAVE_UNSUPPORTED ?? "").toLowerCase() === "false") return false;

  // 闸 3：白名单解析为空集时绝不退出。
  // 配置写坏（多行 TOML 掉个引号之类）会让解析结果变成空集，
  // 那时「不在白名单就退出」就等价于「退出所有群」——包括生产群。
  const allowed = allowedChats(env);
  if (allowed.size === 0) {
    console.error("autoleave_skipped_empty_whitelist", chat.id);
    return false;
  }

  return !allowed.has(String(chat.id));
}

/** 不在白名单就退出。返回是否真的退掉了。 */
async function leaveIfUnsupported(env: Env, chat: any, source: string): Promise<boolean> {
  if (!shouldLeaveChat(env, chat)) return false;
  console.log("autoleave", source, chat.id, chat.type, chat.title ?? "");
  const r = await tg(env, "leaveChat", { chat_id: chat.id });
  if (r?.ok !== true) console.error("autoleave_failed", chat.id);
  return r?.ok === true;
}

/* ------------------------------------------------------------------ *
 * base64url
 * ------------------------------------------------------------------ */

function b64uEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecodeToBytes(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* ------------------------------------------------------------------ *
 * 签名 —— 只在这条路径上用私钥
 * ------------------------------------------------------------------ */

interface Payload {
  /** chat id —— 链接里必须带它，Worker B 据此决定在哪个群解禁 */
  c: number;
  /** user id */
  u: number;
  /**
   * 群名（多群场景下让用户确认"这条链接是哪个群的"）。
   * 已做净化：去控制字符、截断到 GROUP_TITLE_MAX。可选，缺省时页面回退显示群 ID 后四位。
   */
  t?: string;
  /** issued at (unix seconds) */
  iat: number;
  /** expires at (unix seconds) */
  exp: number;
  /** random nonce, makes each link unique */
  n: string;
}

async function importPrivateKey(env: Env): Promise<CryptoKey> {
  const der = b64uDecodeToBytes(env.SIGN_PRIVATE_KEY_B64);
  return crypto.subtle.importKey(
    "pkcs8",
    der as unknown as BufferSource,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

/** 群名长度上限 —— 太长会撑大链接，且页面显示也不需要 */
const GROUP_TITLE_MAX = 64;

/**
 * 净化群名。
 * 群名可由群管理员设置，属于不可信输入；这里做两层处理：
 *   1. 去掉控制字符与双向文本控制符（防日志/终端注入）
 *   2. 截断到 GROUP_TITLE_MAX
 * 注意：这里不做 HTML 转义 —— 转义属于渲染层（Worker B 的页面）的职责，
 * 在签名前转义会让 payload 里存的是转义后的文本，语义不对。
 */
function sanitizeGroupTitle(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const cleaned = raw
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, GROUP_TITLE_MAX);
}

function randomNonce(): string {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return b64uEncode(b);
}

/** 私钥只在这里被用到 —— 不要把 sign 挪到页面渲染的代码路径上 */
async function signPayload(env: Env, p: Payload): Promise<string> {
  const key = await importPrivateKey(env);
  const body = b64uEncode(enc.encode(JSON.stringify(p)));
  // 签 bytes，Worker B 验同一段 bytes，两边必须严格一致
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      enc.encode(body) as unknown as BufferSource,
    ),
  );
  return `${body}.${b64uEncode(sig)}`;
}

async function issueLink(
  env: Env,
  chatId: number,
  userId: number,
  groupTitle?: string,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const title = sanitizeGroupTitle(groupTitle);
  const payload: Payload = {
    c: chatId,
    u: userId,
    iat: now,
    exp: now + TTL(env),
    n: randomNonce(),
    // 仅在有值时带上，避免无谓地拉长链接
    ...(title ? { t: title } : {}),
  };
  const token = await signPayload(env, payload);
  const base = env.WORKER_B_URL.replace(/\/+$/, "");
  return `${base}/?t=${token}`;
}

/* ------------------------------------------------------------------ *
 * Telegram Bot API
 * ------------------------------------------------------------------ */

async function tg(env: Env, method: string, payload: Record<string, unknown>) {
  const res = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data: any = await res.json().catch(() => null);
  if (!data || data.ok !== true) {
    // 不打印 token，不打印 update 全文
    console.error("telegram_api_failed", method, JSON.stringify(data?.description ?? data));
  }
  return data;
}

function fullMute(): Record<string, boolean> {
  return {
    can_send_messages: false,
    can_send_media_messages: false,
    can_send_polls: false,
    can_send_other_messages: false,
    can_add_web_page_previews: false,
    can_change_info: false,
    can_invite_users: false,
    can_pin_messages: false,
    can_manage_topics: false,
  };
}

async function mute(env: Env, chatId: number, userId: number) {
  await tg(env, "restrictChatMember", {
    chat_id: chatId,
    user_id: userId,
    permissions: fullMute(),
    until_date: 0,
  });
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function displayName(user: any): string {
  const full = `${user?.first_name ?? ""} ${user?.last_name ?? ""}`.trim();
  return full || user?.username || "新成员";
}

/**
 * 发 ephemeral message —— 只有 receiver_user_id 指定的人 + bot 能看见。
 * 不进聊天记录，其他群成员和其他 bot 都看不到。
 *
 * Bot API 10.2 起 receiver_user_id / callback_query_id 是顶层参数；
 * 10.3 改为 ephemeral_message_parameters 对象。这里用 10.3 的写法。
 *
 * 走 admin 路径（bot 是群管理员），不需要 callback_query_id。
 */
async function sendEphemeral(
  env: Env,
  chatId: number,
  userId: number,
  text: string,
  url: string,
) {
  return tg(env, "sendMessage", {
    chat_id: chatId,
    text,
    parse_mode: "HTML",
    disable_web_page_preview: true,
    ephemeral_message_parameters: { receiver_user_id: userId },
    reply_markup: {
      inline_keyboard: [[{ text: "完成人机验证", url }]],
    },
  });
}

/* ------------------------------------------------------------------ *
 * update 处理
 * ------------------------------------------------------------------ */

/**
 * 入群处理：禁言 + 投递一次性验证链接。
 * 由两个入口共用 —— chat_member（超群，主路径）与 new_chat_members（基础群）。
 */
async function admitMembers(env: Env, chat: any, members: any[]) {
  if (!isGroup(chat)) return;
  if (members.length === 0) return;

  if (!allowedChats(env).has(String(chat.id))) return;

  // 多群场景：群名会进签名 payload，供验证页向用户确认"这是哪个群"
  const groupTitle: string | undefined = chat.title;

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
      `👋 欢迎 <b>${escapeHtml(displayName(member))}</b>！\n\n` +
        `完成人机验证后即可发言（<b>${minutes} 分钟</b>内有效）：`,
      url,
    );
  }
}

/** 基础群没有 chat_member 事件，只能靠这条 service message */
async function handleNewMembers(env: Env, msg: any) {
  await admitMembers(env, msg.chat, msg.new_chat_members ?? []);
}

/**
 * 判断一个 ChatMember 对象是否「此刻在群里」。
 *
 * 不能只看 status —— `restricted` 是二义的：
 *   - 在群里但被限制（is_member: true）
 *   - 已退群、只留着一张限制记录（is_member: false）
 *
 * 生产群的实测数据（同一个用户退群后重新加入）：
 *   退群:  restricted (is_member: true)  → restricted (is_member: false)
 *   入群:  restricted (is_member: false) → restricted (is_member: true)
 * 两次跃迁的 status 完全相同，唯一的区分字段就是 is_member。
 * 早先只比 status（要求旧态是 left/kicked），导致入群事件被全部丢掉。
 */
function isInChat(cm: any): boolean {
  if (!cm) return false;
  const s = cm.status;
  if (s === "creator" || s === "administrator" || s === "member") return true;
  // 只有明确的 is_member === false 才算「不在群里」。
  // 字段缺失时按「在群」处理：Telegram 对 restricted 一定会带 is_member，
  // 缺失只可能出现在别处构造的数据里，此时判为在群更保守。
  if (s === "restricted") return cm.is_member !== false;
  return false; // left / kicked
}

/**
 * chat_member —— 超群里的成员状态变化。
 *
 * 为什么必须用它而不是 new_chat_members：
 *   群一旦开启「隐藏成员列表」(has_hidden_members)，Telegram 就不再推送
 *   new_chat_members 这条 service message，但 chat_member 照常推送。
 *   生产群正好开着这个开关，所以早先完全收不到任何入群信号。
 *
 * 只处理「群外 → 群内」这一种跃迁（用 isInChat 判定）。
 * 这样 worker 自己禁言产生的 member → restricted 不会被误判成入群
 * （两者都在群里，跃迁不成立），否则会死循环刷屏。
 */
async function handleChatMember(env: Env, cm: any) {
  const chat = cm?.chat;
  const newMem = cm?.new_chat_member;
  const oldMem = cm?.old_chat_member;
  if (!chat || !newMem?.user) return;

  const wasOut = !isInChat(oldMem);
  const isIn = isInChat(newMem);
  if (!(wasOut && isIn)) return;

  await admitMembers(env, chat, [newMem.user]);
}

async function handleCallbackQuery(env: Env, cq: any) {
  // 群里可能残留 v1 时期的 /verify 按钮，这里只做安全应答
  await tg(env, "answerCallbackQuery", {
    callback_query_id: cq.id,
    text: "链接已过期，请在群内联系管理员。",
    show_alert: false,
  });
}

/** 从任意类型的 update 里取出它所属的 chat（字段位置各不相同） */
function chatOfUpdate(update: any): any | null {
  return (
    update?.message?.chat ??
    update?.edited_message?.chat ??
    update?.channel_post?.chat ??
    update?.my_chat_member?.chat ??
    update?.chat_member?.chat ??
    update?.chat_join_request?.chat ??
    update?.callback_query?.message?.chat ??
    null
  );
}

/* ------------------------------------------------------------------ *
 * 私聊 /start 深链、群欢迎消息 —— 已按要求移除。
 *
 * 曾经的实现：bot 进群时发一条欢迎消息，内含 https://t.me/<bot>?start=g<chatId>，
 * 用户私聊 /start 后由 worker 回一条签名验证链接，作为 ephemeral 投递失败的兜底。
 * 现在只保留 ephemeral 通道。
 * ------------------------------------------------------------------ */


async function handleWebhook(env: Env, update: any) {
  // 第一步永远是：bot 此刻到底还在不在这个群里？
  //
  //   my_chat_member 带着权威的成员状态，说 left/kicked 就是已经出来了。
  //   其它类型的 update 只能反过来推：这个群还在给我推东西，说明我在里面。
  //
  // 光靠 my_chat_member 不够 —— 它只在成员状态**变化**时推送。如果 bot 是在
  // 本 worker 部署之前就被拉进某个群的，那个事件永远不会补发，bot 会一直待着。
  // 拿「这个群里来的任何一条更新」当信号，才能把这种历史遗留情况也扫掉。
  //
  // 反过来，status=left/kicked 时必须跳过，否则会出现「已经退群了还在
  // 尝试退群」的无效调用。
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

  // join request：bot 不批准也不发链接。真正的机器人拦截靠审批式入群。
  if (update.chat_join_request) return;

  // bot 自己的成员状态变化：退出判断已经在上面做过了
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
    // 超群走上面的 chat_member，这里处理会重复（禁言幂等，但会多发一条验证链接）
    // 基础群没有 chat_member 事件，只能靠这条 service message。
    if (update.message.chat?.type !== "supergroup") {
      await handleNewMembers(env, update.message);
    }
    return;
  }

  // 其余 update 一律忽略（不提供 /verify 兜底命令）
}

/* ------------------------------------------------------------------ *
 * /sethook —— 自助注册 webhook
 *
 * secret_token 存在 Worker 的 secret 里，本端点读它去调 setWebhook，
 * 因此 secret 不出现在任何 URL 或页面上。
 *
 * 裸端点，不设鉴权 —— 这是有意的：
 *   目标 URL 由 `new URL(request.url).origin` 推导，不接受任何用户输入，
 *   所以调用者无法把它指向别处。它只能把 webhook 重设成它本来的地址。
 * 唯一的实际影响是「反复重置 pending 队列」，Telegram 自己会对高频调用限流。
 *
 * 若将来要改成可指定任意目标 URL（比如指向另一个 worker），
 * 那时必须重新加鉴权 —— 那才是真正能被利用的形态。
 * ------------------------------------------------------------------ */

async function setHook(env: Env, requestUrl: string): Promise<Response> {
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
          "chat_member",      // 超群的成员状态变化 —— 入群检测的主路径。
                              // 群开启「隐藏成员列表」后 new_chat_members 会被 Telegram
                              // 抑制，只有 chat_member 照常推送。
          "message",          // 基础群的 new_chat_members + 自动退群的「我还在群里」信号
          "my_chat_member",   // bot 自己被拉进群 / 提权 / 被踢 —— 自动退群靠它
          "callback_query",   // 群里残留的 v1 按钮，只做应答
        ],
      }),
    },
  );
  const data: any = await res.json().catch(() => null);
  if (!data || data.ok !== true) {
    return json({ ok: false, error: data?.description ?? "setWebhook 失败" }, 502);
  }

  // 顺带把当前状态读回来，便于确认
  const info: any = await fetch(
    `https://api.telegram.org/bot${env.BOT_TOKEN}/getWebhookInfo`,
  )
    .then((r) => r.json())
    .catch(() => null);

  return json({
    ok: true,
    set_url: target,
    pending_update_count: info?.result?.pending_update_count ?? null,
    last_error_message: info?.result?.last_error_message ?? null,
  });
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

/* ------------------------------------------------------------------ *
 * fetch 入口
 * ------------------------------------------------------------------ */

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // ---- /sethook（裸端点，理由见上方注释）----
    if (url.pathname === "/sethook") {
      if (request.method !== "POST" && request.method !== "GET") {
        return json({ ok: false, error: "method not allowed" }, 405);
      }
      if (!env.TG_WEBHOOK_SECRET) {
        return json({ ok: false, error: "TG_WEBHOOK_SECRET 未配置" }, 500);
      }
      try {
        return await setHook(env, request.url);
      } catch (e: any) {
        return json({ ok: false, error: String(e?.message ?? e) }, 500);
      }
    }

    // ---- /webhook ----
    if (request.method !== "POST" || url.pathname !== "/webhook") {
      return new Response("not found", { status: 404 });
    }

    if (!env.TG_WEBHOOK_SECRET) {
      return new Response("server misconfigured", { status: 500 });
    }

    // 唯一能证明 update 来自 Telegram 的东西。Worker B 没有这个校验，
    // 两边共享进程/密钥不代表共享信任级别。
    const headerSecret = request.headers.get("x-telegram-bot-api-secret-token");
    const querySecret = url.searchParams.get("secret");
    if (headerSecret !== env.TG_WEBHOOK_SECRET && querySecret !== env.TG_WEBHOOK_SECRET) {
      return new Response("forbidden", { status: 403 });
    }

    let update: any;
    try {
      update = await request.json();
    } catch {
      return new Response("bad request", { status: 400 });
    }

    try {
      await handleWebhook(env, update);
    } catch (e: any) {
      // 必须始终返回 200，否则 Telegram 会重投
      console.error("handle_update_failed", String(e?.message ?? e));
    }
    return new Response("ok");
  },
};