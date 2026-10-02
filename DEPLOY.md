# v3 部署指南

> 面向**从零开始**的部署者：假设你有一个 Cloudflare 账号、一个 Telegram 群，其他什么都没有。
>
> 效果：新成员进群被自动禁言 → **只有他自己**看到一条验证入口 → 通过「人机验证 + Telegram 登录 + 签名校验」后自动解禁。全程两个 Worker **无状态**，不写 KV、不写 D1。


---

## 0. 它怎么工作（速览）

整个系统包含 2 个 Worker、1 个 bot。

```
① 新成员进群
     Telegram 推送 chat_member 更新（群外→群内）→ Worker A 的 webhook

② Worker A（本指南用名字 banner）
     · restrictChatMember  禁言新成员
     · ECDSA 签名 {c:群id, u:用户id, t:群名(可选), iat, exp, n:nonce} → 链接 https://worker-B/?t=xxx
     · 发 ephemeral message（只有该成员可见）+ url 按钮

③ 用户点按钮 → 打开 Worker B 的页面（页面显示"你正在验证的是：<群名>"）

④ Worker B（本指南用名字 forgiver）按固定顺序：
     1. Turnstile 人机验证（服务端校验）
     2. Telegram 登录校验（HMAC + auth_date 新鲜度）
     3. 验签链接 + exp 有效期 + 群白名单
     4. 登录账号 == 签名内的 userid
     5. 限流
     6. restrictChatMember 解除禁言

⑤ 用户回到群里，可以发言
```

---

## 1. 前置准备

| 需要什么 | 说明 |
|---|---|
| Cloudflare 账号 | 免费版即可 |
| Node.js ≥ 22 | `npx wrangler` 需要；≥22 可用原生 TS 执行 |
| 一个 Telegram bot | @BotFather `/newbot` 创建，拿到 token |
| 一个 Telegram 群 | **必须是超级群**（supergroup），否则拿不到 `chat_member` update |
| bot 是群管理员 | 且必须有 **`can_restrict_members`**（禁言+解禁都要它） |

推荐安装 Cloudflare CLI cf工具 方便agent操作cloudflare账户  
https://developers.cloudflare.com/cf/

> ⚠️ 用普通群（group）不行，必须是超级群。老群可以在群设置里升级。

---

## 2. 生成密钥与秘密

在项目目录下执行：

```bash
# --- ECDSA P-256 签名密钥对（Worker A 签，Worker B 验）---
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out priv.pem
openssl pkcs8 -topk8 -nocrypt -in priv.pem -outform DER -out priv.der
openssl pkey -in priv.pem -pubout -out pub.pem
openssl pkey -pubin -in pub.pem -outform DER -out pub.der

# 转成 base64url
node -e "console.log(require('fs').readFileSync('priv.der').toString('base64url'))"  # → SIGN_PRIVATE_KEY_B64（A 的 secret）
node -e "console.log(require('fs').readFileSync('pub.der').toString('base64url'))"   # → SIGN_PUBLIC_KEY_B64（只有 B 需要）

# --- webhook 鉴权 secret ---
openssl rand -hex 32   # → TG_WEBHOOK_SECRET（A 的 secret）
```

**把 `priv.pem` / `priv.der` 保管好，权限设 600，永远不要提交进 git。** 拿到私钥的人可以给任意人签发解禁链接。

> 注意 `priv.pem` 和 `priv.der` 是同一把钥匙的两种编码。要用的是 **DER 那个的 base64url**，不是 PEM。

---

## 3. 创建 Turnstile widget

Cloudflare Dashboard → **Turnstile** → **Add widget**：

- **Widget name**：随便，如 `tg-antispam-forgiver`
- **Hostnames**：填 **Worker B 的域名**（如 `forgiver.<你的子域>.workers.dev`）
- **Widget Mode**：`Managed`

创建后拿到两个值：

| 值 | 放哪 |
|---|---|
| **Site key**（`0x4AAA...`，公开） | Worker B 的 `vars.TURNSTILE_SITE_KEY` |
| **Secret key**（保密） | Worker B 的 secret `TURNSTILE_SECRET` |

> ⚠️ **Hostnames 必须填 Worker B 的域名，不是 Worker A 的。** 人机验证组件是由 B 的页面加载的。填错组件不会渲染。

---

## 4. 改配置

### `worker-a/wrangler.toml`

```toml
name = "banner"              # 改成你的名字（别和已有的重名）
main = "src/index.ts"
compatibility_date = "2025-01-01"
workers_dev = true

[vars]
WORKER_B_URL = "https://forgiver.<你的子域>.workers.dev"
# 群白名单：逗号 / 空格 / 换行分隔均可，也支持 # 注释行
ALLOWED_CHAT_IDS = """
# 主群
-100xxxxxxxxxx
"""
# 再加一个群就往里加一行：
# ALLOWED_CHAT_IDS = """
# -100xxxxxxxxxx
# -100yyyyyyyyyy
# """
VERIFY_TTL_SECONDS = "900"            # 链接有效期，默认 15 分钟
```

### `worker-b/wrangler.toml`

```toml
name = "forgiver"            # 改成你的名字（别和已有的重名）
main = "src/index.ts"
compatibility_date = "2025-01-01"
workers_dev = true

[vars]
TURNSTILE_SITE_KEY = "<第 3 步的 site key>"
SIGN_PUBLIC_KEY_B64 = "<第 2 步生成的公钥>"
# 与 Worker A 完全一致（集合相同即可，顺序和分隔方式可以不同）
ALLOWED_CHAT_IDS = """
-100xxxxxxxxxx
"""
BOT_USERNAME = "你的bot用户名"        # 与 Worker A 完全一致
LOGIN_MAX_AGE_SECONDS = "600"         # 登录数据新鲜度，默认 10 分钟
RATE_LIMIT_WINDOW_SECONDS = "60"
RATE_LIMIT_MAX = "3"
```

> **`ALLOWED_CHAT_IDS` 两边必须包含同一批群**（集合相同即可，顺序和分隔方式不限）。两边不一致会出现「A 禁言了但 B 拒绝解禁」。
>
> 其余两项**只在 Worker B 需要**，不要照抄到 A：
> - `SIGN_PUBLIC_KEY_B64` —— A 只签名、不验签，公钥对它没有意义
> - `BOT_USERNAME` —— 由 B 渲染登录组件时用，必须等于**实际发消息的那个 bot**

---

## 5. 设置 secrets

```bash
cd worker-a
npx wrangler secret put BOT_TOKEN              # @BotFather 给的 token
npx wrangler secret put TG_WEBHOOK_SECRET      # 第 2 步生成的
npx wrangler secret put SIGN_PRIVATE_KEY_B64   # 第 2 步生成的私钥

cd ../worker-b
npx wrangler secret put BOT_TOKEN              # 同一个 bot 的同一个 token
npx wrangler secret put TURNSTILE_SECRET       # 第 3 步的 secret key
```

> 🔴 **最容易漏的一步：`worker-b` 也必须设 `BOT_TOKEN`。**
>
> 漏了不会报「配置缺失」，而是报**「Telegram 登录数据签名无效」** —— 因为代码里 `env.BOT_TOKEN` 是 `undefined`，编码成空串后得到 `SHA256("")` 这个**合法但错误**的密钥，签名必然不匹配。排查起来极具误导性。
>
> 部署完请核对：
> ```bash
> npx wrangler secret list        # 两个 worker 都应看到 BOT_TOKEN
> ```

---

## 6. 部署

```bash
cd worker-a && npx wrangler deploy
cd ../worker-b && npx wrangler deploy
```

记下两个 URL，形如 `https://banner.<你的子域>.workers.dev`。

---

## 7. 设置 webhook

Worker A 自带 `/sethook` 端点，它会读自己的 secret 去调 Telegram，**不需要你把 secret 拼进 URL**：

```bash
curl -X POST https://banner.<你的子域>.workers.dev/sethook
```

成功返回：

```json
{"ok":true,"set_url":"https://banner.<你的子域>.workers.dev/webhook",
 "pending_update_count":0,"last_error_message":null}
```

> ⚠️ **只对 Worker A 设置。** 如果给 Worker B 也调一次 `setWebhook`，会把 webhook 覆盖到 B —— 而 B 不处理进群事件，于是**禁言功能静默失效**（新成员进来不会被禁言，也没有任何报错）。
>
> `/sethook` 是裸端点（无鉴权）。它是安全的，因为目标 URL 是从请求自身的 origin 推导的，不接受任何用户输入 —— 伪造 `Host` / `X-Forwarded-Host` / 查询参数都改不动它。唯一的副作用是有人可以反复触发 `setWebhook` 重置 pending 队列，而 Telegram 自身对此有限流。

---

## 8. BotFather 设置

### 8.1 注册 Login Widget 域名

这是**唯一必须手动在 Telegram 客户端里做**的一步，API 做不了。

1. Telegram 里打开 **@BotFather**
2. `/mybots` → 选你的 bot
3. **Bot Settings** → **Login Widget**
4. 加入 **Worker B 的域名**：`forgiver.<你的子域>.workers.dev`

> ⚠️ 填**域名，不带 `https://`，不带路径**。填错会导致登录按钮点不开或登录后无反应。
>
> ⚠️ 必须填 **Worker B** 的域名，不是 A 的 —— 页面是 B 提供的。
>
> **`workers.dev` 域名能否通过这个校验未经实测。** 如果被拒，需要给 Worker B 绑一个自定义域名再填那个。

### 8.2 群管理员权限

在群设置里把 bot 提为管理员，**勾选「删除消息」之外的 `Restrict Members`（限制成员）**。没有它 `restrictChatMember` 会失败，禁言和解禁都做不了。

---

## 9. 部署后自检

按顺序做，任何一步不对就先修再往下：

| # | 检查 | 预期 |
|---|---|---|
| 1 | `curl -X POST https://banner.<子域>.workers.dev/sethook` | `{"ok":true,...}` |
| 2 | `curl -X POST -H "x-telegram-bot-api-secret-token: wrong" -d '{}' https://banner.<子域>.workers.dev/webhook` | `403` |
| 3 | 用另一个账号进群 | 立即被禁言，**群里没有任何公开消息** |
| 4 | 该账号看消息列表 | 有一条**只有他看得见**的消息 + 按钮 |
| 5 | 点按钮 | 页面出现人机验证方框（Turnstile） |
| 6 | 通过人机验证 | 出现 Telegram 登录按钮，**按钮上的 bot 名字就是刚才发消息那个** |
| 7 | 完成登录 | 提示验证成功，回到群里可以发言 |
| 8 | 把链接 `t=` 改一个字符再访问 | 提示签名无效 |
| 9 | 用另一个账号登录同一个链接 | 提示不匹配 |

排查日志：

```bash
npx wrangler tail --format pretty
```

---

## 10. bot 被拉进非白名单群会自动退出

只要 bot 察觉到自己在某个不在 `ALLOWED_CHAT_IDS` 里的群，就会直接调 `leaveChat` 退出。判断依据有两个：

1. **`my_chat_member`** —— bot 自己的成员状态变了（被拉进群、被提权），这是最直接的信号
2. **兜底：那个群里来的任何一条更新** —— 只要群里还有人发消息，就说明 bot 还在里面

第 2 条是必需的，不是冗余。`my_chat_member` 只在成员状态**发生变化**时推送，所以如果 bot 是在部署这个功能**之前**就被拉进某个群的，那个事件永远不会补发，bot 会一直待着。用「任何更新」当信号能把这种历史遗留情况扫掉。

### 入群检测必须用 `chat_member`，且必须读 `is_member`

两个实测到的坑，都会导致「用户入群后不被禁言」，而且**都不报错、日志里也看不出异常**：

1. **群开启「隐藏成员列表」后 `new_chat_members` 不再推送。**
   `getChat` 的 `has_hidden_members: true` 就是标志。此时 Telegram 完全不推入群
   service message，`chat_member` 是唯一的入群信号。
   → `allowed_updates` 必须包含 `chat_member`。

2. **`status === "restricted"` 无法区分在群/已退群。**
   实测原始数据：

   ```
   退群:  restricted (is_member: true)  → restricted (is_member: false)
   入群:  restricted (is_member: false) → restricted (is_member: true)
   ```

   `status` 两边一模一样，只有 `is_member` 不同。
   → 判断「在不在群」请用：`member`/`administrator`/`creator` 算在群；
   `restricted` 看 `is_member`（只有明确 `false` 才算不在群）；`left`/`kicked` 算不在群。

**因为解禁也走 `restrictChatMember`，走过流程的用户会长期留在 `restricted` 状态**，
所以他之后每次退群/入群都是 `restricted → restricted` —— 上面第 2 点不是罕见情况，
而是常态。

**部署自检**：`getWebhookInfo` 的 `allowed_updates` 必须能看到 `chat_member`。

---

## 11. 自定义域名 + 「5秒盾」（防洪水烧额度）

**为什么需要**：`*.workers.dev` 是 Cloudflare 自己的域名，**不是一个 zone**，因此 WAF / 限流 / Security Level（含 Under Attack Mode）全都套不上去。官方文档原话：

> It's recommended to run production Workers on a **Workers route or custom domain**, rather than on your `workers.dev` subdomain. Your `workers.dev` subdomain is treated as a **Free website**.

绑了自定义域名之后，请求会**先过 zone 的安全栈，再进 Worker** —— 被 challenge 拦下的请求**不触发 Worker 调用**，额度是真省下来的。

#### 步骤

**1. 在 `worker-b/wrangler.toml` 加 routes**：

```toml
routes = [
  { pattern = "forgiver.<你的域名>", custom_domain = true }
]
```

`custom_domain = true` 让 wrangler 自动建 DNS 记录 + 签发证书。前提是那个域名必须**在本账号下**（是一个 zone）。

**2. 部署**：

```bash
npx wrangler deploy
# 输出里应出现 "forgiver.example.com (custom domain)"
```

**3. 开盾**（zone 级）：

```bash
cf zones settings edit security_level --zone <ZONE_ID> --body '{"value":"under_attack"}'
cf zones settings get  security_level --zone <ZONE_ID>   # 回读确认
```

> ⚠️ **这是 zone 级开关，会影响该 zone 下的所有主机名。** 别在有其他业务的 zone 上直接开。要么用一个专用 zone，要么改用**按主机名限定**的 WAF 自定义规则（动作选 `Managed Challenge`）：
> ```
> (http.host eq "forgiver.<你的域名>")
> ```

**4. 补两个必改的域名白名单，否则换域名会直接坏掉**：

| 要改什么 | 在哪改 | 为什么 |
|---|---|---|
| Turnstile widget 的 domains | Cloudflare 面板，或 `cf turnstile widgets update <sitekey> --domains a --domains b` | 不在名单里人机验证组件**不渲染** |
| BotFather 的 Login Widget 域名 | @BotFather `/setdomain` | 不在名单里 Telegram 登录**点不动**（只能手动做，无 API） |

> `cf turnstile widgets update` 的 `--domains` 要**重复传参**，逗号分隔会被当成一个主机名而报 `invalid hostname`。

**5. 把 Worker A 的链接切到新域名**：改 `worker-a/wrangler.toml` 的 `WORKER_B_URL`，重新部署。否则盾保护的是没人访问的地址。

#### ⚠️ `/favicon.ico` 是个缺口

**Under Attack Mode 豁免 `/favicon.ico`**（浏览器会主动请求它，挑战它会让页面卡住）。实测：

```
/            -> 403  cf-mitigated: challenge
/verify      -> 403  cf-mitigated: challenge
/robots.txt  -> 403  cf-mitigated: challenge
/favicon.ico -> 404  (无 cf-mitigated)   <-- 直通 Worker
```

攻击者只要打这个路径，照样能烧额度。用 WAF 自定义规则堵掉（本方案已在 `luedong.indevs.in` 上部署）：

```json
{
  "action": "block",
  "enabled": true,
  "expression": "(http.host eq \"forgiver.<你的域名>\" and http.request.uri.path eq \"/favicon.ico\")",
  "ref": "forgiver_block_favicon"
}
```

提交方式：`cf rulesets account-rulesets phases update http_request_firewall_custom --zone <ZONE_ID> --body @waf.json`

> 这个 phase 的 ruleset 是**整份替换**的 —— 提交前先 `phases get` 把它现有的规则读出来，一并带上，否则会把已有规则冲掉。

## 12. 群数量很大时

`ALLOWED_CHAT_IDS` 是一个 vars 字符串，几百个群也能用。真要上千个时应该改成从别处读（KV / D1），但那就违背了本方案「无状态」的前提 —— 届时需要重新评估。

---

## 13. 参考：环境变量总表

### Worker A（banner）

| 名称 | 类型 | 说明 |
|---|---|---|
| `BOT_TOKEN` | **secret** | @BotFather 的 token |
| `TG_WEBHOOK_SECRET` | **secret** | 校验入站 update 的 `X-Telegram-Bot-Api-Secret-Token` |
| `SIGN_PRIVATE_KEY_B64` | **secret** | ECDSA 私钥（PKCS8 DER 的 base64url） |
| `WORKER_B_URL` | var | Worker B 完整 URL |
| `ALLOWED_CHAT_IDS` | var | 群白名单，逗号 / 空格 / 换行分隔，支持 `#` 注释行 |
| `VERIFY_TTL_SECONDS` | var | 链接有效期，默认 `900` |
| `AUTO_LEAVE_UNSUPPORTED` | var | 非白名单群自动退群。不设 = 开启，`"false"` = 关闭 |

### Worker B（forgiver）

| 名称 | 类型 | 说明 |
|---|---|---|
| `BOT_TOKEN` | **secret** | **与 A 同一个** |
| `TURNSTILE_SECRET` | **secret** | Turnstile secret key |
| `TURNSTILE_SITE_KEY` | var | Turnstile site key（公开） |
| `SIGN_PUBLIC_KEY_B64` | var | 第 2 步生成的公钥，只有 B 需要 |
| `ALLOWED_CHAT_IDS` | var | 与 A 一致 |
| `BOT_USERNAME` | var | 与 A 一致 |
| `LOGIN_MAX_AGE_SECONDS` | var | 登录数据新鲜度，默认 `600` |
| `RATE_LIMIT_WINDOW_SECONDS` | var | 默认 `60` |
| `RATE_LIMIT_MAX` | var | 默认 `3`，按 **(群, 用户)** 分桶 |

### 端点

| Worker | 路径 | 方法 | 说明 |
|---|---|---|---|
| A | `/webhook` | POST | Telegram update 入口，校验 secret token |
| A | `/sethook` | GET/POST | 自助注册 webhook（裸端点，无参数） |
| B | `/` | GET | 验证页 |
| B | `/verify` | POST | 提交验证（Turnstile + 登录 + 签名） |
