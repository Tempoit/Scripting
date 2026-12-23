// File: utils/purity.ts
// 七站 IP 纯净度聚合查询：CleanIP / CheckMyIP / cdnping / IPPure /
// Net.Coffee / ping123 / IPFinal。接口流程参考 Loon 插件 ip-toolbox
// （RikkaSaiko1/clash_config），用 TypeScript + Scripting fetch 重写。
// 每站独立超时、并行查询，任一站失败只标记该站，不影响其他站。
import { fetch } from "scripting"
import { createDecipheriv, createHash, createHmac } from "node:crypto"

const UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1"
const TIMEOUT_MS = 10000

export interface PurityResult {
  key: string
  name: string
  ok: boolean
  /** 归一化纯净度 0-100，越高越纯净；失败时为 null */
  purity: number | null
  /** 展示用分数文本，如「风险 12/100 · 低」 */
  scoreText: string
  /** 类型/标记摘要，如「机房 · 原生」 */
  detail: string
  error?: string
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex")
}

function hmacSha256Hex(message: string, key: string): string {
  return createHmac("sha256", key).update(message, "utf8").digest("hex")
}

async function request(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<Response> {
  return Promise.race([
    fetch(url, {
      method: init.method ?? "GET",
      headers: { "User-Agent": UA, ...(init.headers ?? {}) },
      body: init.body,
    } as any),
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("请求超时")), TIMEOUT_MS)
    ),
  ])
}

async function getJson(url: string, headers: Record<string, string> = {}): Promise<any> {
  const res = await request(url, { headers: { Accept: "application/json", ...headers } })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

const LEVEL_CN: Record<string, string> = {
  low: "低",
  moderate: "中等",
  medium: "中等",
  high: "高",
  critical: "极高",
}
function levelCn(level: unknown): string {
  return LEVEL_CN[String(level ?? "").toLowerCase()] ?? String(level ?? "")
}

/* ---------------- CleanIP：SSR 页面优先，新 IP 走 challenge/token API ---------------- */

async function fetchCleanip(ip: string): Promise<PurityResult> {
  const pageUrl = `https://cleanip.io/${encodeURIComponent(ip)}`
  try {
    const res = await request(pageUrl, { headers: { Accept: "text/html" } })
    if (res.ok) {
      const html = await res.text()
      const m = html.match(/data-score="(\d+)"/)
      if (m) {
        const score = Number(m[1])
        const type = html.match(/data-ip-type="([^"]*)"/)?.[1] ?? ""
        const grade = html.match(/IP\s*纯净度评分\s*\d+\s*\/\s*100\s*,\s*([A-Za-z+]+)/)?.[1] ?? ""
        return {
          key: "cleanip", name: "CleanIP", ok: true, purity: score,
          scoreText: `${score}/100${grade ? ` · ${grade}` : ""}`,
          detail: type ? `IP 类型 ${type}` : "纯净度评分",
        }
      }
    }
  } catch {
    // 页面拿不到分数（新 IP 打分中）时走 API 流程
  }

  const baseHeaders = { Accept: "application/json", Referer: "https://cleanip.io/" }
  const challenge = await getJson("https://cleanip.io/api/v2/challenge", baseHeaders)
  if (!challenge?.ok || !challenge.seed) throw new Error("challenge 响应异常")
  const prefix = "0".repeat(Number(challenge.difficulty) || 0)
  let nonce = 0
  while (!sha256Hex(`${challenge.seed}:${nonce}`).startsWith(prefix)) {
    nonce++
    if (nonce > 5000000) throw new Error("PoW 无解")
  }
  const tokenRes = await request("https://cleanip.io/api/v2/token", {
    method: "POST",
    headers: { ...baseHeaders, "Content-Type": "application/json" },
    body: JSON.stringify({ seed: challenge.seed, nonce: String(nonce) }),
  })
  if (!tokenRes.ok) throw new Error(`token HTTP ${tokenRes.status}`)
  const tk = await tokenRes.json()
  if (!tk?.ok || !tk.token) throw new Error("token 响应异常")
  const report = await getJson(`https://cleanip.io/api/v2/${encodeURIComponent(ip)}`, {
    Referer: pageUrl,
    "x-anti-bot-token": tk.token,
  })
  const a = report?.assessment ?? {}
  const score = Number(a.score)
  if (!report?.ok || !isFinite(score)) throw new Error("无 assessment.score")
  return {
    key: "cleanip", name: "CleanIP", ok: true, purity: score,
    scoreText: `${score}/100${a.grade ? ` · ${a.grade}` : ""}`,
    detail: a.ip_type ? `IP 类型 ${a.ip_type}` : "纯净度评分",
  }
}

/* ---------------- CheckMyIP ---------------- */

async function fetchCheckmyip(ip: string): Promise<PurityResult> {
  const j = await getJson(`https://checkmyip.com/json?ip=${encodeURIComponent(ip)}`)
  const risk = j?.risk ?? {}
  const score = Number(risk.score)
  if (!isFinite(score)) throw new Error("无 risk.score")
  const bits: string[] = []
  if (risk.is_datacenter) bits.push("数据中心")
  if (risk.is_proxy) bits.push("代理")
  if (risk.is_vpn) bits.push("VPN")
  if (risk.is_tor) bits.push("Tor")
  if (risk.blacklist_hits) bits.push(`黑名单 ${risk.blacklist_hits}/${risk.blacklists_checked ?? "?"}`)
  return {
    key: "checkmyip", name: "CheckMyIP", ok: true,
    purity: Math.max(0, 100 - score),
    scoreText: `风险 ${score}/100 · ${levelCn(risk.level)}`,
    detail: bits.join(" · ") || "未标记",
  }
}

/* ---------------- cdnping ---------------- */

async function fetchCdnping(ip: string): Promise<PurityResult> {
  const j = await getJson(`https://cdnping.org/json/${encodeURIComponent(ip)}`)
  const q = Number(j?.quality)
  if (!isFinite(q)) throw new Error("无 quality")
  const typeMap: Record<string, string> = {
    hosting: "机房", isp: "宽带", mobile: "移动", tor: "Tor", unknown: "未知",
  }
  const bits: string[] = []
  if (j.type) bits.push(typeMap[j.type] ?? j.type)
  if (j.native === "native") bits.push("原生")
  else if (j.native === "broadcast") bits.push("非原生")
  if (j.flags?.proxy) bits.push("代理")
  if (j.flags?.tor) bits.push("Tor")
  return {
    key: "cdnping", name: "cdnping", ok: true, purity: q,
    scoreText: `纯净度 ${q}/100`,
    detail: bits.join(" · ") || "—",
  }
}

/* ---------------- IPPure：x-k / x-t HMAC 签名握手 ---------------- */

async function fetchIppure(ip: string): Promise<PurityResult> {
  const origin = "https://api.123169.xyz"
  let xk = ""
  let serverTime = 0
  let localTime = 0

  async function signedGet(path: string): Promise<any> {
    const url = origin + path
    for (let attempt = 0; attempt < 5; attempt++) {
      const headers: Record<string, string> = {
        Accept: "application/json, text/plain, */*",
        Origin: "https://ippure.com",
        Referer: "https://ippure.com/",
      }
      if (xk) {
        const ts = serverTime ? Date.now() - localTime + serverTime : Date.now()
        headers["x-k"] = xk
        headers["x-t"] = `${ts}-${hmacSha256Hex(`GET-${url}--${ts}`, xk)}`
      }
      const res = await request(url, { headers })
      const hk = res.headers.get("x-k")
      const ht = res.headers.get("x-t")
      if (hk) xk = hk
      if (ht) {
        serverTime = parseInt(ht, 10) || 0
        localTime = Date.now()
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const j = await res.json().catch(() => null)
      if (j?.ok === true) return j
      // 首次无签名请求只返回握手头，带上签名重试
      await new Promise((r) => setTimeout(r, 150))
    }
    throw new Error("签名校验未通过")
  }

  const basic = await signedGet(`/api/info/ip-basic/${encodeURIComponent(ip)}`)
  const risk = await signedGet(`/api/info/ip-risk/${encodeURIComponent(ip)}`)
  const score = Number(risk?.data?.risk_score)
  if (!isFinite(score)) throw new Error("无 risk_score")
  const label =
    score < 15 ? "极度纯净" : score < 25 ? "纯净" : score < 40 ? "中性"
    : score < 50 ? "轻度风险" : score < 70 ? "中度风险" : "极度风险"
  const typ = basic?.data?.asn?.type ?? ""
  const ptype = typ === "hosting" ? "机房 IP" : typ === "isp" ? "家庭宽带" : typ
  return {
    key: "ippure", name: "IPPure", ok: true,
    purity: Math.max(0, 100 - score),
    scoreText: `系数 ${score}% · ${label}`,
    detail: ptype ? `IP 属性：${ptype}` : "IPPure 系数",
  }
}

/* ---------------- Net.Coffee ---------------- */

async function fetchNetCoffee(ip: string): Promise<PurityResult> {
  const j = await getJson(`https://ip.net.coffee/api/ipv2/lookup/${encodeURIComponent(ip)}`)
  const score = Number(j?.trust_score)
  if (!isFinite(score)) throw new Error("无 trust_score")
  const bits: string[] = []
  if (j.is_datacenter) bits.push("机房")
  else if (j.isResidential) bits.push("住宅")
  if (j.is_vpn) bits.push("VPN")
  if (j.is_proxy) bits.push("代理")
  return {
    key: "netcoffee", name: "Net.Coffee", ok: true, purity: score,
    scoreText: `信任评分 ${score}/100`,
    detail: bits.join(" · ") || (j.asOrganization ?? "—"),
  }
}

/* ---------------- ping123 ---------------- */

async function fetchPing123(ip: string): Promise<PurityResult> {
  const j = await getJson(`https://ping123.app/api/lookup?q=${encodeURIComponent(ip)}`)
  const risk = j?.risk ?? {}
  const score = Number(risk.score)
  if (!isFinite(score)) throw new Error("无 risk.score")
  const bits: string[] = []
  if (j.flags?.hosting) bits.push("机房")
  if (j.flags?.proxy) bits.push("代理")
  if (j.flags?.vpn) bits.push("VPN")
  if (j.flags?.tor) bits.push("Tor")
  return {
    key: "ping123", name: "ping123", ok: true,
    purity: Math.max(0, 100 - score),
    scoreText: `风险 ${score}/100 · ${levelCn(risk.level)}`,
    detail: bits.join(" · ") || (j.type ?? "—"),
  }
}

/* ---------------- IPFinal：PoW + AES-256-GCM 加密报告 ---------------- */

function leadingZeroBits(hex: string, difficulty: number): boolean {
  const full = Math.floor(difficulty / 4)
  for (let i = 0; i < full; i++) if (hex[i] !== "0") return false
  const rem = difficulty % 4
  if (rem > 0) return parseInt(hex[full], 16) < 1 << (4 - rem)
  return true
}

async function fetchIpfinal(ip: string): Promise<PurityResult> {
  const base = "https://api.ipfinal.com/api"
  const headers = {
    "x-client": "ip-risk-client",
    Origin: "https://ipfinal.com",
    Referer: "https://ipfinal.com/",
  }
  const pow = await getJson(`${base}/pow`, headers)
  if (!pow?.ok || !pow.data?.challenge) throw new Error("pow 响应异常")
  const challenge: string = pow.data.challenge
  const difficulty = Number(pow.data.difficulty) || 0
  let nonce = 0
  while (!leadingZeroBits(sha256Hex(`${challenge}:${nonce}`), difficulty)) {
    nonce++
    if (nonce > 2000000) throw new Error("PoW 无解")
  }
  const res = await request(`${base}/report/${encodeURIComponent(ip)}`, {
    headers: { ...headers, "x-pow-challenge": challenge, "x-pow-nonce": String(nonce) },
  })
  if (!res.ok) throw new Error(`report HTTP ${res.status}`)

  let text: string
  const contentType = res.headers.get("content-type") ?? ""
  if (contentType.includes("application/x-ipf-enc")) {
    // 布局：iv(12) + ciphertext + gcm tag(16)，key = sha256("aes:" + challenge)
    const buf = new Uint8Array(await res.arrayBuffer())
    const iv = buf.slice(0, 12)
    const tag = buf.slice(buf.length - 16)
    const cipher = buf.slice(12, buf.length - 16)
    const key = createHash("sha256").update(`aes:${challenge}`, "utf8").digest()
    const decipher = createDecipheriv("aes-256-gcm", key as any, iv as any)
    ;(decipher as any).setAuthTag(tag)
    text = Buffer.concat([decipher.update(cipher as any), decipher.final()]).toString("utf8")
  } else {
    text = await res.text()
  }
  const j = JSON.parse(text)
  const data = j?.data ?? j
  const total = Number(data?.score?.total)
  if (!isFinite(total)) throw new Error("无 score.total")
  const bits: string[] = []
  if (data.isNative) bits.push("原生 IP")
  if (data.ipType) {
    bits.push(data.ipType === "hosting" ? "机房" : data.ipType === "residential" ? "住宅" : data.ipType)
  }
  return {
    key: "ipfinal", name: "IPFinal", ok: true, purity: total,
    scoreText: `总分 ${total}/100${data.score.level ? ` · ${data.score.level}` : ""}`,
    detail: bits.join(" · ") || "—",
  }
}

/* ---------------- 聚合入口 ---------------- */

const SOURCES: Array<{ key: string; name: string; run: (ip: string) => Promise<PurityResult> }> = [
  { key: "cleanip", name: "CleanIP", run: fetchCleanip },
  { key: "checkmyip", name: "CheckMyIP", run: fetchCheckmyip },
  { key: "cdnping", name: "cdnping", run: fetchCdnping },
  { key: "ippure", name: "IPPure", run: fetchIppure },
  { key: "netcoffee", name: "Net.Coffee", run: fetchNetCoffee },
  { key: "ping123", name: "ping123", run: fetchPing123 },
  { key: "ipfinal", name: "IPFinal", run: fetchIpfinal },
]

export async function fetchPurityAll(ip: string): Promise<PurityResult[]> {
  return Promise.all(
    SOURCES.map(async (s) => {
      try {
        return await s.run(ip)
      } catch (error) {
        return {
          key: s.key, name: s.name, ok: false, purity: null,
          scoreText: "查询失败", detail: "—",
          error: error instanceof Error ? error.message : String(error),
        }
      }
    })
  )
}
