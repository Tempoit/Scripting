// File: utils/unlock.ts
// 解锁能力检测：并行请求各服务的 trace / 探活地址，
// 用 Cloudflare cdn-cgi/trace 返回的出口国家（loc=）结合服务地区限制判定。
// 服务清单与判定思路参考 Loon 插件 ip-toolbox 的解锁检测，精简为常用服务。
import { fetch } from "scripting"

const UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1"
const TIMEOUT_MS = 8000

export type UnlockStatus = "unlocked" | "blocked" | "unknown"

export interface UnlockResult {
  id: string
  name: string
  category: string
  status: UnlockStatus
  /** 出口国家代码（能拿到时），如 US / HK */
  country: string
  detail: string
}

interface Service {
  id: string
  name: string
  category: string
  /** cdn-cgi/trace 地址，能拿到出口国家 */
  trace?: string
  /** 探活地址，只判可达 */
  reach?: string
  /** 明确不支持的国家代码 */
  deny?: string[]
  /** 仅支持的国家代码 */
  only?: string[]
}

const SERVICES: Service[] = [
  // AI
  { id: "chatgpt", name: "ChatGPT", category: "AI 服务", trace: "https://chatgpt.com/cdn-cgi/trace", deny: ["CN", "HK", "RU", "BY", "CU", "IR", "KP", "SY"] },
  { id: "claude", name: "Claude", category: "AI 服务", trace: "https://claude.ai/cdn-cgi/trace", deny: ["CN", "HK", "RU", "BY", "CU", "IR", "KP", "SY"] },
  { id: "gemini", name: "Gemini", category: "AI 服务", reach: "https://gemini.google.com/generate_204", deny: ["CN", "RU", "BY", "CU", "IR", "KP", "SY"] },
  { id: "copilot", name: "Copilot", category: "AI 服务", trace: "https://copilot.microsoft.com/cdn-cgi/trace", deny: ["CN", "RU", "BY", "CU", "IR", "KP", "SY"] },
  { id: "grok", name: "Grok", category: "AI 服务", trace: "https://grok.com/cdn-cgi/trace", deny: ["CN", "CU", "IR", "KP", "SY"] },
  { id: "perplexity", name: "Perplexity", category: "AI 服务", trace: "https://www.perplexity.ai/cdn-cgi/trace", deny: ["CU", "IR", "KP", "SY"] },
  // 流媒体
  { id: "netflix", name: "Netflix", category: "流媒体", reach: "https://www.netflix.com/", deny: ["CN", "KP", "RU", "SY"] },
  { id: "disney", name: "Disney+", category: "流媒体", reach: "https://www.disneyplus.com/robots.txt" },
  { id: "youtube", name: "YouTube", category: "流媒体", reach: "https://www.youtube.com/generate_204", deny: ["CN", "KP", "IR", "TM"] },
  { id: "primevideo", name: "Prime Video", category: "流媒体", reach: "https://www.primevideo.com/robots.txt", deny: ["CN", "RU", "BY", "CU", "IR", "KP", "SY"] },
  { id: "spotify", name: "Spotify", category: "流媒体", reach: "https://open.spotify.com/robots.txt", deny: ["CN", "RU", "BY", "CU", "IR", "KP", "SY"] },
  { id: "tiktok", name: "TikTok", category: "流媒体", reach: "https://www.tiktok.com/robots.txt", deny: ["IN", "AF", "CN", "KP", "IR"] },
  { id: "twitch", name: "Twitch", category: "流媒体", reach: "https://www.twitch.tv/robots.txt", deny: ["CN"] },
  // 社交 / 平台
  { id: "x", name: "X", category: "社交平台", trace: "https://x.com/cdn-cgi/trace", deny: ["CN", "KP", "IR", "RU", "TM", "MM"] },
  { id: "instagram", name: "Instagram", category: "社交平台", reach: "https://www.instagram.com/robots.txt", deny: ["CN", "KP", "IR", "RU", "TM"] },
  { id: "telegram", name: "Telegram", category: "社交平台", reach: "https://telegram.org/robots.txt", deny: ["CN", "IR", "KP"] },
  { id: "discord", name: "Discord", category: "社交平台", reach: "https://discord.com/robots.txt", deny: ["CN", "RU", "TR"] },
  { id: "google", name: "Google", category: "社交平台", reach: "https://www.google.com/generate_204", deny: ["CN", "KP"] },
]

async function request(url: string): Promise<Response> {
  return Promise.race([
    fetch(url, { headers: { "User-Agent": UA } } as any),
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("请求超时")), TIMEOUT_MS)
    ),
  ])
}

function verdict(service: Service, country: string): UnlockStatus {
  if (!country) return "unknown"
  if (service.only?.length) return service.only.includes(country) ? "unlocked" : "blocked"
  if (service.deny?.includes(country)) return "blocked"
  return "unlocked"
}

async function checkOne(service: Service, exitCountry: string): Promise<UnlockResult> {
  const base = { id: service.id, name: service.name, category: service.category }
  try {
    if (service.trace) {
      const res = await request(service.trace)
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const text = await res.text()
      const country = text.match(/^loc=([A-Z]{2})$/m)?.[1] ?? ""
      const status = verdict(service, country)
      return {
        ...base, status, country,
        detail: country ? `出口 ${country}` : "未拿到出口国家",
      }
    }
    const res = await request(service.reach!)
    // 探活地址返回 2xx/3xx/4xx 都说明网络可达；地区判定用当前出口国家
    if (res.status >= 500) throw new Error(`HTTP ${res.status}`)
    const status = verdict(service, exitCountry)
    return {
      ...base, status, country: exitCountry,
      detail: exitCountry ? `可达 · 出口 ${exitCountry}` : "可达",
    }
  } catch (error) {
    return {
      ...base, status: "unknown", country: "",
      detail: error instanceof Error ? error.message : String(error),
    }
  }
}

/**
 * @param exitCountry 当前出口国家代码（来自 IP 归属查询），用于无 trace 的服务判定
 */
export async function fetchUnlockAll(exitCountry: string): Promise<UnlockResult[]> {
  const cc = (exitCountry || "").toUpperCase()
  return Promise.all(SERVICES.map((s) => checkOne(s, cc)))
}
