.pragma library

var HTTPS_URL_RE = /^https:\/\/[A-Za-z0-9.\[\]:-]{1,180}(?:\/[A-Za-z0-9._~\/@-]{0,200})?$/

function isList(v) {
  return Array.isArray(v) || Boolean(v && typeof v === "object" && typeof v.length === "number")
}

function toArray(v) {
  if (!isList(v)) return []
  var out = []
  for (var i = 0; i < v.length; i++) out.push(v[i])
  return out
}

function truncateText(raw, maxLen) {
  var limit = maxLen > 0 ? maxLen : 120
  var s = String(raw === undefined || raw === null ? "" : raw)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim()
  if (s.length <= limit) return s
  return s.slice(0, Math.max(1, limit - 1)) + "…"
}

function neutralizeMarkup(raw, maxLen) {
  var clean = truncateText(raw, maxLen || 160)
  return clean
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function mergeInlineSettings(current, patch) {
  var out = {}
  if (current && typeof current === "object") {
    var keys = Object.keys(current)
    for (var i = 0; i < keys.length; i++) out[keys[i]] = current[keys[i]]
  }
  if (patch && typeof patch === "object") {
    var pkeys = Object.keys(patch)
    for (var j = 0; j < pkeys.length; j++) out[pkeys[j]] = patch[pkeys[j]]
  }
  return out
}

function sanitizeWebUrl(raw) {
  var s = String(raw || "").trim()
  if (!HTTPS_URL_RE.test(s) || s.indexOf("..") !== -1 || s.indexOf("@") !== -1) return ""
  return s
}

function formatCount(raw) {
  var n = Math.max(0, Math.round(Number(raw) || 0))
  if (n >= 1000000) return (n / 1000000).toFixed(1) + "M"
  if (n >= 10000) return Math.round(n / 1000) + "k"
  if (n >= 1000) return (n / 1000).toFixed(1) + "k"
  return String(n)
}

function formatCountdown(sec) {
  var s = Math.max(0, Math.floor(Number(sec) || 0))
  if (s <= 0) return ""
  var m = Math.floor(s / 60)
  var r = s % 60
  if (m >= 10) return m + "m"
  if (m > 0) return m + "m " + (r < 10 ? "0" : "") + r + "s"
  return r + "s"
}

function normalizeOriginKey(raw) {
  var s = String(raw || "").trim()
  var m = /^https:\/\/(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:\/|$)/.exec(s)
  if (!m) return ""
  var host = m[1].toLowerCase()
  var port = m[2] ? Number(m[2]) : 443
  if (!(port >= 1 && port <= 65535)) return ""
  return "https://" + host + ":" + port
}

// Strict server- & action-bound confirmation for Pause (300/900/1800) or Resume (0).
function protectionConfirmKey(serverUrl, intendedEnabled, durationSec) {
  var orig = normalizeOriginKey(serverUrl)
  if (!orig) return ""
  var d = Math.round(Number(durationSec) || 0)
  if (intendedEnabled) return "resume:" + orig + ":0"
  if (d === 300 || d === 900 || d === 1800) return "pause:" + orig + ":" + d
  return ""
}

function resolveProtectionConfirm(armedKey, serverUrl, currentlyEnabled, intendedEnabled, durationSec) {
  // Never confirm a no-op if protection state flipped between clicks
  if (Boolean(currentlyEnabled) === Boolean(intendedEnabled)) {
    return { execute: false, nextArmedKey: "" }
  }
  var key = protectionConfirmKey(serverUrl, intendedEnabled, durationSec)
  if (!key) return { execute: false, nextArmedKey: "" }
  if (armedKey === key) return { execute: true, nextArmedKey: "" }
  return { execute: false, nextArmedKey: key }
}

function domainRuleConfirmKey(serverUrl, domain, action) {
  var orig = normalizeOriginKey(serverUrl)
  var d = String(domain || "").trim().toLowerCase().replace(/\.+$/, "")
  var act = String(action || "").trim().toLowerCase()
  if (!orig || !d || (act !== "allow" && act !== "block")) return ""
  return "rule:" + orig + ":" + d + ":" + act
}

function resolveDomainRuleConfirm(armedKey, serverUrl, domain, isBlocked, action) {
  var act = String(action || "").trim().toLowerCase()
  // Only allow unblocking a blocked domain or blocking an allowed domain
  if (act === "allow" && !isBlocked) return { execute: false, nextArmedKey: "" }
  if (act === "block" && isBlocked) return { execute: false, nextArmedKey: "" }
  var key = domainRuleConfirmKey(serverUrl, domain, act)
  if (!key) return { execute: false, nextArmedKey: "" }
  if (armedKey === key) return { execute: true, nextArmedKey: "" }
  return { execute: false, nextArmedKey: key }
}

function filterQueries(list, query, mode) {
  var arr = toArray(list)
  var q = String(query || "").trim().toLowerCase()
  var m = String(mode || "all")
  var out = []
  for (var i = 0; i < arr.length; i++) {
    var item = arr[i]
    if (!item) continue
    if (m === "blocked" && !item.blocked) continue
    if (m === "allowed" && item.blocked) continue
    if (q) {
      var hay = (String(item.domain || "") + " " + String(item.client || "") + " " + String(item.type || "")).toLowerCase()
      if (hay.indexOf(q) === -1) continue
    }
    out.push(item)
  }
  return out
}

function computeBarState(configured, protection, hasError) {
  if (!configured) return "idle"
  if (hasError) return "critical"
  if (protection && protection.enabled === false) return "paused"
  return "ok"
}

function buildBarTooltip(configured, server, stats, protection, labels) {
  var L = labels || {}
  var lines = [neutralizeMarkup(L.title || "DnsLens", 48)]
  if (!configured) {
    lines.push(neutralizeMarkup(L.unconfigured || "Not configured — click to connect AdGuard Home or Pi-hole", 100))
  } else {
    var host = (server && server.providerLabel) || "DNS"
    if (protection && protection.enabled === false) {
      var rem = formatCountdown(protection.pauseRemainingSec) || "∞"
      lines.push(neutralizeMarkup(
        String(L.paused || "%1 · Protection PAUSED (%2 left)").replace("%1", host).replace("%2", rem),
        110
      ))
    } else {
      var st = stats || {}
      lines.push(neutralizeMarkup(
        String(L.active || "%1 · %2 queries · %3% blocked")
          .replace("%1", host)
          .replace("%2", formatCount(st.queriesTotal))
          .replace("%3", String(Number(st.blockedPct) || 0)),
        110
      ))
    }
  }
  if (L.hint) lines.push(neutralizeMarkup(L.hint, 120))
  return lines.join("\n")
}

function buildDemoState() {
  return {
    configured: true,
    server: {
      provider: "adguard",
      providerLabel: "AdGuard Home",
      url: "https://dns.homelab.local",
      hostname: "dns.homelab.local",
      version: "v0.107.56"
    },
    protection: {
      enabled: true,
      pauseRemainingSec: 0
    },
    stats: {
      queriesTotal: 42816,
      blockedTotal: 10394,
      blockedPct: 24.3,
      avgLatencyMs: 9.4,
      blocklistDomains: 184200
    },
    hourly: [
      { total: 820, blocked: 190 }, { total: 640, blocked: 140 }, { total: 510, blocked: 120 }, { total: 490, blocked: 110 },
      { total: 540, blocked: 130 }, { total: 780, blocked: 180 }, { total: 1240, blocked: 310 }, { total: 1890, blocked: 460 },
      { total: 2420, blocked: 620 }, { total: 2680, blocked: 690 }, { total: 2510, blocked: 610 }, { total: 2290, blocked: 540 },
      { total: 2740, blocked: 680 }, { total: 2910, blocked: 740 }, { total: 2640, blocked: 650 }, { total: 2380, blocked: 570 },
      { total: 2590, blocked: 640 }, { total: 2820, blocked: 710 }, { total: 3120, blocked: 810 }, { total: 2980, blocked: 760 },
      { total: 2460, blocked: 590 }, { total: 1940, blocked: 460 }, { total: 1420, blocked: 340 }, { total: 1180, blocked: 280 }
    ],
    queries: [
      { domain: "telemetry.sdk.doubleclick.net", type: "HTTPS", client: "yann-laptop", blocked: true, reason: "FilteredBlackList", time: "2s" },
      { domain: "api.github.com", type: "A", client: "yann-laptop", blocked: false, reason: "NotFilteredNotFound", time: "5s" },
      { domain: "metrics.icloud.com", type: "HTTPS", client: "iphone-16", blocked: true, reason: "FilteredBlackList", time: "9s" },
      { domain: "truenas.local", type: "A", client: "pve-home", blocked: false, reason: "Rewrite", time: "14s" },
      { domain: "graph.instagram.com", type: "AAAA", client: "iphone-16", blocked: true, reason: "FilteredBlackList", time: "19s" }
    ],
    topBlocked: [
      { name: "telemetry.sdk.doubleclick.net", count: 1842 },
      { name: "metrics.icloud.com", count: 1210 },
      { name: "events.data.microsoft.com", count: 944 },
      { name: "graph.instagram.com", count: 618 }
    ],
    topClients: [
      { name: "yann-laptop (10.0.0.14)", count: 14220 },
      { name: "iphone-16 (10.0.0.42)", count: 9810 },
      { name: "apple-tv (10.0.0.51)", count: 6430 },
      { name: "pve-home (10.0.0.10)", count: 4120 }
    ]
  }
}
