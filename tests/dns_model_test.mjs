import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, "..")

function loadModel() {
  const src = fs.readFileSync(path.join(ROOT, "DnsModel.js"), "utf8").replace(/^\s*\.pragma\s+library\s*$/m, "")
  const sandbox = {}
  vm.createContext(sandbox)
  vm.runInContext(src, sandbox, { filename: "DnsModel.js" })
  return sandbox
}

const M = loadModel()

// 1. Formatting & strict HTTPS web URL check
assert.equal(M.formatCount(42816), "43k")
assert.equal(M.formatCount(1500), "1.5k")
assert.equal(M.formatCountdown(295), "4m 55s")
assert.equal(M.formatCountdown(900), "15m")
assert.equal(M.sanitizeWebUrl("https://dns.local:3000"), "https://dns.local:3000")
assert.equal(M.sanitizeWebUrl("http://dns.local"), "")
assert.equal(M.sanitizeWebUrl("https://user:pass@dns.local"), "")

// 2. Action-bound Pause / Resume confirmation & state-flip safety
const arm5 = M.resolveProtectionConfirm("", true, false, 300)
assert.equal(arm5.execute, false)
assert.equal(arm5.nextArmedKey, "pause:300")
// Clicking a different duration (15m) must re-arm, NEVER execute!
const switch15 = M.resolveProtectionConfirm(arm5.nextArmedKey, true, false, 900)
assert.equal(switch15.execute, false)
assert.equal(switch15.nextArmedKey, "pause:900")
// If live protection flipped to paused before second click, MUST reject & clear!
const flipped = M.resolveProtectionConfirm(arm5.nextArmedKey, false, false, 300)
assert.equal(flipped.execute, false)
assert.equal(flipped.nextArmedKey, "")
// Matching state & key executes
const exec5 = M.resolveProtectionConfirm(arm5.nextArmedKey, true, false, 300)
assert.equal(exec5.execute, true)
assert.equal(exec5.nextArmedKey, "")

// 2b. Action-bound Query Log Allow/Block confirmation & stale-state rejection
const armAllow = M.resolveDomainRuleConfirm("", "ads.example.com", true, "allow")
assert.equal(armAllow.execute, false)
assert.equal(armAllow.nextArmedKey, "rule:ads.example.com:allow")
// Clicking a different domain re-arms instead of executing
const switchDom = M.resolveDomainRuleConfirm(armAllow.nextArmedKey, "track.example.com", true, "allow")
assert.equal(switchDom.execute, false)
assert.equal(switchDom.nextArmedKey, "rule:track.example.com:allow")
// If domain state flipped to allowed before second click, MUST reject & clear
const staleAllow = M.resolveDomainRuleConfirm(armAllow.nextArmedKey, "ads.example.com", false, "allow")
assert.equal(staleAllow.execute, false)
assert.equal(staleAllow.nextArmedKey, "")
// Matching state & key executes
const execAllow = M.resolveDomainRuleConfirm(armAllow.nextArmedKey, "ads.example.com", true, "allow")
assert.equal(execAllow.execute, true)
assert.equal(execAllow.nextArmedKey, "")
// Blocking an already-blocked domain is rejected
const dupBlk = M.resolveDomainRuleConfirm("", "ads.example.com", true, "block")
assert.equal(dupBlk.execute, false)
assert.equal(dupBlk.nextArmedKey, "")
// Blocking an allowed domain arms then executes
const armBlk = M.resolveDomainRuleConfirm("", "api.github.com", false, "block")
assert.equal(armBlk.execute, false)
assert.equal(armBlk.nextArmedKey, "rule:api.github.com:block")
assert.equal(M.resolveDomainRuleConfirm(armBlk.nextArmedKey, "api.github.com", false, "block").execute, true)

// 3. Query filtering, 24h demo sparkline & tooltip neutralization
const demo = M.buildDemoState()
assert.equal(demo.hourly.length, 24)
assert.equal(M.filterQueries(demo.queries, "", "all").length, 5)
assert.equal(M.filterQueries(demo.queries, "", "blocked").length, 3)
assert.equal(M.filterQueries(demo.queries, "", "allowed").length, 2)
assert.equal(M.filterQueries(demo.queries, "icloud", "all").length, 1)

const tip = M.buildBarTooltip(true, demo.server, demo.stats, { enabled: false, pauseRemainingSec: 300 }, {
  title: "DnsLens",
  paused: "%1 · Protection PAUSED (%2 left)",
  hint: "<b>Click</b>"
})
assert.ok(tip.includes("AdGuard Home · Protection PAUSED (5m 00s left)"))
assert.ok(tip.includes("&lt;b&gt;Click&lt;/b&gt;"))

// 4. Static QML safety audit
for (const fname of ["BarWidget.qml", "DnsPanelContent.qml", "DnsLensIcon.qml", "PlainText.qml"]) {
  const src = fs.readFileSync(path.join(ROOT, fname), "utf8")
  assert.ok(!src.includes("IconButton"), `${fname} must not reference non-existent IconButton`)
  assert.ok(!src.includes("pluginSettings"), `${fname} must use setting(...) not pluginSettings`)
  assert.ok(!/\bText\s*\{/.test(src) || fname === "PlainText.qml", `${fname} must use PlainText instead of raw Text`)
}

// 5. 7-locale i18n parity audit
const locales = ["en", "da", "de", "es", "fr", "ja", "pt-BR"]
const enKeys = Object.keys(JSON.parse(fs.readFileSync(path.join(ROOT, "i18n/en.json"), "utf8"))).sort()
for (const loc of locales) {
  const data = JSON.parse(fs.readFileSync(path.join(ROOT, `i18n/${loc}.json`), "utf8"))
  assert.deepEqual(Object.keys(data).sort(), enKeys, `i18n/${loc}.json keys must match en.json`)
  for (const k of enKeys) {
    assert.ok(typeof data[k] === "string" && data[k].trim().length > 0, `i18n/${loc}.json:${k} must be non-empty`)
  }
}

console.log("dns_model_test.mjs: ALL TESTS PASSED")
