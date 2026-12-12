import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "DnsModel.js" as Model

// DnsLens: Unified AdGuard Home & Pi-hole (v6/v5) cockpit for Omarchy.
BarWidget {
  id: root

  property bool popupOpen: false
  property string activeTab: "overview" // "overview" | "queries" | "top"
  property bool setupOpen: false
  property bool demoMode: false
  property string previewBarDisplay: ""

  readonly property string barDisplayMode: previewBarDisplay || String(setting("barDisplay", "icon") || "icon")
  readonly property int refreshIntervalSec: Math.max(10, Math.min(300, Math.round(Number(setting("refreshIntervalSec", 20)) || 20)))
  readonly property bool readOnlyMode: setting("readOnlyMode", false) === true

  property bool configured: false
  property bool pollSuppressed: false
  property string savedProvider: "adguard"
  property string savedUrl: ""
  property string savedUsername: ""
  property bool hasSavedSecret: false

  property var serverInfo: ({ provider: "adguard", providerLabel: "AdGuard Home", url: "", hostname: "", version: "" })
  property var protectionInfo: ({ enabled: true, pauseRemainingSec: 0 })
  property var statsInfo: ({ queriesTotal: 0, blockedTotal: 0, blockedPct: 0, avgLatencyMs: 0, blocklistDomains: 0 })
  property var queriesList: []
  property var topBlockedList: []
  property var topClientsList: []
  property var untrustedCertInfo: null

  property string pendingProvider: "adguard"
  property string pendingUrl: ""
  property string pendingUser: ""
  property string pendingSecret: ""

  property bool loadingSnapshot: false
  property bool savingConfig: false
  property bool updatingProtection: false
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  readonly property var demoData: demoMode ? Model.buildDemoState() : null
  readonly property bool effectiveConfigured: (demoMode && demoData) ? demoData.configured : configured
  readonly property var effectiveServer: (demoMode && demoData) ? demoData.server : serverInfo
  readonly property var effectiveProtection: (demoMode && demoData) ? demoData.protection : protectionInfo
  readonly property var effectiveStats: (demoMode && demoData) ? demoData.stats : statsInfo
  readonly property var effectiveQueries: (demoMode && demoData) ? demoData.queries : queriesList
  readonly property var effectiveTopBlocked: (demoMode && demoData) ? demoData.topBlocked : topBlockedList
  readonly property var effectiveTopClients: (demoMode && demoData) ? demoData.topClients : topClientsList

  readonly property bool isPaused: effectiveConfigured && effectiveProtection && effectiveProtection.enabled === false
  readonly property string barState: Model.computeBarState(effectiveConfigured, effectiveProtection, Boolean(lastError && !demoMode))
  readonly property bool showBarPill: (barDisplayMode === "pill" || isPaused) && !vertical && effectiveConfigured

  readonly property string pluginDir: {
    var u = String(Qt.resolvedUrl("."))
    if (u.indexOf("file://") === 0) u = u.slice(7)
    return u.replace(/\/+$/, "")
  }
  readonly property string helperPath: pluginDir + "/helpers/dns_helper.py"

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n").toString()
  }

  function _showToast(msg, isErr) {
    toastText = Model.truncateText(msg, 140)
    toastIsError = Boolean(isErr)
    if (toastText) toastTimer.restart()
  }

  function _persistPatch(patch) {
    var next = Model.mergeInlineSettings(root.settings, patch)
    next.id = root.moduleName
    root.settings = next
    if (root.bar && root.bar.shell && typeof root.bar.shell.updateEntryInline === "function") {
      root.bar.shell.updateEntryInline(root.moduleName, next)
    }
  }

  function setBarDisplay(mode) {
    var next = mode === "pill" ? "pill" : "icon"
    if (demoMode) {
      previewBarDisplay = next
      return
    }
    _persistPatch({ barDisplay: next })
  }

  function _applySnapshotData(d) {
    root.configured = Boolean(d.configured)
    if (d.server) {
      root.serverInfo = d.server
      if (d.server.provider) root.savedProvider = String(d.server.provider)
      if (d.server.url) root.savedUrl = String(d.server.url)
    }
    if (d.protection) root.protectionInfo = d.protection
    if (d.stats) root.statsInfo = d.stats
    root.queriesList = d.queries || []
    root.topBlockedList = d.topBlocked || []
    root.topClientsList = d.topClients || []
    root.lastError = ""
    root.untrustedCertInfo = null
  }

  function open(tab) {
    if (tab) activeTab = tab
    popupOpen = true
    if (!demoMode) {
      if (!configured) setupOpen = true
      refreshSnapshot(true)
    }
  }

  function close() {
    popupOpen = false
    pendingSecret = ""
  }

  function checkStatus() {
    if (demoMode || statusProc.running) return
    statusProc.buf = ""
    statusProc.command = ["python3", "-B", helperPath, "status"]
    statusProc.running = true
  }

  function refreshSnapshot(full) {
    if (demoMode || !configured || pollSuppressed || snapshotProc.running) return
    loadingSnapshot = true
    snapshotProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "snapshot"]
    if (full) cmd.push("--full")
    snapshotProc.command = cmd
    snapshotProc.running = true
    snapshotWatchdog.restart()
  }

  function saveConfig(provider, url, username, secret, pinnedSha256) {
    if (demoMode || saveProc.running) return
    savingConfig = true
    lastError = ""
    pendingProvider = String(provider || "adguard")
    pendingUrl = String(url || "").trim()
    pendingUser = String(username || "").trim()
    pendingSecret = String(secret || "").trim()
    saveProc.buf = ""
    saveProc.payload = JSON.stringify({
      provider: pendingProvider,
      url: pendingUrl,
      username: pendingUser,
      secret: pendingSecret,
      pinnedCertSha256: String(pinnedSha256 || "")
    }) + "\n"
    saveProc.stdinEnabled = true
    saveProc.command = ["python3", "-B", helperPath, "save-config"]
    saveProc.running = true
    saveWatchdog.restart()
  }

  function trustAndPinCert() {
    if (!untrustedCertInfo || !untrustedCertInfo.sha256) return
    saveConfig(pendingProvider || savedProvider, pendingUrl || savedUrl, pendingUser || savedUsername, pendingSecret, untrustedCertInfo.sha256)
  }

  function disconnectServer() {
    if (demoMode || clearProc.running) return
    clearProc.buf = ""
    clearProc.command = ["python3", "-B", helperPath, "clear-config"]
    clearProc.running = true
  }

  function setProtection(durationSec) {
    if (readOnlyMode) return
    var d = Math.round(Number(durationSec) || 0)
    if (demoMode) {
      if (d === 0) {
        _showToast(strings.t("toast.resumed"), false)
      } else {
        _showToast(strings.t("toast.paused").arg(Math.round(d / 60)), false)
      }
      return
    }
    if (protProc.running) return
    updatingProtection = true
    lastError = ""
    protProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "set-protection", "--duration", String(d)]
    if (readOnlyMode) cmd.push("--read-only")
    protProc.command = cmd
    protProc.running = true
    protWatchdog.restart()
  }

  function openWebUrl(rawUrl) {
    var url = Model.sanitizeWebUrl(rawUrl)
    if (!url) return
    if (demoMode) {
      _showToast(url, false)
      return
    }
    Quickshell.execDetached(["xdg-open", url])
  }

  Component.onCompleted: {
    if (!demoMode) checkStatus()
  }

  Component.onDestruction: {
    snapshotWatchdog.stop()
    saveWatchdog.stop()
    protWatchdog.stop()
    if (statusProc.running) statusProc.running = false
    if (snapshotProc.running) snapshotProc.running = false
    if (saveProc.running) { saveProc.payload = ""; saveProc.stdinEnabled = false; saveProc.running = false }
    if (clearProc.running) clearProc.running = false
    if (protProc.running) protProc.running = false
  }

  Timer {
    id: pollTimer
    interval: root.refreshIntervalSec * 1000
    repeat: true
    running: !root.demoMode && root.configured && !root.pollSuppressed
    onTriggered: root.refreshSnapshot(root.popupOpen)
  }

  Timer {
    id: pauseTickTimer
    interval: 1000
    repeat: true
    running: !root.demoMode && root.isPaused && Number(root.protectionInfo.pauseRemainingSec) > 0
    onTriggered: {
      var cur = Number(root.protectionInfo.pauseRemainingSec) || 0
      if (cur <= 1) {
        root.protectionInfo = ({ enabled: false, pauseRemainingSec: 0 })
        root.refreshSnapshot(root.popupOpen)
      } else {
        root.protectionInfo = ({ enabled: false, pauseRemainingSec: cur - 1 })
      }
    }
  }

  Timer {
    id: snapshotWatchdog
    interval: 15000
    onTriggered: {
      if (snapshotProc.running) {
        snapshotProc.running = false
        snapshotProc.buf = ""
        root.loadingSnapshot = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: saveWatchdog
    interval: 15000
    onTriggered: {
      if (saveProc.running) {
        saveProc.payload = ""
        saveProc.stdinEnabled = false
        saveProc.running = false
        saveProc.buf = ""
        root.savingConfig = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: protWatchdog
    interval: 15000
    onTriggered: {
      if (protProc.running) {
        protProc.running = false
        protProc.buf = ""
        root.updatingProtection = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: toastTimer
    interval: 3200
    onTriggered: {
      root.toastText = ""
      root.toastIsError = false
    }
  }

  Process {
    id: statusProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { statusProc.buf += line } }
    onExited: function() {
      if (!statusProc.buf) return
      try {
        var d = JSON.parse(statusProc.buf)
        if (!d) return
        root.configured = Boolean(d.configured)
        root.savedProvider = String(d.provider || "adguard")
        root.savedUrl = String(d.url || "")
        root.savedUsername = String(d.username || "")
        root.hasSavedSecret = Boolean(d.hasSecret)
        if (d.warning) root.lastError = String(d.warning)
        if (root.configured) root.refreshSnapshot(false)
      } catch (e) {}
    }
  }

  Process {
    id: snapshotProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { snapshotProc.buf += line } }
    onExited: function() {
      snapshotWatchdog.stop()
      root.loadingSnapshot = false
      if (!snapshotProc.buf) return
      try {
        var d = JSON.parse(snapshotProc.buf)
        if (!d) return
        if (d.ok) {
          root._applySnapshotData(d)
        } else {
          if (d.tlsUntrusted && d.certInfo) {
            root.untrustedCertInfo = d.certInfo
            root.setupOpen = true
          }
          root.lastError = String(d.error || strings.t("error.requestFailed"))
        }
      } catch (e) {}
    }
  }

  Process {
    id: saveProc
    property string buf: ""
    property string payload: ""
    stdout: SplitParser { onRead: function(line) { saveProc.buf += line } }
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function() {
      saveWatchdog.stop()
      root.savingConfig = false
      if (!saveProc.buf) {
        root.lastError = strings.t("error.requestFailed")
        return
      }
      try {
        var d = JSON.parse(saveProc.buf)
        if (!d) return
        if (d.ok) {
          var wasPinned = Boolean(root.untrustedCertInfo)
          root.pollSuppressed = false
          root._applySnapshotData(d)
          root.savedUsername = root.pendingUser
          root.hasSavedSecret = true
          root.pendingSecret = ""
          root.setupOpen = false
          var host = (d.server && d.server.hostname) || root.savedUrl
          root._showToast(wasPinned ? strings.t("toast.pinned").arg(host) : strings.t("toast.saved").arg(host), false)
        } else if (d.tlsUntrusted && d.certInfo) {
          root.untrustedCertInfo = d.certInfo
          root.lastError = ""
        } else {
          root.untrustedCertInfo = null
          root.lastError = String(d.error || strings.t("error.requestFailed"))
        }
      } catch (e) {
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Process {
    id: clearProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { clearProc.buf += line } }
    onExited: function(code) {
      var d = null
      try { d = JSON.parse(clearProc.buf || "{}") } catch (e) {}
      if (code === 0 && d && d.ok) {
        root.configured = false
        root.pollSuppressed = false
        root.savedUrl = ""
        root.savedUsername = ""
        root.hasSavedSecret = false
        root.pendingUrl = ""
        root.pendingSecret = ""
        root.untrustedCertInfo = null
        root.serverInfo = ({ provider: "adguard", providerLabel: "AdGuard Home", url: "", hostname: "", version: "" })
        root.protectionInfo = ({ enabled: true, pauseRemainingSec: 0 })
        root.statsInfo = ({ queriesTotal: 0, blockedTotal: 0, blockedPct: 0, avgLatencyMs: 0, blocklistDomains: 0 })
        root.queriesList = []
        root.topBlockedList = []
        root.topClientsList = []
        root.lastError = ""
        root.setupOpen = true
        root._showToast(strings.t("toast.disconnected"), false)
      } else {
        root.pollSuppressed = true
        root.lastError = (d && d.error) ? String(d.error) : strings.t("error.requestFailed")
      }
    }
  }

  Process {
    id: protProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { protProc.buf += line } }
    onExited: function(code) {
      protWatchdog.stop()
      root.updatingProtection = false
      var d = null
      try { d = JSON.parse(protProc.buf || "{}") } catch (e) {}
      if (code === 0 && d && d.ok) {
        root._applySnapshotData(d)
        var dur = Number(d.changedDurationSec) || 0
        if (dur === 0) root._showToast(strings.t("toast.resumed"), false)
        else root._showToast(strings.t("toast.paused").arg(Math.round(dur / 60)), false)
      } else {
        if (d && d.tlsUntrusted && d.certInfo) {
          root.untrustedCertInfo = d.certInfo
          root.setupOpen = true
        }
        root.lastError = (d && d.error) ? String(d.error) : strings.t("error.requestFailed")
      }
    }
  }

  // ==================== COMPACT / PILL BAR INDICATOR ====================
  WidgetButton {
    id: button
    bar: root.bar
    text: ""
    labelVisible: false
    hasVisualContent: true
    fixedWidth: root.vertical ? -1 : Math.ceil(barContent.implicitWidth + (root.showBarPill ? Style.spaceReal(12) : Style.spaceReal(9)))
    fixedHeight: root.vertical ? Math.ceil(barContent.implicitHeight + Style.spaceReal(7)) : -1
    tooltipText: Model.buildBarTooltip(root.effectiveConfigured, root.effectiveServer, root.effectiveStats, root.effectiveProtection, {
      title: strings.t("plugin.name"),
      unconfigured: strings.t("tooltip.unconfigured"),
      active: strings.t("tooltip.active"),
      paused: strings.t("tooltip.paused"),
      hint: strings.t("tooltip.hint")
    })

    onPressed: function(mouseButton) {
      if (mouseButton === Qt.MiddleButton) {
        root.refreshSnapshot(true)
      } else if (mouseButton === Qt.RightButton) {
        if (root.popupOpen && root.activeTab === "queries") root.close()
        else root.open("queries")
      } else {
        if (root.popupOpen) root.close()
        else root.open("overview")
      }
    }

    Item {
      id: barContent
      anchors.centerIn: parent
      implicitWidth: root.showBarPill ? dnsPill.implicitWidth : barIcon.width
      implicitHeight: root.showBarPill ? dnsPill.implicitHeight : barIcon.height

      readonly property color stateCol: {
        if (root.barState === "critical") return Commons.Color.urgent
        if (root.barState === "paused") return Commons.Color.warning
        if (root.barState === "ok") return Commons.Color.accent
        return root.bar ? root.bar.barForeground : Commons.Color.foreground
      }

      DnsLensIcon {
        id: barIcon
        visible: !root.showBarPill
        anchors.centerIn: parent
        width: Math.max(15, Math.round(Style.font.body + 2))
        height: width
        iconColor: barContent.stateCol
      }

      Rectangle {
        id: dnsPill
        visible: root.showBarPill
        anchors.centerIn: parent
        radius: Math.min(Style.cornerRadius > 0 ? Style.cornerRadius : Style.space(4), Style.space(6))
        color: Qt.rgba(barContent.stateCol.r, barContent.stateCol.g, barContent.stateCol.b, 0.16)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(barContent.stateCol.r, barContent.stateCol.g, barContent.stateCol.b, 0.55)
        implicitWidth: pillRow.implicitWidth + Style.space(10)
        implicitHeight: Style.space(20)

        Row {
          id: pillRow
          anchors.centerIn: parent
          spacing: Style.space(4)

          DnsLensIcon {
            width: Math.max(13, Math.round(Style.font.bodySmall + 2))
            height: width
            iconColor: barContent.stateCol
            anchors.verticalCenter: parent.verticalCenter
          }

          PlainText {
            text: {
              if (root.isPaused) {
                var cd = Model.formatCountdown(root.effectiveProtection ? root.effectiveProtection.pauseRemainingSec : 0)
                return strings.t("bar.paused").arg(cd || "∞")
              }
              var pct = (root.effectiveStats && Number(root.effectiveStats.blockedPct)) ? Number(root.effectiveStats.blockedPct) : 0
              return strings.t("bar.blockedPct").arg(Math.round(pct))
            }
            color: root.bar ? root.bar.barForeground : Commons.Color.foreground
            font.family: root.bar ? root.bar.fontFamily : Style.font.family
            font.pixelSize: Math.max(10, Math.round(Style.font.bodySmall))
            font.bold: true
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }
    }
  }

  // ==================== 3-TAB KEYBOARD DASHBOARD PANEL ====================
  KeyboardPanel {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    focusTarget: panel.defaultFocusTarget
    contentWidth: popup.fittedContentWidth(Style.space(556))
    contentHeight: popup.fittedContentHeight(panel.implicitHeight)

    DnsPanelContent {
      id: panel
      width: parent.width
      open: root.popupOpen
      strings: strings
      activeTab: root.activeTab
      setupOpen: root.setupOpen
      barDisplayMode: root.barDisplayMode
      readOnlyMode: root.readOnlyMode
      configured: root.effectiveConfigured
      savedProvider: root.savedProvider
      savedUrl: root.savedUrl
      savedUsername: root.savedUsername
      serverInfo: root.effectiveServer
      protectionInfo: root.effectiveProtection
      statsInfo: root.effectiveStats
      queriesList: root.effectiveQueries
      topBlockedList: root.effectiveTopBlocked
      topClientsList: root.effectiveTopClients
      untrustedCertInfo: root.untrustedCertInfo
      loadingSnapshot: root.loadingSnapshot
      savingConfig: root.savingConfig
      updatingProtection: root.updatingProtection
      lastError: root.lastError
      toastText: root.toastText
      toastIsError: root.toastIsError

      onTabSelected: function(tab) { root.activeTab = tab; root.setupOpen = false }
      onSetupToggled: function() { root.setupOpen = !root.setupOpen }
      onBarDisplayChanged: function(mode) { root.setBarDisplay(mode) }
      onCloseRequested: root.close()
      onRefreshRequested: root.refreshSnapshot(true)
      onSaveConfigRequested: function(prov, u, usr, sec) { root.saveConfig(prov, u, usr, sec, "") }
      onTrustCertRequested: root.trustAndPinCert()
      onDisconnectRequested: root.disconnectServer()
      onSetProtectionRequested: function(dur) { root.setProtection(dur) }
      onOpenWebRequested: function(u) { root.openWebUrl(u) }
    }
  }
}
