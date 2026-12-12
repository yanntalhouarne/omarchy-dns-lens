import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "DnsModel.js" as Model

// 3-tab Unified AdGuard Home + Pi-hole (v6/v5) Cockpit hosted inside KeyboardPanel:
//   1. Overview  — KPI tiles + live Protection card with action-bound 2-click Pause 5m/15m/30m & Resume
//   2. Query Log — searchable Allowed/Blocked DNS query stream
//   3. Top Lists — Top Blocked Domains & Top Clients with visual hit bars
// Plus inline Setup & Pre-Auth TOFU TLS Pinning drawer.
Item {
  id: popup

  required property var strings
  property bool open: false
  property string activeTab: "overview"
  property bool setupOpen: false
  property string barDisplayMode: "icon"
  property bool readOnlyMode: false
  property bool configured: false
  property string savedProvider: "adguard"
  property string savedUrl: ""
  property string savedUsername: ""

  property var serverInfo: ({ provider: "adguard", providerLabel: "AdGuard Home", url: "", hostname: "", version: "" })
  property var protectionInfo: ({ enabled: true, pauseRemainingSec: 0 })
  property var statsInfo: ({ queriesTotal: 0, blockedTotal: 0, blockedPct: 0, avgLatencyMs: 0, blocklistDomains: 0 })
  property var hourlyList: []
  property var queriesList: []
  property var topBlockedList: []
  property var topClientsList: []
  property var untrustedCertInfo: null

  property bool loadingSnapshot: false
  property bool savingConfig: false
  property bool updatingProtection: false
  property bool updatingRule: false
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  property string selectedProvider: "adguard"
  property bool showSecretPlain: false
  property string querySearch: ""
  property string queryFilter: "all" // "all" | "blocked" | "allowed"
  property string armedProtKey: ""
  property string armedRuleKey: ""

  signal tabSelected(string tab)
  signal setupToggled()
  signal barDisplayChanged(string mode)
  signal closeRequested()
  signal refreshRequested()
  signal saveConfigRequested(string provider, string url, string username, string secret)
  signal trustCertRequested()
  signal disconnectRequested()
  signal setProtectionRequested(string serverUrl, int durationSec)
  signal pasteSecretRequested()
  signal domainRuleRequested(string serverUrl, string domain, string action)
  signal openWebRequested(string url)

  implicitWidth: Style.space(556)
  implicitHeight: mainCol.implicitHeight
  readonly property alias defaultFocusTarget: keySink

  readonly property color fg: Commons.Color.popups.text
  readonly property color muted: Commons.Color.muted
  readonly property color accent: Commons.Color.accent
  readonly property color warnCol: Commons.Color.warning
  readonly property color critCol: Commons.Color.urgent
  readonly property color okCol: "#34d399"
  readonly property color cardBg: Qt.rgba(fg.r, fg.g, fg.b, 0.04)
  readonly property color cardBorder: Qt.rgba(fg.r, fg.g, fg.b, 0.11)
  readonly property color inputBg: Qt.rgba(fg.r, fg.g, fg.b, 0.06)

  readonly property bool showSetupDrawer: setupOpen || !configured
  readonly property string displayedServerUrl: String((serverInfo && serverInfo.url) || "")
  readonly property bool protEnabled: !(protectionInfo && protectionInfo.enabled === false)
  readonly property var filteredQueries: Model.filterQueries(queriesList, querySearch, queryFilter)

  onSavedProviderChanged: if (savedProvider) selectedProvider = savedProvider
  onSavedUrlChanged: {
    armedProtKey = ""
    armedRuleKey = ""
    if (savedUrl && !urlInput.text) urlInput.text = savedUrl
  }
  onServerInfoChanged: { armedProtKey = ""; armedRuleKey = "" }
  onSavedUsernameChanged: if (savedUsername && !userInput.text) userInput.text = savedUsername
  onProtectionInfoChanged: armedProtKey = ""
  onQueriesListChanged: armedRuleKey = ""
  onActiveTabChanged: { armedProtKey = ""; armedRuleKey = "" }
  onOpenChanged: if (!open) { armedProtKey = ""; armedRuleKey = "" }

  function applyPastedSecret(val) {
    secretInput.text = String(val || "").slice(0, 512)
  }

  function clearSecretInput() {
    secretInput.text = ""
  }

  function _cardRadius() {
    var cr = Style.cornerRadius
    if (cr <= 0) return Style.space(4)
    return Math.min(cr, Style.space(8))
  }

  function _handleProtClick(intendedEnabled, durationSec) {
    var srvUrl = displayedServerUrl
    var res = Model.resolveProtectionConfirm(armedProtKey, srvUrl, protEnabled, intendedEnabled, durationSec)
    armedProtKey = res.nextArmedKey
    if (res.execute) {
      popup.setProtectionRequested(srvUrl, intendedEnabled ? 0 : durationSec)
    }
  }

  function _handleRuleClick(domain, isBlocked, action) {
    var srvUrl = displayedServerUrl
    var res = Model.resolveDomainRuleConfirm(armedRuleKey, srvUrl, domain, isBlocked, action)
    armedRuleKey = res.nextArmedKey
    if (res.execute) {
      popup.domainRuleRequested(srvUrl, domain, action)
    }
  }

  function _maxHourlyTotal(list) {
    var arr = Model.toArray(list)
    var m = 1
    for (var i = 0; i < arr.length; i++) {
      var t = Number(arr[i] && arr[i].total) || 0
      if (t > m) m = t
    }
    return m
  }

  function _maxCount(list) {
    var arr = Model.toArray(list)
    var m = 1
    for (var i = 0; i < arr.length; i++) {
      var c = Number(arr[i] && arr[i].count) || 0
      if (c > m) m = c
    }
    return m
  }

  Item {
    id: keySink
    focus: popup.open && !urlInput.activeFocus && !userInput.activeFocus && !secretInput.activeFocus && !qSearchInput.activeFocus
    Keys.onPressed: function(event) {
      if (event.key === Qt.Key_Escape) {
        if (popup.armedProtKey || popup.armedRuleKey) { popup.armedProtKey = ""; popup.armedRuleKey = ""; event.accepted = true }
        else { popup.closeRequested(); event.accepted = true }
      } else if (event.key === Qt.Key_1) {
        popup.tabSelected("overview"); event.accepted = true
      } else if (event.key === Qt.Key_2) {
        popup.tabSelected("queries"); event.accepted = true
      } else if (event.key === Qt.Key_3) {
        popup.tabSelected("top"); event.accepted = true
      } else if (event.key === Qt.Key_Slash) {
        popup.tabSelected("queries")
        qSearchInput.forceActiveFocus()
        event.accepted = true
      } else if (event.key === Qt.Key_R && !(event.modifiers & Qt.ControlModifier)) {
        popup.refreshRequested(); event.accepted = true
      }
    }
  }

  Column {
    id: mainCol
    width: parent.width
    spacing: Style.space(8)

    // ==================== HEADER ====================
    RowLayout {
      width: parent.width
      spacing: Style.space(6)

      DnsLensIcon {
        Layout.preferredWidth: Style.space(18)
        Layout.preferredHeight: Style.space(18)
        iconColor: !popup.configured ? popup.fg : (popup.protEnabled ? popup.accent : popup.warnCol)
        Layout.alignment: Qt.AlignVCenter
      }

      Column {
        Layout.fillWidth: true
        Layout.minimumWidth: Style.space(96)
        spacing: 1
        PlainText {
          width: parent.width
          elide: Text.ElideRight
          text: strings.t("plugin.name")
          color: popup.fg
          font.family: Style.font.family
          font.pixelSize: Style.font.body
          font.bold: true
        }
        PlainText {
          width: parent.width
          elide: Text.ElideRight
          text: {
            if (!popup.configured) return strings.t("header.unconfigured")
            var lbl = (popup.serverInfo && popup.serverInfo.providerLabel) || "DNS"
            if (!popup.protEnabled) {
              var cd = Model.formatCountdown(popup.protectionInfo ? popup.protectionInfo.pauseRemainingSec : 0) || "∞"
              return strings.t("header.paused").arg(lbl).arg(cd)
            }
            var pct = (popup.statsInfo && Number(popup.statsInfo.blockedPct)) ? Number(popup.statsInfo.blockedPct) : 0
            return strings.t("header.active").arg(lbl).arg(pct)
          }
          color: popup.protEnabled ? popup.muted : popup.warnCol
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }

      // 3-tab strip
      Rectangle {
        visible: popup.configured && !popup.showSetupDrawer
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        implicitWidth: tabRow.implicitWidth + Style.space(4)
        implicitHeight: Style.space(26)

        Row {
          id: tabRow
          anchors.centerIn: parent
          spacing: Style.space(2)

          Repeater {
            model: [
              { id: "overview", glyph: "󰒃", label: strings.t("tab.overview") },
              { id: "queries", glyph: "󰌱", label: strings.t("tab.queries") },
              { id: "top", glyph: "󰄪", label: strings.t("tab.top") }
            ]
            delegate: Rectangle {
              required property var modelData
              readonly property bool active: popup.activeTab === modelData.id
              radius: Math.max(2, popup._cardRadius() - 2)
              color: active ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : "transparent"
              implicitWidth: tabLblRow.implicitWidth + Style.space(9)
              implicitHeight: Style.space(22)

              Row {
                id: tabLblRow
                anchors.centerIn: parent
                spacing: Style.space(4)
                PlainText { text: modelData.glyph; color: active ? popup.accent : popup.muted; font.family: Style.font.family; font.pixelSize: Style.font.caption; anchors.verticalCenter: parent.verticalCenter }
                PlainText { text: modelData.label; color: active ? popup.fg : popup.muted; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: active; anchors.verticalCenter: parent.verticalCenter }
              }

              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: popup.tabSelected(modelData.id)
              }
            }
          }
        }
      }

      // Inline Icon / Pill toggle
      Rectangle {
        radius: Math.max(2, popup._cardRadius() - 2)
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        implicitWidth: bdTxt.implicitWidth + Style.space(9)
        implicitHeight: Style.space(24)
        PlainText {
          id: bdTxt
          anchors.centerIn: parent
          text: popup.barDisplayMode === "pill" ? strings.t("action.barPill") : strings.t("action.barIcon")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Math.max(9, Style.font.caption - 1)
          font.bold: true
        }
        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: popup.barDisplayChanged(popup.barDisplayMode === "pill" ? "icon" : "pill")
        }
      }

      Button {
        text: ""
        iconText: "󰒓"
        iconSize: Style.font.bodySmall
        bordered: true
        horizontalPadding: Style.space(6)
        verticalPadding: Style.space(3)
        tooltipText: Model.neutralizeMarkup(strings.t("action.setup"))
        foreground: popup.showSetupDrawer ? popup.accent : popup.muted
        accent: popup.accent
        onClicked: popup.setupToggled()
      }

      Button {
        visible: popup.configured
        text: ""
        iconText: "󰑐"
        iconSize: Style.font.bodySmall
        bordered: true
        horizontalPadding: Style.space(6)
        verticalPadding: Style.space(3)
        tooltipText: Model.neutralizeMarkup(strings.t("action.refresh"))
        foreground: popup.loadingSnapshot ? popup.accent : popup.muted
        accent: popup.accent
        onClicked: popup.refreshRequested()
      }
    }

    // ==================== TOAST / ERROR BANNER ====================
    Rectangle {
      visible: Boolean(popup.toastText || popup.lastError)
      width: parent.width
      implicitHeight: bannerTxt.implicitHeight + Style.space(10)
      radius: popup._cardRadius()
      color: (popup.toastIsError || (!popup.toastText && popup.lastError))
        ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.14)
        : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
      border.width: Style.spacing.hairline
      border.color: (popup.toastIsError || (!popup.toastText && popup.lastError))
        ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45)
        : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.45)

      PlainText {
        id: bannerTxt
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.margins: Style.space(8)
        wrapMode: Text.WordWrap
        text: popup.toastText || popup.lastError
        color: popup.fg
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
      }
    }

    // ==================== INLINE SETUP & TOFU PIN DRAWER ====================
    Rectangle {
      visible: popup.showSetupDrawer
      width: parent.width
      implicitHeight: setupCol.implicitHeight + Style.space(18)
      radius: popup._cardRadius()
      color: popup.cardBg
      border.width: Style.spacing.hairline
      border.color: popup.cardBorder

      Column {
        id: setupCol
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Style.space(9)
        spacing: Style.space(7)

        PlainText {
          text: strings.t("setup.title")
          color: popup.fg
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        // Provider selector chips
        Row {
          spacing: Style.space(6)
          Repeater {
            model: [
              { id: "adguard", label: "AdGuard Home" },
              { id: "pihole6", label: "Pi-hole v6" },
              { id: "pihole5", label: "Pi-hole v5" }
            ]
            delegate: Rectangle {
              required property var modelData
              readonly property bool active: popup.selectedProvider === modelData.id
              implicitWidth: prTxt.implicitWidth + Style.space(12)
              implicitHeight: Style.space(24)
              radius: Style.space(4)
              color: active ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : popup.inputBg
              border.width: Style.spacing.hairline
              border.color: active ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55) : popup.cardBorder
              PlainText {
                id: prTxt
                anchors.centerIn: parent
                text: modelData.label
                color: active ? popup.fg : popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                font.bold: active
              }
              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: popup.selectedProvider = modelData.id
              }
            }
          }
        }

        Column {
          width: parent.width
          spacing: Style.space(3)
          PlainText { text: strings.t("setup.urlLabel"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
          Rectangle {
            width: parent.width
            height: Style.space(28)
            radius: Math.max(2, popup._cardRadius() - 2)
            color: popup.inputBg
            border.width: Style.spacing.hairline
            border.color: urlInput.activeFocus ? popup.accent : popup.cardBorder
            TextInput {
              id: urlInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              verticalAlignment: TextInput.AlignVCenter
              color: popup.fg
              selectionColor: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              clip: true
              text: popup.savedUrl
              PlainText {
                visible: !urlInput.text
                anchors.verticalCenter: parent.verticalCenter
                text: strings.t("setup.urlPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }
            }
          }
        }

        Column {
          visible: popup.selectedProvider === "adguard"
          width: parent.width
          spacing: Style.space(3)
          PlainText { text: strings.t("setup.userLabel"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
          Rectangle {
            width: parent.width
            height: Style.space(28)
            radius: Math.max(2, popup._cardRadius() - 2)
            color: popup.inputBg
            border.width: Style.spacing.hairline
            border.color: userInput.activeFocus ? popup.accent : popup.cardBorder
            TextInput {
              id: userInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              verticalAlignment: TextInput.AlignVCenter
              color: popup.fg
              selectionColor: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              clip: true
              text: popup.savedUsername
              PlainText {
                visible: !userInput.text
                anchors.verticalCenter: parent.verticalCenter
                text: strings.t("setup.userPlaceholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }
            }
          }
        }

        Column {
          width: parent.width
          spacing: Style.space(3)
          PlainText { text: strings.t("setup.secretLabel"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
          RowLayout {
            width: parent.width
            spacing: Style.space(5)
            Rectangle {
              Layout.fillWidth: true
              height: Style.space(28)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: secretInput.activeFocus ? popup.accent : popup.cardBorder
              RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Style.space(8)
                anchors.rightMargin: Style.space(6)
                spacing: Style.space(6)
                TextInput {
                  id: secretInput
                  Layout.fillWidth: true
                  color: popup.fg
                  selectionColor: popup.accent
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  echoMode: popup.showSecretPlain ? TextInput.Normal : TextInput.Password
                  maximumLength: 512
                  clip: true
                  Keys.onShortcutOverride: function(event) {
                    if (event.matches(StandardKey.Paste)
                        || (event.key === Qt.Key_V && (event.modifiers & Qt.ControlModifier))
                        || (event.key === Qt.Key_Insert && (event.modifiers & Qt.ShiftModifier))) {
                      event.accepted = true
                    }
                  }
                  Keys.onPressed: function(event) {
                    if (event.matches(StandardKey.Paste)
                        || (event.key === Qt.Key_V && (event.modifiers & Qt.ControlModifier))
                        || (event.key === Qt.Key_Insert && (event.modifiers & Qt.ShiftModifier))) {
                      event.accepted = true
                      popup.pasteSecretRequested()
                    }
                  }
                  MouseArea {
                    anchors.fill: parent
                    acceptedButtons: Qt.MiddleButton | Qt.RightButton
                    onPressed: function(mouse) {
                      mouse.accepted = true
                      if (mouse.button === Qt.MiddleButton) popup.pasteSecretRequested()
                    }
                  }
                  PlainText {
                    visible: !secretInput.text
                    anchors.verticalCenter: parent.verticalCenter
                    text: strings.t("setup.secretPlaceholder")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
                PlainText {
                  text: popup.showSecretPlain ? "󰈉" : "󰈈"
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Style.font.bodySmall
                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: popup.showSecretPlain = !popup.showSecretPlain
                  }
                }
              }
            }
            Button {
              text: strings.t("action.paste")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(3)
              foreground: popup.accent
              accent: popup.accent
              onClicked: popup.pasteSecretRequested()
            }
          }
        }

        PlainText {
          width: parent.width
          wrapMode: Text.WordWrap
          text: strings.t("setup.steps")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Math.max(9, Style.font.caption - 1)
        }

        // TOFU TLS certificate card
        Rectangle {
          visible: Boolean(popup.untrustedCertInfo)
          width: parent.width
          implicitHeight: tlsCol.implicitHeight + Style.space(14)
          radius: Math.max(2, popup._cardRadius() - 2)
          color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.12)
          border.width: Style.spacing.hairline
          border.color: Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.55)

          Column {
            id: tlsCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(7)
            spacing: Style.space(4)

            PlainText { text: strings.t("setup.tlsTitle"); color: popup.warnCol; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: true }
            PlainText { width: parent.width; wrapMode: Text.WordWrap; text: strings.t("setup.tlsBody").arg((popup.untrustedCertInfo && popup.untrustedCertInfo.host) || ""); color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText { width: parent.width; wrapMode: Text.WrapAnywhere; text: "SHA-256: " + ((popup.untrustedCertInfo && popup.untrustedCertInfo.fingerprint) || ""); color: popup.accent; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2); font.bold: true }
            Button {
              text: strings.t("action.trustPin")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(9)
              verticalPadding: Style.space(3)
              foreground: popup.warnCol
              accent: popup.warnCol
              onClicked: popup.trustCertRequested()
            }
          }
        }

        RowLayout {
          width: parent.width
          spacing: Style.space(6)
          Button {
            text: strings.t("action.save")
            fontSize: Style.font.caption
            bordered: true
            horizontalPadding: Style.space(10)
            verticalPadding: Style.space(3)
            foreground: popup.accent
            accent: popup.accent
            enabled: !popup.savingConfig && Boolean(urlInput.text.trim())
            onClicked: popup.saveConfigRequested(popup.selectedProvider, urlInput.text, userInput.text, secretInput.text)
          }
          Button {
            visible: popup.configured
            text: strings.t("action.cancel")
            fontSize: Style.font.caption
            bordered: true
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(3)
            foreground: popup.muted
            accent: popup.accent
            onClicked: popup.setupToggled()
          }
          Item { Layout.fillWidth: true }
          Button {
            visible: popup.configured
            text: strings.t("action.disconnect")
            fontSize: Style.font.caption
            bordered: true
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(3)
            foreground: popup.critCol
            accent: popup.critCol
            onClicked: popup.disconnectRequested()
          }
        }
      }
    }

    // ==================== TAB 1: OVERVIEW ====================
    Column {
      visible: !popup.showSetupDrawer && popup.activeTab === "overview"
      width: parent.width
      spacing: Style.space(7)

      // 4 KPI Cards
      RowLayout {
        width: parent.width
        spacing: Style.space(6)

        Repeater {
          model: [
            { label: strings.t("overview.queries"), value: Model.formatCount(popup.statsInfo ? popup.statsInfo.queriesTotal : 0), col: popup.fg },
            { label: strings.t("overview.blocked"), value: Model.formatCount(popup.statsInfo ? popup.statsInfo.blockedTotal : 0), col: popup.critCol },
            { label: strings.t("overview.ratio"), value: String(Number(popup.statsInfo ? popup.statsInfo.blockedPct : 0)) + "%", col: popup.accent },
            {
              label: strings.t("overview.latency"),
              value: (popup.statsInfo && Number(popup.statsInfo.avgLatencyMs) > 0)
                ? (String(popup.statsInfo.avgLatencyMs) + " ms")
                : Model.formatCount(popup.statsInfo ? popup.statsInfo.blocklistDomains : 0),
              col: popup.okCol
            }
          ]
          delegate: Rectangle {
            required property var modelData
            Layout.fillWidth: true
            Layout.preferredWidth: 1
            implicitHeight: Style.space(52)
            radius: Math.max(2, popup._cardRadius() - 2)
            color: popup.cardBg
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder

            Column {
              anchors.centerIn: parent
              spacing: 2
              PlainText {
                anchors.horizontalCenter: parent.horizontalCenter
                text: modelData.value
                color: modelData.col
                font.family: Style.font.family
                font.pixelSize: Style.font.body + 2
                font.bold: true
              }
              PlainText {
                anchors.horizontalCenter: parent.horizontalCenter
                text: modelData.label
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(8, Style.font.caption - 2)
              }
            }
          }
        }
      }

      // 24h Query Volume Sparkline (AdGuard Home & Pi-hole v6)
      Rectangle {
        visible: Model.toArray(popup.hourlyList).length >= 2
        width: parent.width
        implicitHeight: sparkCol.implicitHeight + Style.space(12)
        radius: Math.max(2, popup._cardRadius() - 2)
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder

        Column {
          id: sparkCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(6)
          spacing: Style.space(5)

          RowLayout {
            width: parent.width
            spacing: Style.space(8)
            PlainText {
              Layout.fillWidth: true
              text: strings.t("overview.history24h")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Math.max(8, Style.font.caption - 2)
              font.bold: true
            }
            Row {
              spacing: Style.space(8)
              Row {
                spacing: Style.space(3)
                Rectangle { width: Style.space(6); height: Style.space(6); radius: 2; color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.45); anchors.verticalCenter: parent.verticalCenter }
                PlainText { text: strings.t("queries.allowed"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2) }
              }
              Row {
                spacing: Style.space(3)
                Rectangle { width: Style.space(6); height: Style.space(6); radius: 2; color: popup.critCol; anchors.verticalCenter: parent.verticalCenter }
                PlainText { text: strings.t("queries.blocked"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2) }
              }
            }
          }

          RowLayout {
            id: sparkRow
            width: parent.width
            height: Style.space(34)
            spacing: Style.space(2)
            readonly property int maxTotal: popup._maxHourlyTotal(popup.hourlyList)

            Repeater {
              model: Model.toArray(popup.hourlyList).slice(-24)
              delegate: Item {
                required property var modelData
                Layout.fillWidth: true
                Layout.fillHeight: true

                Rectangle {
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.bottom: parent.bottom
                  height: Math.max(2, Math.round(parent.height * Math.min(1, (Number(modelData && modelData.total) || 0) / sparkRow.maxTotal)))
                  radius: 2
                  color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.36)
                }
                Rectangle {
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.bottom: parent.bottom
                  height: (Number(modelData && modelData.blocked) || 0) > 0
                    ? Math.max(2, Math.round(parent.height * Math.min(1, (Number(modelData.blocked) || 0) / sparkRow.maxTotal)))
                    : 0
                  radius: 2
                  color: popup.critCol
                }
              }
            }
          }
        }
      }

      // Live Protection Status & Guarded Pause/Resume Card
      Rectangle {
        width: parent.width
        implicitHeight: protCol.implicitHeight + Style.space(16)
        radius: popup._cardRadius()
        color: popup.protEnabled
          ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.07)
          : Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.11)
        border.width: Style.spacing.hairline
        border.color: popup.protEnabled
          ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.35)
          : Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.55)

        Column {
          id: protCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(7)

          RowLayout {
            width: parent.width
            spacing: Style.space(7)
            Rectangle {
              width: Style.space(8)
              height: Style.space(8)
              radius: height / 2
              color: popup.protEnabled ? popup.okCol : popup.warnCol
            }
            PlainText {
              Layout.fillWidth: true
              text: popup.protEnabled
                ? strings.t("overview.statusActive")
                : strings.t("overview.statusPaused").arg(Model.formatCountdown(popup.protectionInfo ? popup.protectionInfo.pauseRemainingSec : 0) || "∞")
              color: popup.protEnabled ? popup.okCol : popup.warnCol
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
            }
            Button {
              visible: Boolean(popup.serverInfo && popup.serverInfo.url)
              text: strings.t("action.webUi")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(1)
              foreground: popup.muted
              accent: popup.accent
              onClicked: popup.openWebRequested(popup.serverInfo.url)
            }
          }

          PlainText {
            visible: popup.readOnlyMode
            text: strings.t("overview.readOnly")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Math.max(8, Style.font.caption - 1)
          }

          RowLayout {
            visible: !popup.readOnlyMode
            width: parent.width
            spacing: Style.space(6)

            // When active: show 5m / 15m / 30m guarded pause buttons
            Repeater {
              model: popup.protEnabled
                ? [
                    { dur: 300, mins: 5, label: strings.t("action.pause5m") },
                    { dur: 900, mins: 15, label: strings.t("action.pause15m") },
                    { dur: 1800, mins: 30, label: strings.t("action.pause30m") }
                  ]
                : []
              delegate: Button {
                required property var modelData
                readonly property bool armed: popup.armedProtKey === Model.protectionConfirmKey(popup.displayedServerUrl, false, modelData.dur)
                text: armed ? strings.t("action.confirmPause").arg(modelData.mins) : modelData.label
                fontSize: Math.max(9, Style.font.caption - 1)
                bordered: true
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(2)
                foreground: armed ? popup.warnCol : popup.fg
                accent: armed ? popup.warnCol : popup.accent
                enabled: !popup.updatingProtection
                onClicked: popup._handleProtClick(false, modelData.dur)
              }
            }

            // When paused: show guarded Resume button
            Button {
              visible: !popup.protEnabled
              readonly property bool armed: popup.armedProtKey === Model.protectionConfirmKey(popup.displayedServerUrl, true, 0)
              text: armed ? strings.t("action.confirmResume") : strings.t("action.resume")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(10)
              verticalPadding: Style.space(2)
              foreground: armed ? popup.okCol : popup.accent
              accent: popup.okCol
              enabled: !popup.updatingProtection
              onClicked: popup._handleProtClick(true, 0)
            }

            Button {
              visible: Boolean(popup.armedProtKey)
              text: strings.t("action.cancel")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(2)
              foreground: popup.muted
              accent: popup.accent
              onClicked: popup.armedProtKey = ""
            }

            Item { Layout.fillWidth: true }
          }
        }
      }
    }

    // ==================== TAB 2: QUERY LOG ====================
    Column {
      visible: !popup.showSetupDrawer && popup.activeTab === "queries"
      width: parent.width
      spacing: Style.space(6)

      RowLayout {
        width: parent.width
        spacing: Style.space(5)

        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(26)
          radius: Math.max(2, popup._cardRadius() - 2)
          color: popup.inputBg
          border.width: Style.spacing.hairline
          border.color: qSearchInput.activeFocus ? popup.accent : popup.cardBorder
          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            spacing: Style.space(6)
            PlainText { text: "󰍉"; color: popup.muted; font.family: Style.font.family; font.pixelSize: Style.font.caption }
            TextInput {
              id: qSearchInput
              Layout.fillWidth: true
              color: popup.fg
              selectionColor: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              clip: true
              onTextChanged: popup.querySearch = text
              PlainText {
                visible: !qSearchInput.text
                text: strings.t("queries.placeholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }
            }
          }
        }

        Repeater {
          model: [
            { id: "all", label: strings.t("queries.all") },
            { id: "blocked", label: strings.t("queries.blocked") },
            { id: "allowed", label: strings.t("queries.allowed") }
          ]
          delegate: Rectangle {
            required property var modelData
            readonly property bool active: popup.queryFilter === modelData.id
            implicitWidth: qfTxt.implicitWidth + Style.space(10)
            implicitHeight: Style.space(26)
            radius: Math.max(2, popup._cardRadius() - 2)
            color: active ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : popup.cardBg
            border.width: Style.spacing.hairline
            border.color: active ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55) : popup.cardBorder
            PlainText { id: qfTxt; anchors.centerIn: parent; text: modelData.label; color: active ? popup.fg : popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: active }
            MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: popup.queryFilter = modelData.id }
          }
        }
      }

      Rectangle {
        visible: popup.filteredQueries.length === 0
        width: parent.width
        implicitHeight: Style.space(52)
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        PlainText {
          anchors.centerIn: parent
          text: Model.toArray(popup.queriesList).length === 0 ? strings.t("queries.empty") : strings.t("queries.noMatch")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }

      Flickable {
        visible: popup.filteredQueries.length > 0
        width: parent.width
        height: Math.min(Style.space(240), qCol.implicitHeight)
        contentHeight: qCol.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
          id: qCol
          width: parent.width
          spacing: Style.space(4)

          Repeater {
            model: popup.filteredQueries.slice(0, 25)
            delegate: Rectangle {
              id: qRow
              required property var modelData
              readonly property color stCol: modelData.blocked ? popup.critCol : popup.okCol
              readonly property string ruleAction: modelData.blocked ? "allow" : "block"
              readonly property bool ruleArmed: popup.armedRuleKey === Model.domainRuleConfirmKey(popup.displayedServerUrl, modelData.domain, ruleAction)
              width: qCol.width
              height: Style.space(36)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: modelData.blocked ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.06) : popup.cardBg
              border.width: Style.spacing.hairline
              border.color: modelData.blocked ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.28) : popup.cardBorder

              RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Style.space(8)
                anchors.rightMargin: Style.space(8)
                spacing: Style.space(6)

                Rectangle {
                  radius: Style.space(3)
                  color: Qt.rgba(qRow.stCol.r, qRow.stCol.g, qRow.stCol.b, 0.16)
                  implicitWidth: qStTxt.implicitWidth + Style.space(7)
                  implicitHeight: Style.space(16)
                  PlainText { id: qStTxt; anchors.centerIn: parent; text: qRow.modelData.blocked ? "BLK" : "OK"; color: qRow.stCol; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2); font.bold: true }
                }

                Column {
                  Layout.fillWidth: true
                  spacing: 0
                  PlainText { width: parent.width; elide: Text.ElideRight; text: qRow.modelData.domain; color: popup.fg; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: true }
                  PlainText { width: parent.width; elide: Text.ElideRight; text: qRow.modelData.client + " · " + qRow.modelData.type; color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2) }
                }

                PlainText {
                  visible: Boolean(qRow.modelData.time)
                  text: qRow.modelData.time
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(8, Style.font.caption - 2)
                }

                Button {
                  visible: !popup.readOnlyMode && Boolean(qRow.modelData.domain)
                  text: qRow.ruleArmed
                    ? (qRow.modelData.blocked ? strings.t("action.confirmAllow") : strings.t("action.confirmBlock"))
                    : (qRow.modelData.blocked ? strings.t("action.allow") : strings.t("action.block"))
                  fontSize: Math.max(8, Style.font.caption - 2)
                  bordered: true
                  horizontalPadding: Style.space(6)
                  verticalPadding: Style.space(1)
                  foreground: qRow.ruleArmed
                    ? (qRow.modelData.blocked ? popup.okCol : popup.critCol)
                    : (qRow.modelData.blocked ? popup.okCol : popup.muted)
                  accent: qRow.modelData.blocked ? popup.okCol : popup.critCol
                  enabled: !popup.updatingRule
                  onClicked: popup._handleRuleClick(qRow.modelData.domain, Boolean(qRow.modelData.blocked), qRow.ruleAction)
                }
              }
            }
          }
        }
      }
    }

    // ==================== TAB 3: TOP LISTS ====================
    Column {
      visible: !popup.showSetupDrawer && popup.activeTab === "top"
      width: parent.width
      spacing: Style.space(7)

      PlainText { text: strings.t("top.blockedDomains"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }

      Column {
        width: parent.width
        spacing: Style.space(4)
        readonly property int maxVal: popup._maxCount(popup.topBlockedList)
        Repeater {
          model: Model.toArray(popup.topBlockedList).slice(0, 4)
          delegate: Column {
            required property var modelData
            width: parent.width
            spacing: 2
            RowLayout {
              width: parent.width
              PlainText { Layout.fillWidth: true; elide: Text.ElideRight; text: modelData.name; color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
              PlainText { text: Model.formatCount(modelData.count); color: popup.critCol; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }
            }
            Rectangle {
              width: parent.width
              height: Style.space(4)
              radius: height / 2
              color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)
              Rectangle {
                width: Math.max(height, parent.width * Math.min(1, (Number(modelData.count) || 0) / parent.parent.parent.maxVal))
                height: parent.height
                radius: height / 2
                color: popup.critCol
              }
            }
          }
        }
      }

      PlainText { text: strings.t("top.clients"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }

      Column {
        width: parent.width
        spacing: Style.space(4)
        readonly property int maxVal: popup._maxCount(popup.topClientsList)
        Repeater {
          model: Model.toArray(popup.topClientsList).slice(0, 4)
          delegate: Column {
            required property var modelData
            width: parent.width
            spacing: 2
            RowLayout {
              width: parent.width
              PlainText { Layout.fillWidth: true; elide: Text.ElideRight; text: modelData.name; color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
              PlainText { text: Model.formatCount(modelData.count); color: popup.accent; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }
            }
            Rectangle {
              width: parent.width
              height: Style.space(4)
              radius: height / 2
              color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)
              Rectangle {
                width: Math.max(height, parent.width * Math.min(1, (Number(modelData.count) || 0) / parent.parent.parent.maxVal))
                height: parent.height
                radius: height / 2
                color: popup.accent
              }
            }
          }
        }
      }
    }
  }
}
