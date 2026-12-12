import QtQuick

// Crisp monochrome/status-tinted DNS shield-filter icon rendered via Canvas.
Item {
  id: root
  property color iconColor: "#e8edf6"
  property real strokeRatio: 0.095

  implicitWidth: 16
  implicitHeight: 16

  onIconColorChanged: canvas.requestPaint()
  onWidthChanged: canvas.requestPaint()
  onHeightChanged: canvas.requestPaint()

  Canvas {
    id: canvas
    anchors.fill: parent
    antialiasing: true
    renderTarget: Canvas.FramebufferObject

    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      var w = width
      var h = height
      if (w <= 0 || h <= 0) return

      var s = Math.min(w, h)
      var ox = (w - s) * 0.5
      var oy = (h - s) * 0.5
      var lw = Math.max(1.25, s * root.strokeRatio)

      ctx.strokeStyle = root.iconColor
      ctx.fillStyle = root.iconColor
      ctx.lineWidth = lw
      ctx.lineCap = "round"
      ctx.lineJoin = "round"

      // DNS filter funnel silhouette with protective top rim
      ctx.beginPath()
      ctx.moveTo(ox + s * 0.14, oy + s * 0.18)
      ctx.lineTo(ox + s * 0.86, oy + s * 0.18)
      ctx.lineTo(ox + s * 0.58, oy + s * 0.54)
      ctx.lineTo(ox + s * 0.58, oy + s * 0.84)
      ctx.lineTo(ox + s * 0.42, oy + s * 0.76)
      ctx.lineTo(ox + s * 0.42, oy + s * 0.54)
      ctx.closePath()
      ctx.stroke()

      // Small signal dots above funnel representing incoming DNS queries
      var dotR = Math.max(0.95, s * 0.055)
      var dots = [0.34, 0.50, 0.66]
      for (var i = 0; i < dots.length; i++) {
        ctx.beginPath()
        ctx.arc(ox + s * dots[i], oy + s * 0.31, dotR, 0, Math.PI * 2)
        ctx.fill()
      }
    }
  }
}
