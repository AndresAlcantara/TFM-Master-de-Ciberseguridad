// Dibuja el icono de auditor807 (1024x1024) y lo guarda como PNG.
import AppKit

let salida = CommandLine.arguments[1]
let S: CGFloat = 1024
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(S), pixelsHigh: Int(S),
                           bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                           colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext

func c(_ hex: UInt32, _ a: CGFloat = 1) -> CGColor {
    CGColor(red: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: a)
}
func degradado(_ a: CGColor, _ b: CGColor) -> CGGradient {
    CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: [a, b] as CFArray, locations: [0, 1])!
}

// --- Fondo: cuadrado redondeado según la rejilla de iconos de macOS (824 px, margen 100)
let fondo = CGRect(x: 100, y: 100, width: 824, height: 824)
let rutaFondo = CGPath(roundedRect: fondo, cornerWidth: 185, cornerHeight: 185, transform: nil)

ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: c(0x000000, 0.35))
ctx.addPath(rutaFondo); ctx.setFillColor(c(0x0b1f3a)); ctx.fillPath()
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(rutaFondo); ctx.clip()
ctx.drawLinearGradient(degradado(c(0x1d4f86), c(0x0a1a33)),
                       start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])

// --- Tráfico de red: líneas horizontales con paquetes
let filas: [CGFloat] = [330, 470, 610, 750]
for (i, y) in filas.enumerated() {
    ctx.setStrokeColor(c(0x5fa8ff, 0.22)); ctx.setLineWidth(6)
    ctx.move(to: CGPoint(x: 100, y: y)); ctx.addLine(to: CGPoint(x: 924, y: y)); ctx.strokePath()
    var x: CGFloat = 130 + CGFloat(i % 2) * 55
    while x < 924 {
        let w: CGFloat = (Int(x) / 7) % 3 == 0 ? 58 : 34
        let r = CGRect(x: x, y: y - 11, width: w, height: 22)
        ctx.addPath(CGPath(roundedRect: r, cornerWidth: 11, cornerHeight: 11, transform: nil))
        ctx.setFillColor(c(0x7cc0ff, 0.40)); ctx.fillPath()
        x += w + 60
    }
}

// --- Escudo
func escudo(escala k: CGFloat) -> CGPath {
    let p = CGMutablePath()
    let cx: CGFloat = 512, top: CGFloat = 800, bot: CGFloat = 210, w: CGFloat = 300 * k
    let t = top - (1 - k) * 280, b = bot + (1 - k) * 400
    p.move(to: CGPoint(x: cx, y: t))
    p.addCurve(to: CGPoint(x: cx + w, y: t - 75 * k),
               control1: CGPoint(x: cx + 100 * k, y: t - 50 * k), control2: CGPoint(x: cx + 200 * k, y: t - 70 * k))
    p.addCurve(to: CGPoint(x: cx, y: b),
               control1: CGPoint(x: cx + w + 10 * k, y: t - 330 * k), control2: CGPoint(x: cx + 170 * k, y: b + 90 * k))
    p.addCurve(to: CGPoint(x: cx - w, y: t - 75 * k),
               control1: CGPoint(x: cx - 170 * k, y: b + 90 * k), control2: CGPoint(x: cx - w - 10 * k, y: t - 330 * k))
    p.addCurve(to: CGPoint(x: cx, y: t),
               control1: CGPoint(x: cx - 200 * k, y: t - 70 * k), control2: CGPoint(x: cx - 100 * k, y: t - 50 * k))
    p.closeSubpath()
    return p
}

ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 30, color: c(0x000000, 0.45))
ctx.addPath(escudo(escala: 1)); ctx.setFillColor(c(0xe8f1fb)); ctx.fillPath()
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(escudo(escala: 0.86)); ctx.clip()
ctx.drawLinearGradient(degradado(c(0x34d399), c(0x0f7a4a)),
                       start: CGPoint(x: 512, y: 760), end: CGPoint(x: 512, y: 260), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
// brillo superior
ctx.drawLinearGradient(degradado(c(0xffffff, 0.22), c(0xffffff, 0)),
                       start: CGPoint(x: 512, y: 820), end: CGPoint(x: 512, y: 520), options: [.drawsBeforeStartLocation])
ctx.restoreGState()

// --- Marca de verificación
let check = CGMutablePath()
check.move(to: CGPoint(x: 405, y: 528))
check.addLine(to: CGPoint(x: 485, y: 448))
check.addLine(to: CGPoint(x: 630, y: 615))
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 10, color: c(0x064e2b, 0.6))
ctx.addPath(check)
ctx.setStrokeColor(c(0xffffff)); ctx.setLineWidth(58); ctx.setLineCap(.round); ctx.setLineJoin(.round)
ctx.strokePath()
ctx.restoreGState()

// --- "807"
let estilo = NSMutableParagraphStyle(); estilo.alignment = .center
let atributos: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 74, weight: .heavy),
    .foregroundColor: NSColor(white: 1, alpha: 0.92),
    .kern: 4, .paragraphStyle: estilo,
]
("807" as NSString).draw(in: CGRect(x: 312, y: 300, width: 400, height: 95), withAttributes: atributos)

ctx.restoreGState()
NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: salida))
print("ok", salida)
