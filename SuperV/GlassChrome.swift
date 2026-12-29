import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// 全局配色。暗色不是把亮色压暗一档：页面要足够深，面板才抬得起来；
/// 强调色的填充不透明度也要比亮色高，否则在半透明深底上等于没画。
enum SuperVTheme {
#if canImport(UIKit)
    /// 三级表面：page 最暗 → row 抬起的面板 → fill 面板内的凹槽/胶囊
    static let page = adaptive(0xF1F4F5, dark: 0x090D10)
    static let row = adaptive(0xFFFFFF, dark: 0x1A2227)
    static let fill = adaptive(0xE8EDEF, dark: 0x273238)

    static let label = Color(uiColor: .label)
    static let secondary = Color(uiColor: .secondaryLabel)
    static let tertiary = Color(uiColor: .tertiaryLabel)
    static let separator = Color(uiColor: .separator)

    static let tint = adaptive(0x1F62C8, dark: 0x8FBCFF)
    static let success = adaptive(0x12785A, dark: 0x54E0AC)
    static let download = adaptive(0x15767F, dark: 0x6FD8E4)
    static let warning = adaptive(0xA85B00, dark: 0xFFB03A)
    static let danger = adaptive(0xD3232A, dark: 0xFF6F61)

    /// 强调色填充上的前景色，永远保持足够对比
    static let onAccent = Color.white

    static let panelStroke = adaptive(0x0B1A24, lightAlpha: 0.09, dark: 0xFFFFFF, darkAlpha: 0.10)
    static let panelShadow = adaptive(0x0B1A24, lightAlpha: 0.07, dark: 0x000000, darkAlpha: 0.60)

    static let tintWash = adaptive(0x1F62C8, lightAlpha: 0.10, dark: 0x8FBCFF, darkAlpha: 0.20)
    static let tintEdge = adaptive(0x1F62C8, lightAlpha: 0.34, dark: 0x8FBCFF, darkAlpha: 0.50)
    static let successWash = adaptive(0x12785A, lightAlpha: 0.10, dark: 0x54E0AC, darkAlpha: 0.18)
    static let successEdge = adaptive(0x12785A, lightAlpha: 0.30, dark: 0x54E0AC, darkAlpha: 0.46)

    static func adaptive(_ light: UInt32, dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            uicolor(traits.userInterfaceStyle == .dark ? dark : light, alpha: 1)
        })
    }

    static func adaptive(_ light: UInt32, lightAlpha: CGFloat, dark: UInt32, darkAlpha: CGFloat) -> Color {
        Color(uiColor: UIColor { traits in
            let isDark = traits.userInterfaceStyle == .dark
            return uicolor(isDark ? dark : light, alpha: isDark ? darkAlpha : lightAlpha)
        })
    }

    private static func uicolor(_ rgb: UInt32, alpha: CGFloat) -> UIColor {
        UIColor(
            red: CGFloat((rgb >> 16) & 255) / 255,
            green: CGFloat((rgb >> 8) & 255) / 255,
            blue: CGFloat(rgb & 255) / 255,
            alpha: alpha
        )
    }
#elseif canImport(AppKit)
    static let page = Color(nsColor: .windowBackgroundColor)
    static let row = Color(nsColor: .controlBackgroundColor)
    static let fill = Color(nsColor: .unemphasizedSelectedContentBackgroundColor)

    static let label = Color(nsColor: .labelColor)
    static let secondary = Color(nsColor: .secondaryLabelColor)
    static let tertiary = Color(nsColor: .tertiaryLabelColor)
    static let separator = Color(nsColor: .separatorColor)

    static let tint = Color(nsColor: .systemBlue)
    static let success = Color(nsColor: .systemGreen)
    static let download = Color(nsColor: .systemTeal)
    static let warning = Color(nsColor: .systemOrange)
    static let danger = Color(nsColor: .systemRed)

    static let onAccent = Color.white

    static let panelStroke = adaptive(0x0B1A24, lightAlpha: 0.09, dark: 0xFFFFFF, darkAlpha: 0.10)
    static let panelShadow = adaptive(0x0B1A24, lightAlpha: 0.07, dark: 0x000000, darkAlpha: 0.60)

    static let tintWash = adaptive(0x1F62C8, lightAlpha: 0.10, dark: 0x8FBCFF, darkAlpha: 0.20)
    static let tintEdge = adaptive(0x1F62C8, lightAlpha: 0.34, dark: 0x8FBCFF, darkAlpha: 0.50)
    static let successWash = adaptive(0x12785A, lightAlpha: 0.10, dark: 0x54E0AC, darkAlpha: 0.18)
    static let successEdge = adaptive(0x12785A, lightAlpha: 0.30, dark: 0x54E0AC, darkAlpha: 0.46)

    static func adaptive(_ light: UInt32, dark: UInt32) -> Color {
        adaptive(light, lightAlpha: 1, dark: dark, darkAlpha: 1)
    }

    static func adaptive(_ light: UInt32, lightAlpha: CGFloat, dark: UInt32, darkAlpha: CGFloat) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(
                srgbRed: CGFloat(((isDark ? dark : light) >> 16) & 255) / 255,
                green: CGFloat(((isDark ? dark : light) >> 8) & 255) / 255,
                blue: CGFloat((isDark ? dark : light) & 255) / 255,
                alpha: isDark ? darkAlpha : lightAlpha
            )
        })
    }
#else
    static let page = Color.gray.opacity(0.12)
    static let row = Color.gray.opacity(0.08)
    static let fill = Color.gray.opacity(0.16)

    static let label = Color.primary
    static let secondary = Color.secondary
    static let tertiary = Color.secondary.opacity(0.7)
    static let separator = Color.gray.opacity(0.3)

    static let tint = Color.blue
    static let success = Color.green
    static let download = Color.teal
    static let warning = Color.orange
    static let danger = Color.red

    static let onAccent = Color.white

    static let panelStroke = Color.gray.opacity(0.25)
    static let panelShadow = Color.black.opacity(0.15)

    static let tintWash = Color.blue.opacity(0.14)
    static let tintEdge = Color.blue.opacity(0.4)
    static let successWash = Color.green.opacity(0.14)
    static let successEdge = Color.green.opacity(0.38)

    static func adaptive(_ light: UInt32, dark: UInt32) -> Color { Color.gray }
    static func adaptive(_ light: UInt32, lightAlpha: CGFloat, dark: UInt32, darkAlpha: CGFloat) -> Color { Color.gray }
#endif
}

extension View {
    /// 面板：抬升表面 + 一圈发丝描边 + 投影。暗色下靠描边和投影分层，
    /// 只靠填充色是看不出来边界的。
    func supervPanel(cornerRadius: CGFloat = 24) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        return background {
            shape
                .fill(SuperVTheme.row)
                .shadow(color: SuperVTheme.panelShadow, radius: 12, y: 5)
        }
        .overlay { shape.strokeBorder(SuperVTheme.panelStroke, lineWidth: 1) }
    }

    @ViewBuilder
    func supervAction(prominent: Bool = false) -> some View {
        if #available(iOS 26.0, macOS 26.0, *) {
            if prominent { buttonStyle(.glassProminent) } else { buttonStyle(.glass) }
        } else {
            if prominent { buttonStyle(.borderedProminent) } else { buttonStyle(.bordered) }
        }
    }
}
