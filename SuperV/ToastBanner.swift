import SwiftUI

/// Bottom non-blocking toast. Does not intercept touches.
struct ToastBanner: View {
    let message: String

    var body: some View {
        Text(message)
            .font(.subheadline.weight(.medium))
            .foregroundStyle(SuperVTheme.label)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(.regularMaterial, in: Capsule())
            .overlay { Capsule().strokeBorder(SuperVTheme.separator.opacity(0.25)) }
            .padding(.horizontal, 24)
            .padding(.bottom, 12)
            .allowsHitTesting(false)
            .accessibilityAddTraits(.isStaticText)
    }
}

struct ToastOverlay: ViewModifier {
    @ObservedObject var vpn: VPNManager
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content.overlay(alignment: .bottom) {
            if let message = vpn.toastMessage {
                ToastBanner(message: message)
                    .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                    .padding(.bottom, 8)
            }
        }
        .animation(reduceMotion ? nil : .spring(response: 0.35, dampingFraction: 0.86), value: vpn.toastMessage)
    }
}

extension View {
    func supervToast(vpn: VPNManager) -> some View {
        modifier(ToastOverlay(vpn: vpn))
    }
}
