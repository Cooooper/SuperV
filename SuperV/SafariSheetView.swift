import SwiftUI

extension Notification.Name {
    static let supervOpenAuthBrowser = Notification.Name("superv.openAuthBrowser")
}

struct IdentifiableURL: Identifiable, Equatable {
    let id = UUID()
    let url: URL
}

#if os(iOS)
import SafariServices

/// In-app Safari sheet backed by `SFSafariViewController`.
/// Keeps the user inside SuperV while sharing system Safari cookies, passkeys, and verification state.
struct SafariSheetView: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> SFSafariViewController {
        let config = SFSafariViewController.Configuration()
        config.entersReaderIfAvailable = false
        config.barCollapsingEnabled = true
        let vc = SFSafariViewController(url: url, configuration: config)
        vc.dismissButtonStyle = .done
        vc.preferredControlTintColor = UIColor.systemBlue
        return vc
    }

    func updateUIViewController(_ uiViewController: SFSafariViewController, context: Context) {}
}
#endif
