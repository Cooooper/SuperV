import SwiftUI

extension View {
    @ViewBuilder
    func supervGroupedListStyle() -> some View {
        #if os(iOS)
        self.listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(SuperVTheme.page)
        #else
        self.listStyle(.inset)
            .scrollContentBackground(.hidden)
            .background(SuperVTheme.page)
        #endif
    }

    @ViewBuilder
    func supervLargeNavigationTitle() -> some View {
        #if os(iOS)
        self.navigationBarTitleDisplayMode(.large)
        #else
        self
        #endif
    }

    @ViewBuilder
    func supervInlineNavigationTitle() -> some View {
        #if os(iOS)
        self.navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }

    @ViewBuilder
    func supervNeverAutocapitalize() -> some View {
        #if os(iOS)
        self.textInputAutocapitalization(.never)
        #else
        self
        #endif
    }

    @ViewBuilder
    func supervTabBarMinimizeBehavior() -> some View {
        #if os(iOS)
        if #available(iOS 26.0, *) {
            self.tabBarMinimizeBehavior(.onScrollDown)
        } else {
            self
        }
        #else
        self
        #endif
    }
}

enum SuperVToolbar {
    static var trailing: ToolbarItemPlacement {
        #if os(iOS)
        .topBarTrailing
        #else
        .automatic
        #endif
    }
}
