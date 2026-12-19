import Foundation
import UIKit

public typealias WrathTabSelectCallback = @convention(c) (Int32) -> Void

@MainActor
private final class WrathTabBarHost: NSObject, UITabBarDelegate {
    static let shared = WrathTabBarHost()

    private var tabBar: UITabBar?
    private weak var attachedView: UIView?
    private var onSelect: WrathTabSelectCallback?

    private var lastVisible = false
    private var lastSelected: Int32 = 0
    private var lastBadge: Int32 = 0
    private var lastDark = true
    private var keyboardVisible = false
    private var retryScheduled = false
    private var retryCount = 0

    private override init() {
        super.init()
        let nc = NotificationCenter.default
        nc.addObserver(
            self,
            selector: #selector(handleSceneActivated),
            name: UIScene.didActivateNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleSceneActivated),
            name: UIApplication.willEnterForegroundNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleKeyboardWillShow),
            name: UIResponder.keyboardWillShowNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleKeyboardWillHide),
            name: UIResponder.keyboardWillHideNotification,
            object: nil
        )
    }

    @objc private func handleSceneActivated() {
        retryCount = 0
        sync(visible: lastVisible, selected: lastSelected, badge: lastBadge, dark: lastDark)
    }

    @objc private func handleKeyboardWillShow() {
        keyboardVisible = true
        applyVisibility()
    }

    @objc private func handleKeyboardWillHide() {
        keyboardVisible = false
        applyVisibility()
    }

    private func applyVisibility() {
        tabBar?.isHidden = !lastVisible || keyboardVisible
    }

    func installCallback(_ cb: WrathTabSelectCallback?) {
        onSelect = cb
    }

    func resetRetries() {
        retryCount = 0
    }

    func sync(visible: Bool, selected: Int32, badge: Int32, dark: Bool) {
        lastVisible = visible
        lastSelected = selected
        lastBadge = badge
        lastDark = dark

        guard let container = findRootView() else {
            if visible {
                scheduleRetry()
            }
            return
        }
        retryCount = 0

        let bar = ensureTabBar(in: container)
        if bar.superview !== container {
            bar.removeFromSuperview()
            mount(bar, in: container)
        }
        container.bringSubviewToFront(bar)

        applyVisibility()
        let style: UIUserInterfaceStyle = dark ? .dark : .light
        bar.overrideUserInterfaceStyle = style
        container.window?.overrideUserInterfaceStyle = style
        bar.tintColor = dark ? UIColor.white : UIColor(white: 0.08, alpha: 1.0)
        bar.unselectedItemTintColor = dark
            ? UIColor(white: 1.0, alpha: 0.56)
            : UIColor(white: 0.08, alpha: 0.48)

        if let items = bar.items, !items.isEmpty {
            let idx = max(0, min(Int(selected), items.count - 1))
            if bar.selectedItem !== items[idx] {
                bar.selectedItem = items[idx]
            }
            items[0].badgeValue = badge > 0 ? "\(badge)" : nil
        }
    }

    private func scheduleRetry() {
        guard !retryScheduled, retryCount < 10 else { return }
        retryScheduled = true
        retryCount += 1
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self] in
            guard let self else { return }
            self.retryScheduled = false
            self.sync(
                visible: self.lastVisible,
                selected: self.lastSelected,
                badge: self.lastBadge,
                dark: self.lastDark
            )
        }
    }

    private func findRootView() -> UIView? {
        for scene in UIApplication.shared.connectedScenes {
            guard let ws = scene as? UIWindowScene else { continue }
            if ws.activationState != .foregroundActive &&
                ws.activationState != .foregroundInactive {
                continue
            }
            let window = ws.windows.first(where: { $0.isKeyWindow }) ?? ws.windows.first
            if let root = window?.rootViewController?.view {
                return root
            }
        }
        return nil
    }

    private func ensureTabBar(in container: UIView) -> UITabBar {
        if let existing = tabBar, attachedView === container {
            return existing
        }
        if let old = tabBar {
            old.delegate = nil
            old.removeFromSuperview()
            tabBar = nil
        }
        let bar = UITabBar(frame: .zero)
        bar.translatesAutoresizingMaskIntoConstraints = false
        bar.delegate = self
        bar.isTranslucent = true
        bar.backgroundColor = .clear
        bar.insetsLayoutMarginsFromSafeArea = true

        let symbolConfig = UIImage.SymbolConfiguration(weight: .medium)
        let home = UITabBarItem(
            title: "Home",
            image: UIImage(systemName: "house", withConfiguration: symbolConfig),
            selectedImage: UIImage(systemName: "house.fill", withConfiguration: symbolConfig)
        )
        home.tag = 0
        home.badgeColor = UIColor(red: 0.80, green: 0.34, blue: 0.28, alpha: 1.0)

        let activity = UITabBarItem(
            title: "Activity",
            image: UIImage(systemName: "clock", withConfiguration: symbolConfig),
            selectedImage: UIImage(systemName: "clock.fill", withConfiguration: symbolConfig)
        )
        activity.tag = 1

        let routines = UITabBarItem(
            title: "Routines",
            image: UIImage(systemName: "bolt", withConfiguration: symbolConfig),
            selectedImage: UIImage(systemName: "bolt.fill", withConfiguration: symbolConfig)
        )
        routines.tag = 2

        let settings = UITabBarItem(
            title: "Settings",
            image: UIImage(systemName: "gearshape", withConfiguration: symbolConfig),
            selectedImage: UIImage(systemName: "gearshape.fill", withConfiguration: symbolConfig)
        )
        settings.tag = 3

        bar.setItems([home, activity, routines, settings], animated: false)
        bar.selectedItem = home

        // Leave standardAppearance untouched and tintColor default on iOS 26+ so UIKit renders
        // its native floating Liquid Glass pill, vibrant selection tint, lens, and drag gesture.
        if #unavailable(iOS 26.0) {
            let appearance = UITabBarAppearance()
            appearance.configureWithDefaultBackground()
            bar.standardAppearance = appearance
            bar.scrollEdgeAppearance = appearance
        }

        mount(bar, in: container)
        tabBar = bar
        attachedView = container
        return bar
    }

    private func mount(_ bar: UITabBar, in container: UIView) {
        container.addSubview(bar)
        // Pin directly to the root container edges (not safeAreaLayoutGuide) so UIKit's UITabBar
        // applies the bottom home-indicator inset once and floats its native translucent pill at the
        // exact native iOS resting height.
        NSLayoutConstraint.activate([
            bar.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            bar.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            bar.bottomAnchor.constraint(equalTo: container.bottomAnchor),
        ])
    }

    func tabBar(_ tabBar: UITabBar, didSelect item: UITabBarItem) {
        let tag = Int32(item.tag)
        lastSelected = tag
        onSelect?(tag)
    }
}

@_cdecl("wrath_ios_tabbar_set_callback")
public func wrath_ios_tabbar_set_callback(_ cb: WrathTabSelectCallback?) {
    if Thread.isMainThread {
        MainActor.assumeIsolated { WrathTabBarHost.shared.installCallback(cb) }
    } else {
        DispatchQueue.main.async {
            MainActor.assumeIsolated { WrathTabBarHost.shared.installCallback(cb) }
        }
    }
}

@_cdecl("wrath_ios_tabbar_sync")
public func wrath_ios_tabbar_sync(_ visible: Bool, _ selected: Int32, _ badge: Int32, _ dark: Bool) {
    let apply: @MainActor () -> Void = {
        WrathTabBarHost.shared.resetRetries()
        WrathTabBarHost.shared.sync(visible: visible, selected: selected, badge: badge, dark: dark)
    }
    if Thread.isMainThread {
        MainActor.assumeIsolated(apply)
    } else {
        DispatchQueue.main.async { MainActor.assumeIsolated(apply) }
    }
}
