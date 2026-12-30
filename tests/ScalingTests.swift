import AppKit
import SwiftUI

/// Opens the real dashboard window behind the desktop picture, where nobody sees it.
@MainActor
func testScaling() {
    _ = NSApplication.shared
    NSApp.setActivationPolicy(.prohibited)
    func wait() { RunLoop.main.run(until: Date().addingTimeInterval(0.4)) }
    func choose(_ scale: Double) {
        UserDefaults.standard.setVolatileDomain([Keys.scale: scale], forName: UserDefaults.argumentDomain)
        NotificationCenter.default.post(name: UserDefaults.didChangeNotification, object: UserDefaults.standard)
        wait()
    }
    func densities(_ layer: CALayer) -> [CGFloat] {
        (layer.contents != nil && layer.bounds.width > 1 ? [layer.contentsScale] : []) + (layer.sublayers ?? []).flatMap(densities)
    }
    func smallest(_ scale: CGFloat) -> NSSize {
        NSSize(width: Dashboard.minimumSize.width * scale, height: Dashboard.minimumSize.height * scale)
    }
    weak var closed: NSWindow?
    autoreleasepool {
        let window = DashboardController.makeWindow(monitor: Monitor(preview: true), anchor: nil, frameName: "") as! ScaledWindow
        window.level = NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.desktopWindow)) - 1)
        window.orderFrontRegardless()
        wait()
        let normal = window.frame.size
        check(window.contentMinSize == smallest(1), "a shown window keeps its minimum size")
        choose(1.5)
        let drawn = window.contentView?.layer.map(densities) ?? [], wanted = 1.5 * (window.screen?.backingScaleFactor ?? 1)
        check(window.scale == 1.5 && window.contentMinSize == smallest(1.5) && window.frame.width > normal.width, "a larger size enlarges the window and its minimum")
        check(!drawn.isEmpty && drawn.allSatisfy { $0 >= wanted - 0.01 }, "enlarged text is drawn at full resolution: \(Set(drawn).sorted()), wanted \(wanted)")
        choose(1)
        check(window.scale == 1 && window.frame.size == normal, "normal size restores the window")
        closed = window
        window.close()
    }
    wait()
    check(closed == nil, "a closed window is released")
    UserDefaults.standard.setVolatileDomain([:], forName: UserDefaults.argumentDomain)
}
