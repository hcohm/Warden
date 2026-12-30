import AppKit
import Combine
import SwiftUI

/// How much larger than normal Warden draws its windows. macOS has no text size that apps can follow.
enum Scale {
    static let steps = [1, 1.25, 1.5, 1.75, 2, 2.5, 3]
    static var chosen: Double { UserDefaults.standard.double(forKey: Keys.scale) }

    /// Steps from what is shown, since a small screen can limit what was chosen.
    static func step(up: Bool, from shown: Double) {
        if let next = up ? steps.first(where: { $0 > shown }) : steps.last(where: { $0 < shown }) { set(next) }
    }
    static func set(_ scale: Double) { UserDefaults.standard.set(scale, forKey: Keys.scale) }
}

/// Enlarges everything in a window, like zooming a web page. Views keep using their normal sizes.
final class ScaledWindow: NSWindow {
    private(set) var scale: CGFloat = 1
    private let root: AnyView
    private let host: NSHostingView<Scaled>
    private let smallest: NSSize
    /// The size to scale from. A small screen can limit the window, and scaling back restores it.
    private var normal: NSSize, fitted = NSSize.zero
    private var updates: Set<AnyCancellable> = []

    /// `size` and `smallest` are for normal text.
    init(_ root: some View, size: NSSize, smallest: NSSize,
         style: NSWindow.StyleMask = [.titled, .closable, .resizable, .miniaturizable]) {
        self.root = AnyView(root)
        host = NSHostingView(rootView: Scaled(scale: 1, content: self.root))
        host.sizingOptions = []
        self.smallest = smallest
        normal = size
        super.init(contentRect: NSRect(origin: .zero, size: size), styleMask: style, backing: .buffered, defer: false)
        title = "Warden"
        isReleasedWhenClosed = false
        // As the window's own content view, a hosting view would reset the minimum size to zero.
        let content = NSView()
        host.autoresizingMask = [.width, .height]
        content.addSubview(host)
        contentView = content
        rescale()
        // Don't pass `object: self` to these. A publisher keeps its object, so the window would never be released.
        let center = NotificationCenter.default
        center.publisher(for: UserDefaults.didChangeNotification)
            .merge(with: center.publisher(for: NSWindow.didChangeScreenNotification))
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.rescale() }.store(in: &updates)
        center.publisher(for: NSWindow.didExitFullScreenNotification).sink { [weak self] note in
            if let self, note.object as? NSWindow === self { self.keepUsable() }
        }.store(in: &updates)
        // Menus open in windows of their own.
        center.publisher(for: NSMenu.didBeginTrackingNotification).sink { [weak self] note in
            guard let self, self.isKeyWindow, let menu = note.object as? NSMenu else { return }
            menu.font = .menuFont(ofSize: NSFont.systemFontSize * self.scale)
        }.store(in: &updates)
    }

    /// SwiftUI draws text for the density its window reports. Without this, enlarged text is blurry.
    override var backingScaleFactor: CGFloat { super.backingScaleFactor * scale }

    func restoreFrame(_ name: String) {
        setFrameAutosaveName(name)
        keepUsable()
    }

    /// An earlier size may be too small if the scale has grown since.
    private func keepUsable() { resize(to: contentRect(forFrameRect: frame).size) }

    private var room: NSRect { (screen ?? .main)?.visibleFrame ?? frame }

    private func rescale() {
        // Never so large that the smallest layout wouldn't fit on the screen.
        let room = contentRect(forFrameRect: room).size
        let new = max(1, min(Scale.chosen, room.width / smallest.width, room.height / smallest.height))
        contentMinSize = NSSize(width: smallest.width * new, height: smallest.height * new)
        guard new != scale else { return }
        let size = contentRect(forFrameRect: frame).size
        if size != fitted { normal = NSSize(width: size.width / scale, height: size.height / scale) }
        scale = new
        host.rootView = Scaled(scale: new, content: root)
        resize(to: NSSize(width: normal.width * new, height: normal.height * new))
        fitted = contentRect(forFrameRect: frame).size
        redraw(host)
    }

    /// Keeps the top left corner in place where the screen allows it.
    private func resize(to content: NSSize) {
        guard !styleMask.contains(.fullScreen) else { return }
        let room = room
        let wanted = NSSize(width: max(content.width, contentMinSize.width), height: max(content.height, contentMinSize.height))
        var new = frameRect(forContentRect: NSRect(origin: .zero, size: wanted))
        new.size = NSSize(width: min(new.width, room.width), height: min(new.height, room.height))
        new.origin.x = max(room.minX, min(frame.minX, room.maxX - new.width))
        new.origin.y = max(room.minY, min(frame.maxY - new.height, room.maxY - new.height))
        if new != frame { setFrame(new, display: true) }
    }

    /// Views only draw again at a new density when told that it changed.
    private func redraw(_ view: NSView) {
        view.viewDidChangeBackingProperties()
        view.subviews.forEach(redraw)
    }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if event.modifierFlags.intersection([.command, .control, .option]) == .command {
            switch event.charactersIgnoringModifiers {
            case "+", "=": Scale.step(up: true, from: scale); return true
            case "-": Scale.step(up: false, from: scale); return true
            case "0": Scale.set(1); return true
            default: break
            }
        }
        return super.performKeyEquivalent(with: event)
    }
}

/// Lays its content out in a smaller space than it covers on screen.
private struct Scaled: View {
    let scale: CGFloat, content: AnyView
    var body: some View {
        GeometryReader { space in
            content.frame(width: space.size.width / scale, height: space.size.height / scale)
                .scaleEffect(scale, anchor: .topLeading)
        }
    }
}

/// A symbol drawn as text. macOS draws a lone symbol image for normal size and enlarges it, which looks soft.
struct Symbol: View {
    let name: String
    init(_ name: String) { self.name = name }
    var body: some View { Text(Image(systemName: name)) }
}

/// Rows with lines between them. In an enlarged window, a List would tell VoiceOver the wrong places for its rows.
struct Rows<Data: RandomAccessCollection, ID: Hashable, Row: View>: View {
    let data: Data, id: KeyPath<Data.Element, ID>
    @ViewBuilder let row: (Data.Element) -> Row

    var body: some View {
        ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(data, id: id) { item in
                    row(item).padding(.vertical, 4)
                    Divider()
                }
            }.padding(.horizontal, 10)
        }
    }
}
extension Rows where Data.Element: Identifiable, ID == Data.Element.ID {
    init(_ data: Data, @ViewBuilder row: @escaping (Data.Element) -> Row) { self.init(data: data, id: \.id, row: row) }
}
