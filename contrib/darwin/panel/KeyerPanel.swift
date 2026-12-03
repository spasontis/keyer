// Keyer request panel for macOS: a card in the top right corner for every
// touch request that the watcher reports, green on success, red on a miss
// or a failure. It reads `keyer requests --json` and never sees a secret:
// requests carry a place or an SSH host and the requester only.
//
// Build:  swiftc -O -o keyer-panel KeyerPanel.swift
// Run:    keyer-panel /absolute/path/to/keyer
// Without an argument the panel runs `keyer` next to its own executable.

import AppKit
import Foundation

struct Ask: Decodable {
    let id: UInt64
    let subject: String?
    let source: String?
    let state: String?
    let left: Int?
}

enum Look {
    case waiting, queued, success, failure, quiet

    var color: NSColor {
        switch self {
        case .waiting: return .systemBlue
        case .queued: return .systemGray
        case .success: return .systemGreen
        case .failure: return .systemRed
        case .quiet: return .systemGray
        }
    }

    var symbol: String {
        switch self {
        case .waiting: return "touchid"
        case .queued: return "hourglass"
        case .success: return "checkmark.circle.fill"
        case .failure: return "xmark.circle.fill"
        case .quiet: return "clock"
        }
    }
}

/// A waiting card with no change for this long hides: its requester is
/// gone (a killed command). It is longer than the touch wait of Keyer
/// (60 s); any later change shows the card again.
let idlePending: TimeInterval = 70

/// A request queued behind another repeats its queued state every 30 s and
/// turns pending when the key is free; without either the requester is gone.
let idleQueued: TimeInterval = 45

/// A miss is followed by a repeat within a second (ssh: after its
/// reconnect) or by the result; without either the requester is gone.
let idleMiss: TimeInterval = 15

/// What a card says for a state and how long it stays.
func describe(_ a: Ask, afterMiss: Int?) -> (Look, String, TimeInterval) {
    switch a.state ?? "" {
    case "pending":
        return (.waiting, "Touch the key", idlePending)
    case "queued":
        return (.queued, "In queue: another key request goes first", idleQueued)
    case "miss":
        var t = "Fingerprint not recognized, touch again"
        if let n = a.left, n > 0 { t += " (\(n) left)" }
        return (.failure, t, idleMiss)
    case "ok":
        return (.success, "Accepted", 2.5)
    case "timeout":
        return (.quiet, "No touch in time", 3)
    case "pin":
        return (.failure, "Fingerprint blocked: PIN in a terminal", 20)
    case "expired":
        return (.quiet, "Request gone", 2)
    default:
        if let n = afterMiss {
            return (.failure, n > 0 ? "Fingerprint not recognized (\(n) left)" : "Fingerprint not recognized", 4)
        }
        return (.failure, "Not accepted", 4)
    }
}

final class Card {
    let panel: NSPanel
    let icon = NSImageView()
    let title = NSTextField(labelWithString: "")
    let detail = NSTextField(labelWithString: "")
    let bar = NSView()
    var hide: DispatchWorkItem?
    var missLeft: Int?
    var onClick: (() -> Void)?

    static let size = NSSize(width: 340, height: 64)

    init() {
        panel = NSPanel(contentRect: NSRect(origin: .zero, size: Card.size),
                        styleMask: [.nonactivatingPanel, .borderless],
                        backing: .buffered, defer: false)
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hasShadow = true

        let fx = NSVisualEffectView(frame: NSRect(origin: .zero, size: Card.size))
        fx.material = .hudWindow
        fx.state = .active
        fx.blendingMode = .behindWindow
        fx.wantsLayer = true
        fx.layer?.cornerRadius = 12
        fx.layer?.masksToBounds = true
        panel.contentView = fx

        bar.frame = NSRect(x: 0, y: 0, width: 4, height: Card.size.height)
        bar.wantsLayer = true
        fx.addSubview(bar)

        icon.frame = NSRect(x: 16, y: 16, width: 32, height: 32)
        icon.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 24, weight: .regular)
        fx.addSubview(icon)

        title.frame = NSRect(x: 60, y: 34, width: Card.size.width - 72, height: 20)
        title.font = .systemFont(ofSize: 13, weight: .semibold)
        title.lineBreakMode = .byTruncatingTail
        fx.addSubview(title)

        detail.frame = NSRect(x: 60, y: 12, width: Card.size.width - 72, height: 18)
        detail.font = .systemFont(ofSize: 11)
        detail.textColor = .secondaryLabelColor
        detail.lineBreakMode = .byTruncatingTail
        fx.addSubview(detail)

        let click = NSClickGestureRecognizer(target: self, action: #selector(clicked))
        fx.addGestureRecognizer(click)
    }

    @objc func clicked() { onClick?() }

    func show(_ a: Ask) {
        if a.state == "miss" { missLeft = a.left ?? 0 }
        let (look, text, stay) = describe(a, afterMiss: missLeft)
        icon.image = NSImage(systemSymbolName: look.symbol, accessibilityDescription: nil)
        icon.contentTintColor = look.color
        bar.layer?.backgroundColor = look.color.cgColor
        title.stringValue = text
        let what = a.subject ?? ""
        let who = a.source ?? ""
        detail.stringValue = who.isEmpty ? what : "\(what) · \(who)"
        hide?.cancel()
        let w = DispatchWorkItem { [weak self] in self?.onClick?() }
        hide = w
        DispatchQueue.main.asyncAfter(deadline: .now() + stay, execute: w)
    }
}

final class Stack {
    var cards: [UInt64: Card] = [:]
    var order: [UInt64] = []

    func apply(_ a: Ask) {
        let c: Card
        if let have = cards[a.id] {
            c = have
        } else if a.state == "expired" {
            // The card is already hidden (idle or clicked) or never shown:
            // "Request gone" for it says nothing.
            return
        } else {
            // A final state for a request this panel never saw (started
            // after it) still shows: the result is what matters.
            c = Card()
            c.onClick = { [weak self] in self?.remove(a.id) }
            cards[a.id] = c
            order.append(a.id)
        }
        c.show(a)
        layout()
        c.panel.orderFrontRegardless()
    }

    func remove(_ id: UInt64) {
        guard let c = cards.removeValue(forKey: id) else { return }
        c.hide?.cancel()
        c.panel.orderOut(nil)
        order.removeAll { $0 == id }
        layout()
    }

    func clear() {
        for id in order { remove(id) }
    }

    func layout() {
        guard let screen = NSScreen.main ?? NSScreen.screens.first else { return }
        let vf = screen.visibleFrame
        let gap: CGFloat = 10
        var y = vf.maxY - 12
        for id in order {
            guard let c = cards[id] else { continue }
            y -= Card.size.height
            c.panel.setFrameOrigin(NSPoint(x: vf.maxX - Card.size.width - 12, y: y))
            y -= gap
        }
    }
}

final class Feed {
    let keyer: String
    let stack: Stack
    var buffer = Data()

    init(keyer: String, stack: Stack) {
        self.keyer = keyer
        self.stack = stack
    }

    func start() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: keyer)
        p.arguments = ["requests", "--json"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            if d.isEmpty {
                h.readabilityHandler = nil
                return
            }
            DispatchQueue.main.async { self?.consume(d) }
        }
        p.terminationHandler = { [weak self] _ in
            // The watcher restarted or is not running: pending requests
            // are gone with it. Reconnect.
            DispatchQueue.main.async {
                self?.buffer.removeAll()
                self?.stack.clear()
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self?.start() }
            }
        }
        do {
            try p.run()
        } catch {
            FileHandle.standardError.write("keyer-panel: cannot run \(keyer): \(error)\n".data(using: .utf8)!)
            DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in self?.start() }
        }
    }

    func consume(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<nl)
            buffer.removeSubrange(buffer.startIndex...nl)
            if let a = try? JSONDecoder().decode(Ask.self, from: line) {
                stack.apply(a)
            }
        }
        if buffer.count > 65536 { buffer.removeAll() }
    }
}

let args = CommandLine.arguments
let keyer: String
if args.count > 1 {
    keyer = args[1]
} else {
    keyer = URL(fileURLWithPath: args[0]).deletingLastPathComponent().appendingPathComponent("keyer").path
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let stack = Stack()
let feed = Feed(keyer: keyer, stack: stack)
feed.start()
app.run()
