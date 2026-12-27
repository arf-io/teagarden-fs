import FileProvider
import Foundation

public final class TeaGardenEnumerator: NSObject, NSFileProviderEnumerator {

    // MARK: - Stored state

    private let containerIdentifier: NSFileProviderItemIdentifier
    private let xpc: XPCClient

    // MARK: - Init

    public init(
        containerIdentifier: NSFileProviderItemIdentifier,
        xpc: XPCClient
    ) {
        self.containerIdentifier = containerIdentifier
        self.xpc = xpc
    }

    // MARK: - NSFileProviderEnumerator

    public func invalidate() {
        // Cancel any in-flight XPC requests associated with this enumerator.
        // No-op until real request tracking is added.
    }

    /// Enumerate the items (files and directories) for the container.
    public func enumerateItems(
        for observer: NSFileProviderEnumerationObserver,
        startingAt page: NSFileProviderPage
    ) {
        // TODO: call xpc.listVolumes / readDirectory and convert results to
        // TeaGardenItem instances. For now, signal an empty page so that
        // FileProvider does not stall.
        observer.finishEnumerating(upTo: nil)
    }

    /// Enumerate changes since the given sync anchor.
    public func enumerateChanges(
        for observer: NSFileProviderChangeObserver,
        from anchor: NSFileProviderSyncAnchor
    ) {
        // TODO: implement delta enumeration using a server-side change log.
        // Finish with the same anchor to indicate no changes are available yet.
        observer.finishEnumeratingChanges(
            upTo: anchor,
            moreComing: false
        )
    }

    /// Return the current sync anchor so FileProvider can detect staleness.
    public func currentSyncAnchor(
        completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void
    ) {
        // Return a constant anchor until the daemon exposes a real sequence
        // number. An empty-data anchor tells the system "start from scratch."
        completionHandler(NSFileProviderSyncAnchor(Data()))
    }
}
