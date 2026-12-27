import Foundation

/// The remote-object interface the daemon will export. It declares no methods yet:
/// the teagarden-xpc crate has no real XPC interface, so nothing is forwarded.
@objc public protocol TeaGardenDaemonXPC {}

/// Thin XPC client that sends requests to the teagarden daemon.
///
/// SKELETON, not a working client: no request is forwarded. `listVolumes` reports
/// an empty list and `readFile` / `writeFile` fail with NSFeatureUnsupportedError
/// until the daemon exposes a real XPC interface.
/// The teagarden-xpc Rust crate listens on the "io.teagarden.daemon" mach service.
public final class XPCClient {
    private let connection: NSXPCConnection

    public static let serviceName = "io.teagarden.daemon"

    public init() {
        connection = NSXPCConnection(
            machServiceName: Self.serviceName,
            options: []
        )
        connection.remoteObjectInterface = NSXPCInterface(with: TeaGardenDaemonXPC.self)
        connection.invalidationHandler = {
            // Log or handle connection invalidation. The extension should
            // attempt to reconnect on the next request.
        }
        connection.interruptionHandler = {
            // The daemon process was interrupted; it may restart automatically.
        }
        connection.resume()
    }

    deinit {
        connection.invalidate()
    }

    /// List all mounted teagarden volume identifiers known to the daemon.
    public func listVolumes(completion: @escaping ([String]) -> Void) {
        // TODO: define an @objc protocol for the remote object interface and
        // call remoteObjectProxy when the teagarden-xpc crate exposes a real
        // XPC interface. For now the stub calls back with an empty list so
        // that callers can integrate without a running daemon.
        completion([])
    }

    /// Read the contents of a file at `path` inside the named volume.
    public func readFile(
        volumeID: String,
        path: String,
        completion: @escaping (Data?, Error?) -> Void
    ) {
        // TODO: forward to daemon via XPC.
        completion(
            nil,
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "readFile not yet implemented"]
            )
        )
    }

    /// Write `data` to a file at `path` inside the named volume.
    public func writeFile(
        volumeID: String,
        path: String,
        data: Data,
        completion: @escaping (Error?) -> Void
    ) {
        // TODO: forward to daemon via XPC.
        completion(
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "writeFile not yet implemented"]
            )
        )
    }
}
