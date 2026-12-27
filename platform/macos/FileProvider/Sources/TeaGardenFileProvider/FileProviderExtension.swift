import FileProvider
import Foundation

public final class FileProviderExtension: NSObject, NSFileProviderReplicatedExtension {

    // MARK: - XPC channel to the teagarden daemon

    let xpc: XPCClient

    // MARK: - NSFileProviderReplicatedExtension lifecycle

    public required init(domain: NSFileProviderDomain) {
        xpc = XPCClient()
        super.init()
    }

    public func invalidate() {
        // Tear down the XPC connection and any pending work.
        // XPCClient.deinit handles connection invalidation.
    }

    // MARK: - Enumeration

    public func enumerator(
        for containerItemIdentifier: NSFileProviderItemIdentifier,
        request: NSFileProviderRequest
    ) throws -> NSFileProviderEnumerator {
        return TeaGardenEnumerator(
            containerIdentifier: containerItemIdentifier,
            xpc: xpc
        )
    }

    // MARK: - Fetch item metadata

    public func item(
        for identifier: NSFileProviderItemIdentifier,
        request: NSFileProviderRequest,
        completionHandler: @escaping (NSFileProviderItem?, Error?) -> Void
    ) -> Progress {
        // TODO: look up the item in the daemon and return a TeaGardenItem.
        completionHandler(
            nil,
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "item(for:) not yet implemented"]
            )
        )
        return Progress()
    }

    // MARK: - Fetch file contents

    public func fetchContents(
        for itemIdentifier: NSFileProviderItemIdentifier,
        version requestedVersion: NSFileProviderItemVersion?,
        request: NSFileProviderRequest,
        completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void
    ) -> Progress {
        // TODO: stream file bytes from the daemon, write to a temporary URL,
        // and call completionHandler(tempURL, item, nil).
        completionHandler(
            nil,
            nil,
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "fetchContents not yet implemented"]
            )
        )
        return Progress()
    }

    // MARK: - Create item

    public func createItem(
        basedOn itemTemplate: NSFileProviderItem,
        fields: NSFileProviderItemFields,
        contents url: URL?,
        options: NSFileProviderCreateItemOptions,
        request: NSFileProviderRequest,
        completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void
    ) -> Progress {
        // TODO: write file or create directory via XPC, then return the
        // created TeaGardenItem with completionHandler.
        completionHandler(
            nil,
            [],
            false,
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "createItem not yet implemented"]
            )
        )
        return Progress()
    }

    // MARK: - Modify item

    public func modifyItem(
        _ item: NSFileProviderItem,
        baseVersion version: NSFileProviderItemVersion,
        changedFields: NSFileProviderItemFields,
        contents newContents: URL?,
        options: NSFileProviderModifyItemOptions,
        request: NSFileProviderRequest,
        completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void
    ) -> Progress {
        // TODO: apply the changed fields (rename, content update) via XPC.
        completionHandler(
            nil,
            [],
            false,
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "modifyItem not yet implemented"]
            )
        )
        return Progress()
    }

    // MARK: - Delete item

    public func deleteItem(
        identifier: NSFileProviderItemIdentifier,
        baseVersion version: NSFileProviderItemVersion,
        options: NSFileProviderDeleteItemOptions,
        request: NSFileProviderRequest,
        completionHandler: @escaping (Error?) -> Void
    ) -> Progress {
        // TODO: delete the file or directory via XPC.
        completionHandler(
            NSError(
                domain: NSCocoaErrorDomain,
                code: NSFeatureUnsupportedError,
                userInfo: [NSLocalizedDescriptionKey: "deleteItem not yet implemented"]
            )
        )
        return Progress()
    }
}
