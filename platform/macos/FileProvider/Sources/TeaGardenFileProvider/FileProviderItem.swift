import FileProvider
import Foundation
import UniformTypeIdentifiers

/// Represents a file or directory in a teagarden volume.
public final class TeaGardenItem: NSObject, NSFileProviderItem {

    // MARK: - Stored state

    private let _itemIdentifier: NSFileProviderItemIdentifier
    private let _parentItemIdentifier: NSFileProviderItemIdentifier
    private let _filename: String
    private let _documentSize: NSNumber?
    private let _contentType: UTType
    private let _isDirectory: Bool
    private let _childItemCount: NSNumber?
    private let _lastUsedDate: Date?

    // MARK: - Init

    /// Designated initialiser used by the enumerator when converting a
    /// daemon-side directory listing entry into an NSFileProviderItem.
    public init(
        itemIdentifier: NSFileProviderItemIdentifier,
        parentItemIdentifier: NSFileProviderItemIdentifier,
        filename: String,
        isDirectory: Bool,
        documentSize: Int? = nil,
        childItemCount: Int? = nil,
        lastUsedDate: Date? = nil
    ) {
        _itemIdentifier = itemIdentifier
        _parentItemIdentifier = parentItemIdentifier
        _filename = filename
        _isDirectory = isDirectory
        _documentSize = documentSize.map { NSNumber(value: $0) }
        _childItemCount = childItemCount.map { NSNumber(value: $0) }
        _lastUsedDate = lastUsedDate
        _contentType = isDirectory ? .folder : UTType(filenameExtension: (filename as NSString).pathExtension) ?? .data
    }

    // MARK: - NSFileProviderItem (required)

    public var itemIdentifier: NSFileProviderItemIdentifier { _itemIdentifier }
    public var parentItemIdentifier: NSFileProviderItemIdentifier { _parentItemIdentifier }
    public var filename: String { _filename }

    // MARK: - NSFileProviderItem (content / type)

    public var contentType: UTType { _contentType }

    // `typeIdentifier` (the pre-UTType UTI string) is marked unavailable on macOS in
    // current SDKs and cannot be overridden; `contentType` above replaces it.

    public var documentSize: NSNumber? { _documentSize }

    // MARK: - NSFileProviderItem (capabilities)

    public var capabilities: NSFileProviderItemCapabilities {
        if _isDirectory {
            return [.allowsReading, .allowsWriting, .allowsRenaming,
                    .allowsTrashing, .allowsDeleting, .allowsAddingSubItems,
                    .allowsContentEnumerating]
        }
        return [.allowsReading, .allowsWriting, .allowsRenaming,
                .allowsTrashing, .allowsDeleting, .allowsEvicting]
    }

    // MARK: - NSFileProviderItem (optional metadata)

    public var childItemCount: NSNumber? { _childItemCount }
    public var lastUsedDate: Date? { _lastUsedDate }
    public var tagData: Data? { nil }
}
