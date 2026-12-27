// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TeaGardenFileProvider",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "TeaGardenFileProvider",
            targets: ["TeaGardenFileProvider"]
        ),
    ],
    targets: [
        .target(
            name: "TeaGardenFileProvider",
            path: "Sources/TeaGardenFileProvider",
            exclude: ["Info.plist"]
        ),
    ]
)
