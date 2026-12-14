// swift-tools-version: 6.0
// CM-40.2: Capacitor 8 (8.6.x) via Swift Package Manager + Xcode 26 SDK.
import PackageDescription

let package = Package(
    name: "OrquestradorMobileApp",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .library(
            name: "OrquestradorMobileBridge",
            targets: ["OrquestradorMobileBridge"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/ionic-team/capacitor-swift-pm.git", exact: "8.6.0")
    ],
    targets: [
        .target(
            name: "OrquestradorMobileBridge",
            dependencies: [
                .product(name: "Capacitor", package: "capacitor-swift-pm"),
                .product(name: "Cordova", package: "capacitor-swift-pm")
            ],
            path: "App",
            sources: ["OrquestradorBridgePlugin.swift"]
        ),
        // R5-1: vetor comum da mensagem do Nível 3 (Rust/Kotlin/Swift).
        .testTarget(
            name: "OrquestradorMobileBridgeTests",
            dependencies: ["OrquestradorMobileBridge"],
            path: "Tests/OrquestradorMobileBridgeTests"
        )
    ]
)
