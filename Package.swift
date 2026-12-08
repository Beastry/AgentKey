// swift-tools-version:6.0
// Package license metadata (first-party): SPDX-License-Identifier: GPL-3.0-only
// Dependencies keep their own licenses. See LICENSE, LICENSES/README.md, and README.
import PackageDescription

let cryptoDep: Target.Dependency = .product(
    name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))

let package = Package(
    name: "AgentKey",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "AgentKeyCore", targets: ["AgentKeyCore"]),
        .library(name: "AgentKeyIPC", targets: ["AgentKeyIPC"]),
        .executable(name: "agentkeyd", targets: ["agentkeyd"]),
        .executable(name: "agentkey", targets: ["agentkey"]),
        .executable(name: "agentkey-mcp", targets: ["agentkey-mcp"]),
    ],
    dependencies: [
        // Only linked on Linux (CI / dev boxes). Apple platforms use CryptoKit.
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
    ],
    targets: [
        .target(name: "CArgon2",
                path: "Sources/CArgon2",
                exclude: ["LICENSE", "UPSTREAM.md", "src/opt.c", "src/ref.c"],
                sources: [
                    "src/argon2.c",
                    "src/core.c",
                    "src/encoding.c",
                    "src/thread.c",
                    "src/blake2/blake2b.c",
                    "src/fill_segment.c",
                ],
                publicHeadersPath: "include",
                cSettings: [
                    .headerSearchPath("src"),
                    .headerSearchPath("src/blake2"),
                    // Debug builds would otherwise compile Argon2 at -O0, which
                    // makes a 64 MiB unlock unusably slow. -O3 is required here.
                    .unsafeFlags(["-O3", "-pthread"]),
                ],
                linkerSettings: [.linkedLibrary("pthread")]),
        // System libsqlite3 only. No ORM and no network telemetry.
        .target(name: "CSQLite3",
                path: "Sources/CSQLite3",
                publicHeadersPath: "include",
                linkerSettings: [.linkedLibrary("sqlite3")]),
        .target(name: "AgentKeyCore", dependencies: ["CArgon2", "CSQLite3", cryptoDep],
                swiftSettings: [.swiftLanguageMode(.v5)]),
        .target(name: "AgentKeyIPC", dependencies: ["AgentKeyCore"],
                swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "agentkeyd", dependencies: ["AgentKeyCore", "AgentKeyIPC"],
                          swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "agentkey", dependencies: ["AgentKeyCore", "AgentKeyIPC"],
                          swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "agentkey-mcp", dependencies: ["AgentKeyCore", "AgentKeyIPC"],
                          swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "AgentKeyCoreTests", dependencies: ["AgentKeyCore", "AgentKeyIPC"],
                    resources: [.copy("Fixtures")],
                    swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
