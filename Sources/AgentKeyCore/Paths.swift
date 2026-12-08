import Foundation

public enum AKPaths {
    /// ~/Library/Application Support/AgentKey on macOS; $XDG_DATA_HOME/agentkey elsewhere.
    /// Override with AGENTKEY_HOME (used by tests).
    public static var home: URL {
        if let o = ProcessInfo.processInfo.environment["AGENTKEY_HOME"], !o.isEmpty { return URL(fileURLWithPath: o) }
        #if os(macOS) || os(iOS)
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AgentKey", isDirectory: true)
        #else
        let base = ProcessInfo.processInfo.environment["XDG_DATA_HOME"].map { URL(fileURLWithPath: $0) }
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share")
        return base.appendingPathComponent("agentkey", isDirectory: true)
        #endif
    }
    /// Legacy JSON envelope. Not created by `agentkey init`. When this file exists and
    /// ``recordStore`` does not, a successful unlock imports it and then uses SQLite.
    /// That import does not rewrite this file.
    public static let legacyVaultFilename = "vault.akv"
    public static var vault: URL { home.appendingPathComponent(legacyVaultFilename) }

    /// Runtime record store. `records.sqlite` inside ``home``, mode 0600.
    /// macOS: `~/Library/Application Support/AgentKey/records.sqlite`.
    /// Linux: `$XDG_DATA_HOME/agentkey/records.sqlite` or `~/.local/share/agentkey/records.sqlite`.
    /// Override the directory with `AGENTKEY_HOME`.
    /// TODO(mac): App Group container `group.com.neardws.agentkey` and `NSFileProtectionComplete`.
    public static let recordStoreFilename = "records.sqlite"
    public static var recordStore: URL { RecordStoreLocation.databaseURL(directory: home, filename: recordStoreFilename) }
    public static var socket: URL { home.appendingPathComponent("agent.sock") }
    public static var audit: URL { home.appendingPathComponent("audit.jsonl") }
    public static var policy: URL { home.appendingPathComponent("policy.json") }
    public static var syncDir: URL { home.appendingPathComponent("sync", isDirectory: true) }
    public static var secretKeyFile: URL { home.appendingPathComponent("secret-key.txt") }
}
