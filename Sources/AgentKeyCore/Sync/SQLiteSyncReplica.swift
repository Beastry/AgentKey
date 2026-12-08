import Foundation

public enum RecordStoreError: Error, Equatable, CustomStringConvertible {
    case sqlite(String)
    case corrupt(String)
    case exists(String)
    case wrongDevice(expected: String, found: String)
    case refusingToOverwriteSource(String)

    public var description: String {
        switch self {
        case .sqlite(let detail): return "sqlite: \(detail)"
        case .corrupt(let detail): return "record store corrupt: \(detail)"
        case .exists(let path): return "record store already exists: \(path)"
        case .wrongDevice(let expected, let found): return "record store belongs to device \(found), not \(expected)"
        case .refusingToOverwriteSource(let path): return "refusing to overwrite the source vault at \(path)"
        }
    }
}

/// Where the SQLite record store file lives.
///
/// Linux and macOS both use a normal directory (mode 0700) and `records.sqlite` (mode 0600).
/// The product path is ``AKPaths/recordStore``. TODO(mac): use the App Group container
/// `group.com.neardws.agentkey` and set `NSFileProtectionComplete` on the database file.
public enum RecordStoreLocation {
    public static func databaseURL(directory: URL, filename: String = AKPaths.recordStoreFilename) -> URL {
        directory.appendingPathComponent(filename)
    }
}

/// Vault header stored in `meta`, plus the device id the file was created with.
/// Ciphertext records are not part of this value. Readable without the vault key.
public struct RecordStoreHeader: Sendable {
    public var file: VaultFile
    public var device: DeviceID
}

/// SQLite record store with the same sync state machine as in-memory `SyncReplica`.
///
/// Records are AES-GCM ciphertext (`SyncRecord` AAD). Plaintext secrets are not written
/// to unencrypted columns. The file itself is not SQLCipher.
///
/// `receive(_:)` / `didSave` / `base` / `pending` follow `SyncReplica` and store that
/// single merge base under `serverPeer`. `receive(_:from:)` / `pending(for:)` / `delta`
/// / `accept` follow `PeerReplica`: per-peer bases and a monotonic `seq` for incremental pull.
/// `search_index` is rewritten on every decryptable insert and cleared on tombstones
/// (HMAC-SHA256, HKDF info `agentkey/search/v1`). AutoFill UI is still Phase 3.
public final class SQLiteSyncReplica: SyncReplicaDriving, @unchecked Sendable {
    /// Merge base used by the `SyncReplica`-compatible API (`base`, `receive(_:)`, `didSave`).
    public static let serverPeer = "agentkey/server"

    public let device: DeviceID
    public let url: URL
    let key: SymmetricKey

    private let db: SQLiteConnection
    private let lock = NSLock()
    /// Conflict notes only (no secret values). Not persisted; same lifetime as a process-local replica.
    private var conflictLog: [UUID: [MergeConflict]] = [:]

    private struct Row {
        var item: VaultItem?
        var meta: RecordMeta
        var ciphertext: Data?
        var pending: Bool
        var seq: UInt64
    }

    private struct BaseRow {
        var id: UUID
        var stamp: Stamp
        var item: VaultItem?
        var deleted: Bool
        var keyVersion: Int
        var ciphertext: Data?
    }

    /// What a test (or a later migration) can read back without decrypting into a vault item.
    struct PersistedRecord {
        var meta: RecordMeta
        var ciphertext: Data?
        var pending: Bool
        var seq: UInt64
    }

    public init(device: DeviceID, key: SymmetricKey, at url: URL) throws {
        self.device = device
        self.key = key
        self.url = url
        let parent = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let db = try SQLiteConnection(path: url.path)
        self.db = db
        do {
            try db.exec("PRAGMA journal_mode = DELETE")
            try db.exec("PRAGMA foreign_keys = ON")
            try db.exec("PRAGMA secure_delete = ON")
            try db.exec(Self.schemaSQL)
            let version = try Self.pragmaInt(db, "user_version")
            if version > 1 { throw RecordStoreError.corrupt("unsupported schema version \(version)") }
            try db.exec("PRAGMA user_version = 1")
            try Self.protect(url)
            try prepareDevice(device)
        } catch {
            db.close()
            throw error
        }
    }

    public func close() {
        lock.lock()
        defer { lock.unlock() }
        db.close()
    }

    deinit { close() }

    // MARK: SyncReplicaDriving

    public var records: [UUID: (item: VaultItem?, meta: RecordMeta)] {
        require {
            try read {
                var out: [UUID: (item: VaultItem?, meta: RecordMeta)] = [:]
                for row in try loadAll() { out[row.meta.id] = (row.item, row.meta) }
                return out
            }
        }
    }

    public var base: [UUID: (item: VaultItem?, stamp: Stamp)] {
        require {
            try read {
                var out: [UUID: (item: VaultItem?, stamp: Stamp)] = [:]
                for row in try loadBases(peer: Self.serverPeer) { out[row.id] = (row.item, row.stamp) }
                return out
            }
        }
    }

    public var pending: Set<UUID> {
        require { try read { Set(try loadAll().filter(\.pending).map(\.meta.id)) } }
    }

    public var conflicts: [UUID: [MergeConflict]] {
        lock.lock()
        defer { lock.unlock() }
        return conflictLog
    }

    public func item(_ id: UUID) -> VaultItem? {
        require { try read { try loadRecord(id)?.item } }
    }

    public var liveItems: [VaultItem] {
        require {
            try read {
                try loadAll().compactMap(\.item).sorted { ($0.title, $0.id.uuidString) < ($1.title, $1.id.uuidString) }
            }
        }
    }

    public func write(_ item: VaultItem) {
        require { try writeThrowing(item) }
    }

    func writeThrowing(_ item: VaultItem) throws {
        try mutate {
            let prev = try loadRecord(item.id)
            let meta = RecordMeta(id: item.id, revision: (prev?.meta.revision ?? 0) + 1,
                                  stamp: Stamp(lamport: try tick(), device: device), deleted: false, keyVersion: 1)
            let ct = try sealCiphertext(item, meta: meta)
            let seq = try allocateSeq()
            let pending = try pendingAgainstServer(id: item.id, stamp: meta.stamp)
            try insertRecord(meta: meta, ciphertext: ct, pending: pending, seq: seq)
        }
    }

    public func delete(_ id: UUID) {
        require { try deleteThrowing(id) }
    }

    func deleteThrowing(_ id: UUID) throws {
        try mutate {
            guard let prev = try loadRecord(id) else { return }
            let meta = RecordMeta(id: id, revision: prev.meta.revision + 1,
                                  stamp: Stamp(lamport: try tick(), device: device), deleted: true, keyVersion: 1)
            let seq = try allocateSeq()
            let pending = try pendingAgainstServer(id: id, stamp: meta.stamp)
            try insertRecord(meta: meta, ciphertext: nil, pending: pending, seq: seq)
        }
    }

    public func outgoing() throws -> [SyncRecord] {
        try read {
            try loadAll()
                .filter(\.pending)
                .sorted { $0.meta.id.uuidString < $1.meta.id.uuidString }
                .map { SyncRecord(meta: $0.meta, ciphertext: $0.ciphertext) }
        }
    }

    public func didSave(_ rec: SyncRecord) throws {
        try mutate {
            guard let local = try loadRecord(rec.meta.id), local.meta.stamp == rec.meta.stamp else { return }
            try writeBase(peer: Self.serverPeer, id: rec.meta.id, stamp: rec.meta.stamp,
                          deleted: local.meta.deleted, keyVersion: local.meta.keyVersion, ciphertext: local.ciphertext)
            try setPending(rec.meta.id, false)
        }
    }

    public func receive(_ rec: SyncRecord) throws {
        try mutate {
            try observe(rec.meta.stamp.lamport)
            let remoteItem = try rec.open(key: key)
            let id = rec.meta.id
            let local = try loadRecord(id)
            if local?.pending != true {
                let changed = local?.meta.stamp != rec.meta.stamp
                try writeBase(peer: Self.serverPeer, id: id, stamp: rec.meta.stamp,
                              deleted: rec.meta.deleted, keyVersion: rec.meta.keyVersion,
                              ciphertext: rec.meta.deleted ? nil : rec.ciphertext)
                let seq = try seqKeeping(existing: local, changed: changed)
                let pending = try pendingAgainstServer(id: id, stamp: rec.meta.stamp)
                try insertRecord(meta: rec.meta, ciphertext: rec.meta.deleted ? nil : rec.ciphertext, pending: pending, seq: seq)
                return
            }
            let baseItem = try loadBase(peer: Self.serverPeer, id: id)?.item
            let res = MergeEngine.merge(base: baseItem,
                                        local: Version(item: local!.item, stamp: local!.meta.stamp),
                                        remote: Version(item: remoteItem, stamp: rec.meta.stamp))
            if !res.conflicts.isEmpty { conflictLog[id, default: []].append(contentsOf: res.conflicts) }
            try writeBase(peer: Self.serverPeer, id: id, stamp: rec.meta.stamp,
                          deleted: rec.meta.deleted, keyVersion: rec.meta.keyVersion,
                          ciphertext: rec.meta.deleted ? nil : rec.ciphertext)
            if res.item == remoteItem {
                let changed = local!.meta.stamp != rec.meta.stamp
                let seq = try seqKeeping(existing: local, changed: changed)
                try insertRecord(meta: rec.meta, ciphertext: rec.meta.deleted ? nil : rec.ciphertext, pending: false, seq: seq)
            } else {
                let meta = RecordMeta(id: id, revision: max(local!.meta.revision, rec.meta.revision) + 1,
                                      stamp: Stamp(lamport: try tick(), device: device),
                                      deleted: res.item == nil, keyVersion: 1)
                let ct = try sealCiphertext(res.item, meta: meta)
                try insertRecord(meta: meta, ciphertext: ct, pending: true, seq: try allocateSeq())
            }
        }
    }

    // MARK: per-peer bases, seq, incremental pull

    public var seq: UInt64 {
        require { try read { try uintMeta(Meta.seq) } }
    }

    public func cursor(for peer: String) -> UInt64 {
        require { try read { try uintMeta(Meta.cursor(peer)) } }
    }

    public func setCursor(_ peer: String, _ value: UInt64) {
        require {
            try mutate {
                let current = try uintMeta(Meta.cursor(peer))
                try setUInt(Meta.cursor(peer), max(current, value))
            }
        }
    }

    /// Apply a record from `peer` using that peer's merge base (`PeerReplica.receive`).
    public func receive(_ record: SyncRecord, from peer: String) throws {
        try mutate {
            try observe(record.meta.stamp.lamport)
            let id = record.meta.id
            let remoteItem = try record.open(key: key)
            let current = try loadRecord(id)
            let remoteCT = record.meta.deleted ? nil : record.ciphertext
            if current?.meta.stamp == record.meta.stamp {
                try writeBase(peer: peer, id: id, stamp: record.meta.stamp, deleted: record.meta.deleted,
                              keyVersion: record.meta.keyVersion, ciphertext: remoteCT)
                try setPending(id, try pendingAgainstServer(id: id, stamp: record.meta.stamp))
                return
            }
            let peerBase = try loadBase(peer: peer, id: id)
            if current == nil || current!.meta.stamp == peerBase?.stamp {
                try writeBase(peer: peer, id: id, stamp: record.meta.stamp, deleted: record.meta.deleted,
                              keyVersion: record.meta.keyVersion, ciphertext: remoteCT)
                let pending = try pendingAgainstServer(id: id, stamp: record.meta.stamp)
                try insertRecord(meta: record.meta, ciphertext: remoteCT, pending: pending, seq: try allocateSeq())
                return
            }
            let res = MergeEngine.merge(base: peerBase?.item,
                                        local: Version(item: current!.item, stamp: current!.meta.stamp),
                                        remote: Version(item: remoteItem, stamp: record.meta.stamp))
            if !res.conflicts.isEmpty { conflictLog[id, default: []].append(contentsOf: res.conflicts) }
            try writeBase(peer: peer, id: id, stamp: record.meta.stamp, deleted: record.meta.deleted,
                          keyVersion: record.meta.keyVersion, ciphertext: remoteCT)
            if res.item == remoteItem {
                let pending = try pendingAgainstServer(id: id, stamp: record.meta.stamp)
                try insertRecord(meta: record.meta, ciphertext: remoteCT, pending: pending, seq: try allocateSeq())
            } else {
                let meta = RecordMeta(id: id, revision: max(current!.meta.revision, record.meta.revision) + 1,
                                      stamp: Stamp(lamport: try tick(), device: device),
                                      deleted: res.item == nil, keyVersion: 1)
                let ct = try sealCiphertext(res.item, meta: meta)
                let pending = try pendingAgainstServer(id: id, stamp: meta.stamp)
                try insertRecord(meta: meta, ciphertext: ct, pending: pending, seq: try allocateSeq())
            }
        }
    }

    /// Records whose stamp is not yet this peer's merge base, oldest seq first.
    public func pending(for peer: String) throws -> [(SyncRecord, Stamp?)] {
        try read {
            var out: [(SyncRecord, Stamp?)] = []
            for row in try loadAll().sorted(by: { $0.seq < $1.seq }) {
                let peerBase = try loadBase(peer: peer, id: row.meta.id)
                if row.meta.stamp != peerBase?.stamp {
                    out.append((SyncRecord(meta: row.meta, ciphertext: row.ciphertext), peerBase?.stamp))
                }
            }
            return out
        }
    }

    public func didAccept(_ id: UUID, stamp: Stamp, peer: String) {
        require {
            try mutate {
                guard let current = try loadRecord(id), current.meta.stamp == stamp else { return }
                try writeBase(peer: peer, id: id, stamp: stamp, deleted: current.meta.deleted,
                              keyVersion: current.meta.keyVersion, ciphertext: current.ciphertext)
                try setPending(id, try pendingAgainstServer(id: id, stamp: stamp))
            }
        }
    }

    /// Hub compare-and-set. Returns the hub's current record on conflict, nil when accepted or ignored.
    public func accept(_ record: SyncRecord, base: Stamp?) throws -> SyncRecord? {
        return try mutate {
            try observe(record.meta.stamp.lamport)
            let current = try loadRecord(record.meta.id)
            if current?.meta.stamp == record.meta.stamp { return nil }
            guard current?.meta.stamp == base else {
                return current.map { SyncRecord(meta: $0.meta, ciphertext: $0.ciphertext) }
            }
            _ = try record.open(key: key)
            let ct = record.meta.deleted ? nil : record.ciphertext
            let pending = try pendingAgainstServer(id: record.meta.id, stamp: record.meta.stamp)
            try insertRecord(meta: record.meta, ciphertext: ct, pending: pending, seq: try allocateSeq())
            return nil
        }
    }

    /// Records with `seq > since`, in seq order. `upTo` is the last seq in the page, or the replica seq if the page is empty.
    public func delta(since: UInt64, limit: Int = 500) throws -> (records: [SyncRecord], upTo: UInt64, more: Bool) {
        try read {
            let changed = try loadAll().filter { $0.seq > since }.sorted { $0.seq < $1.seq }
            let page = changed.prefix(max(limit, 0))
            let records = page.map { SyncRecord(meta: $0.meta, ciphertext: $0.ciphertext) }
            let head = try uintMeta(Meta.seq)
            let upTo = page.last?.seq ?? head
            return (records, upTo, changed.count > page.count)
        }
    }

    // MARK: one-shot JSON vault import

    /// Create an empty record store and write the vault header into `meta`.
    /// Removes a partial file if header setup fails. Does not write a JSON envelope.
    static func createEmpty(device: DeviceID, key: SymmetricKey, header: VaultFile, at url: URL) throws -> SQLiteSyncReplica {
        if FileManager.default.fileExists(atPath: url.path) {
            throw RecordStoreError.exists(url.path)
        }
        let replica: SQLiteSyncReplica
        do {
            replica = try SQLiteSyncReplica(device: device, key: key, at: url)
        } catch {
            removeDatabaseFiles(url)
            throw error
        }
        do {
            try replica.storeVaultHeader(header)
        } catch {
            replica.close()
            removeDatabaseFiles(url)
            throw error
        }
        return replica
    }

    /// Read `vault_id`, `account_id`, `kdf`, `wrapped_vk`, and `device` without the vault key.
    /// Opens the file read-only so a rejected password cannot change its bytes.
    public static func readHeader(at url: URL) throws -> RecordStoreHeader {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw RecordStoreError.corrupt("no record store at \(url.path)")
        }
        let db = try SQLiteConnection(path: url.path, readOnly: true)
        defer { db.close() }
        func blob(_ key: String) throws -> Data? {
            var found: Data?
            var saw = false
            try db.query("SELECT value FROM meta WHERE key = ?", bind: { try $0.bindText(1, key) }, row: {
                found = $0.columnBlob(0)
                saw = true
            })
            return saw ? found : nil
        }
        func text(_ key: String) throws -> String? {
            guard let data = try blob(key), !data.isEmpty else { return nil }
            return String(decoding: data, as: UTF8.self)
        }
        guard let deviceRaw = try text(Meta.device),
              let vaultRaw = try text(Meta.vaultID), let vaultID = UUID(uuidString: vaultRaw),
              let accountRaw = try text(Meta.accountID), let accountID = UUID(uuidString: accountRaw),
              let kdfBlob = try blob(Meta.kdf),
              let wrapped = try blob(Meta.wrappedVK)
        else { throw RecordStoreError.corrupt("record store missing vault header at \(url.path)") }
        let kdf = try JSONDecoder().decode(KDFParams.self, from: kdfBlob)
        var file = VaultFile(vaultID: vaultID, accountID: accountID, kdf: kdf, wrappedVaultKey: wrapped, items: [], updatedAt: Date())
        if let format = try text(Meta.vaultFormat), !format.isEmpty { file.format = format }
        return RecordStoreHeader(file: file, device: DeviceID(deviceRaw))
    }

    func updateVaultHeader(_ file: VaultFile) throws {
        try storeVaultHeader(file)
    }

    /// Copy an unlocked JSON envelope into a new SQLite record store.
    ///
    /// Reads `source` in memory (`Vault.unlockInMemory` — no KDF migration, no write).
    /// On failure, deletes a partial database and leaves `source` untouched.
    /// Refuses when `destination` already exists or is the same path as `source`.
    /// `Vault.openStorage` is the product caller: it then uses the SQLite file and,
    /// if the copied header is still PBKDF2, rewraps only that SQLite header.
    public static func importUnlockedJSONVault(at source: URL, password: String, secretKey: SecretKey,
                                               device: DeviceID, to destination: URL) throws -> SQLiteSyncReplica {
        let sourceURL = source.standardizedFileURL
        let destinationURL = destination.standardizedFileURL
        if sourceURL.path == destinationURL.path {
            throw RecordStoreError.refusingToOverwriteSource(sourceURL.path)
        }
        if FileManager.default.fileExists(atPath: destinationURL.path) {
            throw RecordStoreError.exists(destinationURL.path)
        }
        let vault = try Vault.unlockInMemory(at: sourceURL, password: password, secretKey: secretKey)
        let items = try vault.items().sorted { $0.id.uuidString < $1.id.uuidString }
        let partial = destinationURL.deletingLastPathComponent()
            .appendingPathComponent(".\(destinationURL.lastPathComponent).\(UUID().uuidString).partial")
        do {
            let replica = try SQLiteSyncReplica(device: device, key: vault.recordStoreKey, at: partial)
            do {
                for item in items { try replica.writeThrowing(item) }
                try replica.storeVaultHeader(vault.file)
            } catch {
                replica.close()
                removeDatabaseFiles(partial)
                throw error
            }
            replica.close()
            try FileManager.default.moveItem(at: partial, to: destinationURL)
            try protect(destinationURL)
            return try SQLiteSyncReplica(device: device, key: vault.recordStoreKey, at: destinationURL)
        } catch {
            removeDatabaseFiles(partial)
            throw error
        }
    }

    // MARK: inspection (tests)

    func persistedRecord(_ id: UUID) throws -> PersistedRecord? {
        try read {
            guard let row = try loadRecord(id) else { return nil }
            return PersistedRecord(meta: row.meta, ciphertext: row.ciphertext, pending: row.pending, seq: row.seq)
        }
    }

    func searchIndexRowCount() throws -> Int {
        try read { try count("SELECT COUNT(*) FROM search_index") }
    }

    struct SearchIndexEntry: Equatable {
        var tokenMAC: Data
        var id: UUID
    }

    /// Raw index rows (MAC + id). Tests use this to prove the table has no plaintext token.
    func searchIndexEntries() throws -> [SearchIndexEntry] {
        try read {
            var rows: [SearchIndexEntry] = []
            try db.query("SELECT token_mac, id FROM search_index", bind: { _ in }, row: { stmt in
                guard let mac = stmt.columnBlob(0), let id = UUID(uuidString: stmt.columnText(1)) else { return }
                rows.append(SearchIndexEntry(tokenMAC: mac, id: id))
            })
            return rows
        }
    }

    func schemaTableNames() throws -> [String] {
        try read {
            var names: [String] = []
            try db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                         bind: { _ in }, row: { names.append($0.columnText(0)) })
            return names
        }
    }

    func metaBlob(_ key: String) throws -> Data? {
        try read { try blobMeta(key) }
    }

    // MARK: storage

    private enum Meta {
        static let device = "device"
        static let lamport = "lamport"
        static let seq = "seq"
        static let schema = "schema"
        static let vaultID = "vault_id"
        static let accountID = "account_id"
        static let kdf = "kdf"
        static let wrappedVK = "wrapped_vk"
        static let vaultFormat = "vault_format"
        static func cursor(_ peer: String) -> String { "cursor/\(peer)" }
    }

    private static let schemaSQL = """
    CREATE TABLE IF NOT EXISTS meta(
      key TEXT PRIMARY KEY,
      value BLOB
    );
    CREATE TABLE IF NOT EXISTS records(
      id TEXT PRIMARY KEY,
      revision INTEGER NOT NULL,
      lamport INTEGER NOT NULL,
      device TEXT NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0,
      key_version INTEGER NOT NULL,
      ct BLOB,
      pending INTEGER NOT NULL DEFAULT 0,
      seq INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS records_seq ON records(seq);
    CREATE TABLE IF NOT EXISTS bases(
      peer TEXT NOT NULL,
      id TEXT NOT NULL,
      lamport INTEGER NOT NULL,
      device TEXT NOT NULL,
      deleted INTEGER NOT NULL,
      key_version INTEGER NOT NULL,
      ct BLOB,
      PRIMARY KEY(peer, id)
    );
    CREATE TABLE IF NOT EXISTS search_index(
      token_mac BLOB,
      id TEXT
    );
    CREATE INDEX IF NOT EXISTS search_index_token ON search_index(token_mac);
    """

    private func prepareDevice(_ device: DeviceID) throws {
        if let existing = try textMeta(Meta.device) {
            guard existing == device.raw else {
                throw RecordStoreError.wrongDevice(expected: device.raw, found: existing)
            }
            if let schema = try textMeta(Meta.schema), schema != "1" {
                throw RecordStoreError.corrupt("schema \(schema)")
            }
            return
        }
        if try count("SELECT COUNT(*) FROM records") > 0 {
            throw RecordStoreError.corrupt("records without a device id")
        }
        try setText(Meta.device, device.raw)
        try setUInt(Meta.lamport, 0)
        try setUInt(Meta.seq, 0)
        try setText(Meta.schema, "1")
    }

    private func storeVaultHeader(_ file: VaultFile) throws {
        try mutate {
            try setText(Meta.vaultID, file.vaultID.uuidString.lowercased())
            try setText(Meta.accountID, file.accountID.uuidString.lowercased())
            try setText(Meta.vaultFormat, file.format)
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            try setBlob(Meta.kdf, try encoder.encode(file.kdf))
            try setBlob(Meta.wrappedVK, file.wrappedVaultKey)
        }
    }

    /// TODO(mac): also set NSFileProtectionComplete once the file is in the App Group container.
    private static func protect(_ url: URL) throws {
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    static func removeDatabaseFiles(_ url: URL) {
        let fm = FileManager.default
        try? fm.removeItem(at: url)
        for suffix in ["-journal", "-wal", "-shm"] {
            try? fm.removeItem(at: URL(fileURLWithPath: url.path + suffix))
        }
    }

    private static func pragmaInt(_ db: SQLiteConnection, _ name: String) throws -> Int64 {
        var value: Int64 = 0
        var saw = false
        try db.query("PRAGMA \(name)", bind: { _ in }, row: {
            value = $0.columnInt(0)
            saw = true
        })
        if !saw { throw RecordStoreError.sqlite("PRAGMA \(name) returned no row") }
        return value
    }

    private func mutate<T>(_ body: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        var result: T!
        try db.transaction { result = try body() }
        return result
    }

    private func read<T>(_ body: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    private func require<T>(_ body: () throws -> T) -> T {
        do { return try body() }
        catch {
            let line = "SQLiteSyncReplica: \(error)\n"
            FileHandle.standardError.write(Data(line.utf8))
            preconditionFailure(line)
        }
    }

    private func tick() throws -> UInt64 {
        let next = try uintMeta(Meta.lamport) &+ 1
        try setUInt(Meta.lamport, next)
        return next
    }

    private func observe(_ remote: UInt64) throws {
        try setUInt(Meta.lamport, max(try uintMeta(Meta.lamport), remote))
    }

    private func allocateSeq() throws -> UInt64 {
        let next = try uintMeta(Meta.seq) &+ 1
        try setUInt(Meta.seq, next)
        return next
    }

    private func seqKeeping(existing: Row?, changed: Bool) throws -> UInt64 {
        if let existing, !changed { return existing.seq }
        return try allocateSeq()
    }

    private func pendingAgainstServer(id: UUID, stamp: Stamp) throws -> Bool {
        try loadBase(peer: Self.serverPeer, id: id)?.stamp != stamp
    }

    private func sealCiphertext(_ item: VaultItem?, meta: RecordMeta) throws -> Data? {
        let concrete = item ?? VaultItem(id: meta.id, kind: .secureNote, title: "")
        return try SyncRecord.seal(concrete, meta: meta, key: key).ciphertext
    }

    private func insertRecord(meta: RecordMeta, ciphertext: Data?, pending: Bool, seq: UInt64) throws {
        let sql = """
        INSERT INTO records (id, revision, lamport, device, deleted, key_version, ct, pending, seq)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          revision = excluded.revision,
          lamport = excluded.lamport,
          device = excluded.device,
          deleted = excluded.deleted,
          key_version = excluded.key_version,
          ct = excluded.ct,
          pending = excluded.pending,
          seq = excluded.seq
        """
        let stmt = try db.prepare(sql)
        try stmt.bindText(1, idText(meta.id))
        try stmt.bindInt(2, Int64(meta.revision))
        try stmt.bindUInt(3, meta.stamp.lamport)
        try stmt.bindText(4, meta.stamp.device.raw)
        try stmt.bindInt(5, meta.deleted ? 1 : 0)
        try stmt.bindInt(6, Int64(meta.keyVersion))
        try stmt.bindBlob(7, meta.deleted ? nil : ciphertext)
        try stmt.bindInt(8, pending ? 1 : 0)
        try stmt.bindUInt(9, seq)
        _ = try stmt.step()
        try replaceSearchIndex(meta: meta, ciphertext: meta.deleted ? nil : ciphertext)
    }

    /// Drop this id's tokens, then insert HMACs for the item just stored.
    /// A tombstone leaves no rows. A ciphertext that does not open throws, and the
    /// surrounding transaction rolls the record write back with the index change.
    private func replaceSearchIndex(meta: RecordMeta, ciphertext: Data?) throws {
        let delete = try db.prepare("DELETE FROM search_index WHERE id = ?")
        try delete.bindText(1, idText(meta.id))
        _ = try delete.step()
        guard !meta.deleted else { return }
        guard let item = try openItem(ciphertext, id: meta.id, keyVersion: meta.keyVersion, deleted: false) else { return }
        let idValue = idText(meta.id)
        for token in SearchIndex.tokens(for: item) {
            let insert = try db.prepare("INSERT INTO search_index (token_mac, id) VALUES (?, ?)")
            try insert.bindBlob(1, SearchIndex.tokenMAC(token, vaultKey: key))
            try insert.bindText(2, idValue)
            _ = try insert.step()
        }
    }

    /// Item ids whose indexed tokens include every token in `token`.
    ///
    /// `token` is normalized with ``SearchIndex/queryTokens(_:)`` (lowercase, `www.`
    /// stripped, URL reduced to its host, then split on punctuation). One token is a
    /// direct HMAC lookup. A domain or phrase must match all of its pieces, so
    /// `example.com` is not every item that has the label `com`.
    /// The search key is derived from the vault key and is not read from the database.
    public func candidateIDs(matching token: String) throws -> [UUID] {
        let tokens = SearchIndex.queryTokens(token)
        if tokens.isEmpty { return [] }
        return try read {
            var matched: Set<UUID>?
            for piece in tokens {
                let ids = try ids(matchingToken: piece)
                if var acc = matched {
                    acc.formIntersection(ids)
                    matched = acc
                } else {
                    matched = ids
                }
            }
            return (matched ?? []).sorted { $0.uuidString.lowercased() < $1.uuidString.lowercased() }
        }
    }

    private func ids(matchingToken token: String) throws -> Set<UUID> {
        let mac = SearchIndex.tokenMAC(token, vaultKey: key)
        var ids = Set<UUID>()
        try db.query("SELECT id FROM search_index WHERE token_mac = ?", bind: {
            try $0.bindBlob(1, mac)
        }, row: {
            if let id = UUID(uuidString: $0.columnText(0)) { ids.insert(id) }
        })
        return ids
    }

    private func setPending(_ id: UUID, _ pending: Bool) throws {
        let stmt = try db.prepare("UPDATE records SET pending = ? WHERE id = ?")
        try stmt.bindInt(1, pending ? 1 : 0)
        try stmt.bindText(2, idText(id))
        _ = try stmt.step()
    }

    private func writeBase(peer: String, id: UUID, stamp: Stamp, deleted: Bool, keyVersion: Int, ciphertext: Data?) throws {
        let sql = """
        INSERT INTO bases (peer, id, lamport, device, deleted, key_version, ct)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(peer, id) DO UPDATE SET
          lamport = excluded.lamport,
          device = excluded.device,
          deleted = excluded.deleted,
          key_version = excluded.key_version,
          ct = excluded.ct
        """
        let stmt = try db.prepare(sql)
        try stmt.bindText(1, peer)
        try stmt.bindText(2, idText(id))
        try stmt.bindUInt(3, stamp.lamport)
        try stmt.bindText(4, stamp.device.raw)
        try stmt.bindInt(5, deleted ? 1 : 0)
        try stmt.bindInt(6, Int64(keyVersion))
        try stmt.bindBlob(7, deleted ? nil : ciphertext)
        _ = try stmt.step()
    }

    private func loadRecord(_ id: UUID) throws -> Row? {
        let sql = """
        SELECT id, revision, lamport, device, deleted, key_version, ct, pending, seq
        FROM records WHERE id = ?
        """
        var found: Row?
        try db.query(sql, bind: { try $0.bindText(1, idText(id)) }, row: { found = try self.row($0) })
        return found
    }

    private func loadAll() throws -> [Row] {
        let sql = """
        SELECT id, revision, lamport, device, deleted, key_version, ct, pending, seq FROM records
        """
        var rows: [Row] = []
        try db.query(sql, bind: { _ in }, row: { rows.append(try self.row($0)) })
        return rows
    }

    private func row(_ stmt: SQLiteStatement) throws -> Row {
        let idString = stmt.columnText(0)
        guard let id = UUID(uuidString: idString) else { throw RecordStoreError.corrupt("record id \(idString)") }
        let deleted = stmt.columnInt(4) != 0
        let keyVersion = Int(stmt.columnInt(5))
        let ciphertext = deleted ? nil : stmt.columnBlob(6)
        let meta = RecordMeta(id: id, revision: Int(stmt.columnInt(1)),
                              stamp: Stamp(lamport: stmt.columnUInt(2), device: DeviceID(stmt.columnText(3))),
                              deleted: deleted, keyVersion: keyVersion)
        let item = try openItem(ciphertext, id: id, keyVersion: keyVersion, deleted: deleted)
        return Row(item: item, meta: meta, ciphertext: ciphertext, pending: stmt.columnInt(7) != 0, seq: stmt.columnUInt(8))
    }

    private func loadBase(peer: String, id: UUID) throws -> BaseRow? {
        let sql = "SELECT id, lamport, device, deleted, key_version, ct FROM bases WHERE peer = ? AND id = ?"
        var found: BaseRow?
        try db.query(sql, bind: {
            try $0.bindText(1, peer)
            try $0.bindText(2, idText(id))
        }, row: { found = try self.baseRow($0) })
        return found
    }

    private func loadBases(peer: String) throws -> [BaseRow] {
        let sql = "SELECT id, lamport, device, deleted, key_version, ct FROM bases WHERE peer = ?"
        var rows: [BaseRow] = []
        try db.query(sql, bind: { try $0.bindText(1, peer) }, row: { rows.append(try self.baseRow($0)) })
        return rows
    }

    private func baseRow(_ stmt: SQLiteStatement) throws -> BaseRow {
        let idString = stmt.columnText(0)
        guard let id = UUID(uuidString: idString) else { throw RecordStoreError.corrupt("base id \(idString)") }
        let deleted = stmt.columnInt(3) != 0
        let keyVersion = Int(stmt.columnInt(4))
        let ciphertext = deleted ? nil : stmt.columnBlob(5)
        let stamp = Stamp(lamport: stmt.columnUInt(1), device: DeviceID(stmt.columnText(2)))
        let item = try openItem(ciphertext, id: id, keyVersion: keyVersion, deleted: deleted)
        return BaseRow(id: id, stamp: stamp, item: item, deleted: deleted, keyVersion: keyVersion, ciphertext: ciphertext)
    }

    private func openItem(_ ciphertext: Data?, id: UUID, keyVersion: Int, deleted: Bool) throws -> VaultItem? {
        if deleted || ciphertext == nil { return nil }
        let meta = RecordMeta(id: id, stamp: Stamp(lamport: 0, device: device), deleted: false, keyVersion: keyVersion)
        do {
            return try SyncRecord(meta: meta, ciphertext: ciphertext).open(key: key)
        } catch {
            throw RecordStoreError.corrupt("cannot open record \(id.uuidString): \(error)")
        }
    }

    private func idText(_ id: UUID) -> String { id.uuidString.lowercased() }

    private func count(_ sql: String) throws -> Int {
        var value = 0
        try db.query(sql, bind: { _ in }, row: { value = Int($0.columnInt(0)) })
        return value
    }

    private func textMeta(_ key: String) throws -> String? {
        guard let data = try blobMeta(key), !data.isEmpty else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    private func blobMeta(_ key: String) throws -> Data? {
        var found: Data?
        var saw = false
        try db.query("SELECT value FROM meta WHERE key = ?", bind: { try $0.bindText(1, key) }, row: {
            found = $0.columnBlob(0)
            saw = true
        })
        return saw ? found : nil
    }

    private func uintMeta(_ key: String) throws -> UInt64 {
        guard let text = try textMeta(key) else { return 0 }
        guard let value = UInt64(text) else { throw RecordStoreError.corrupt("meta \(key) = \(text)") }
        return value
    }

    private func setText(_ key: String, _ value: String) throws {
        try setBlob(key, Data(value.utf8))
    }

    private func setUInt(_ key: String, _ value: UInt64) throws {
        try setText(key, String(value))
    }

    private func setBlob(_ key: String, _ value: Data) throws {
        let stmt = try db.prepare("""
        INSERT INTO meta (key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """)
        try stmt.bindText(1, key)
        try stmt.bindBlob(2, value)
        _ = try stmt.step()
    }
}
