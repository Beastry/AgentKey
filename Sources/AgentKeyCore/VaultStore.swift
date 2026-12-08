import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// On-disk JSON envelope. Everything except KDF params / ids is AES-256-GCM ciphertext.
public struct VaultFile: Codable, Sendable {
    public var format: String = "agentkey-vault"
    public var version: Int = 1
    public var vaultID: UUID
    public var accountID: UUID
    public var kdf: KDFParams
    /// VK sealed with AUK, AAD = "agentkey/vk|<vaultID>"
    public var wrappedVaultKey: Data
    public var items: [EncryptedItem]
    public var updatedAt: Date
}

public struct EncryptedItem: Codable, Sendable {
    public var id: UUID
    public var revision: Int
    /// VaultItem JSON sealed with VK, AAD = "agentkey/item|<vaultID>|<itemID>|<revision>"
    public var blob: Data
}

public enum VaultError: Error, CustomStringConvertible {
    case badPassword, notFound(String), ambiguous(String), corrupt(String), exists(String)
    public var description: String {
        switch self {
        case .badPassword: return "wrong master password or Secret Key"
        case .notFound(let s): return "item not found: \(s)"
        case .ambiguous(let s): return "more than one item matches: \(s)"
        case .corrupt(let s): return "vault corrupt: \(s)"
        case .exists(let s): return "already exists: \(s)"
        }
    }
}

/// An unlocked vault. Holds the VK in memory.
///
/// Runtime default (`createRecordStore` / `openStorage`): items live in ``recordStore``
/// (`records.sqlite`). Writes are SQLite rows — ciphertext in `ct`, deletes as tombstones.
/// `create(at:)` / `unlock(at:)` still open a legacy JSON envelope so existing envelopes
/// and the one-shot importer keep working. A JSON vault re-reads the file in `reload()`
/// so the daemon and CLI can both write it.
public final class Vault: @unchecked Sendable {
    public let url: URL
    public private(set) var file: VaultFile
    /// SQLite record store for this vault. Nil when `url` is a JSON envelope.
    public let recordStore: SQLiteSyncReplica?
    private let vk: SymmetricKey

    static func vkAAD(_ v: UUID) -> Data { Data("agentkey/vk|\(v.uuidString)".utf8) }
    static func itemAAD(_ v: UUID, _ i: UUID, _ r: Int) -> Data { Data("agentkey/item|\(v.uuidString)|\(i.uuidString)|\(r)".utf8) }

    public static var encoder: JSONEncoder {
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]; e.dateEncodingStrategy = .iso8601; return e
    }
    public static var decoder: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }

    /// Create a brand-new vault. Returns the vault and the freshly generated Secret Key
    /// (caller must store it in the Keychain and show it to the user once).
    public static func create(at url: URL, password: String, kdf: KDFParams = .argon2idDefault(),
                              secretKey: SecretKey = .generate()) throws -> (Vault, SecretKey) {
        if FileManager.default.fileExists(atPath: url.path) { throw VaultError.exists(url.path) }
        let accountID = UUID(), vaultID = UUID()
        let auk = try KeyHierarchy.accountUnlockKey(password: password, secretKey: secretKey, accountID: accountID, params: kdf)
        let vk = SymmetricKey(size: .bits256)
        let wrapped = try KeyHierarchy.seal(vk.data, key: auk, aad: vkAAD(vaultID))
        let f = VaultFile(vaultID: vaultID, accountID: accountID, kdf: kdf, wrappedVaultKey: wrapped, items: [], updatedAt: Date())
        let v = Vault(url: url, file: f, vk: vk)
        try v.save()
        return (v, secretKey)
    }

    /// Create the runtime SQLite record store. Does not write `vault.akv`.
    /// File mode is 0600. The directory is created at 0700.
    /// TODO(mac): App Group + NSFileProtectionComplete — see ``AKPaths/recordStore``.
    public static func createRecordStore(at url: URL, password: String, kdf: KDFParams = .argon2idDefault(),
                                         secretKey: SecretKey = .generate(),
                                         device: DeviceID = .generate()) throws -> (Vault, SecretKey) {
        if FileManager.default.fileExists(atPath: url.path) { throw VaultError.exists(url.path) }
        let accountID = UUID(), vaultID = UUID()
        let auk = try KeyHierarchy.accountUnlockKey(password: password, secretKey: secretKey, accountID: accountID, params: kdf)
        let vk = SymmetricKey(size: .bits256)
        let wrapped = try KeyHierarchy.seal(vk.data, key: auk, aad: vkAAD(vaultID))
        let f = VaultFile(vaultID: vaultID, accountID: accountID, kdf: kdf, wrappedVaultKey: wrapped, items: [], updatedAt: Date())
        let replica = try SQLiteSyncReplica.createEmpty(device: device, key: vk, header: f, at: url)
        return (Vault(url: url, file: f, vk: vk, recordStore: replica), secretKey)
    }

    /// Open an existing SQLite record store. A legacy PBKDF2 header is rewrapped in `meta`
    /// only after the password unwraps the vault key. A wrong password does not write the file.
    public static func unlockRecordStore(at url: URL, password: String, secretKey: SecretKey) throws -> Vault {
        let header = try SQLiteSyncReplica.readHeader(at: url)
        let auk = try KeyHierarchy.accountUnlockKey(password: password, secretKey: secretKey, accountID: header.file.accountID, params: header.file.kdf)
        guard let raw = try? KeyHierarchy.open(header.file.wrappedVaultKey, key: auk, aad: vkAAD(header.file.vaultID)) else {
            throw VaultError.badPassword
        }
        let vk = SymmetricKey(data: raw)
        let replica = try SQLiteSyncReplica(device: header.device, key: vk, at: url)
        let vault = Vault(url: url, file: header.file, vk: vk, recordStore: replica)
        if header.file.kdf.needsArgon2idMigration {
            try vault.migrateLegacyPasswordKDF(password: password, secretKey: secretKey)
        }
        return vault
    }

    /// Product open: SQLite if `records.sqlite` is already in `directory`, otherwise import
    /// `vault.akv` once and use SQLite after that.
    ///
    /// Import uses ``SQLiteSyncReplica/importUnlockedJSONVault(at:password:secretKey:device:to:)``,
    /// which decrypts in memory and does not write the source. If that copied header is still
    /// PBKDF2, only the SQLite `meta` row is rewrapped to Argon2id. A failed import deletes a
    /// partial database. If the source bytes ever differ from the pre-import snapshot, they are
    /// restored and the new database is discarded. When both files exist, SQLite wins and
    /// `vault.akv` is left untouched.
    public static func openStorage(directory: URL, password: String, secretKey: SecretKey) throws -> Vault {
        let sqliteURL = RecordStoreLocation.databaseURL(directory: directory, filename: AKPaths.recordStoreFilename)
        if FileManager.default.fileExists(atPath: sqliteURL.path) {
            return try unlockRecordStore(at: sqliteURL, password: password, secretKey: secretKey)
        }
        let jsonURL = directory.appendingPathComponent(AKPaths.legacyVaultFilename)
        guard FileManager.default.fileExists(atPath: jsonURL.path) else {
            throw VaultError.notFound("no \(AKPaths.recordStoreFilename) or \(AKPaths.legacyVaultFilename) in \(directory.path)")
        }
        let before = try Data(contentsOf: jsonURL)
        let replica: SQLiteSyncReplica
        do {
            replica = try SQLiteSyncReplica.importUnlockedJSONVault(
                at: jsonURL, password: password, secretKey: secretKey,
                device: .generate(), to: sqliteURL)
        } catch {
            restoreLegacyEnvelopeIfRewritten(jsonURL, before)
            throw error
        }
        do {
            try rejectLegacyEnvelopeRewrite(jsonURL, before)
            let header = try SQLiteSyncReplica.readHeader(at: sqliteURL)
            let vault = Vault(url: sqliteURL, file: header.file, vk: replica.key, recordStore: replica)
            if vault.file.kdf.needsArgon2idMigration {
                try vault.migrateLegacyPasswordKDF(password: password, secretKey: secretKey)
            }
            try rejectLegacyEnvelopeRewrite(jsonURL, before)
            return vault
        } catch {
            replica.close()
            SQLiteSyncReplica.removeDatabaseFiles(sqliteURL)
            restoreLegacyEnvelopeIfRewritten(jsonURL, before)
            throw error
        }
    }

    private static func rejectLegacyEnvelopeRewrite(_ url: URL, _ before: Data) throws {
        let after: Data
        do { after = try Data(contentsOf: url) } catch {
            throw VaultError.corrupt("vault.akv missing after import (\(error))")
        }
        guard after == before else {
            restoreLegacyEnvelopeIfRewritten(url, before)
            throw VaultError.corrupt("import rewrote \(url.path); previous bytes restored")
        }
    }

    /// Writes `before` back only when the file is no longer that snapshot.
    private static func restoreLegacyEnvelopeIfRewritten(_ url: URL, _ before: Data) {
        guard let after = try? Data(contentsOf: url), after != before else { return }
        let dir = url.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        FileManager.default.createFile(atPath: tmp.path, contents: before, attributes: [.posixPermissions: 0o600])
        guard rename(tmp.path, url.path) == 0 else {
            try? FileManager.default.removeItem(at: tmp)
            return
        }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Decrypt an envelope in memory. Does not migrate a legacy KDF and does not write the file.
    /// The SQLite importer uses this so a failed or successful import cannot rewrite `vault.akv`.
    static func unlockInMemory(at url: URL, password: String, secretKey: SecretKey) throws -> Vault {
        let f = try readFile(url)
        let auk = try KeyHierarchy.accountUnlockKey(password: password, secretKey: secretKey, accountID: f.accountID, params: f.kdf)
        guard let raw = try? KeyHierarchy.open(f.wrappedVaultKey, key: auk, aad: vkAAD(f.vaultID)) else { throw VaultError.badPassword }
        return Vault(url: url, file: f, vk: SymmetricKey(data: raw))
    }

    /// Vault key for a one-shot copy into the SQLite record store. Not persisted in the clear.
    var recordStoreKey: SymmetricKey { vk }

    public static func unlock(at url: URL, password: String, secretKey: SecretKey) throws -> Vault {
        let f = try readFile(url)
        let auk = try KeyHierarchy.accountUnlockKey(password: password, secretKey: secretKey, accountID: f.accountID, params: f.kdf)
        guard let raw = try? KeyHierarchy.open(f.wrappedVaultKey, key: auk, aad: vkAAD(f.vaultID)) else { throw VaultError.badPassword }
        let vault = Vault(url: url, file: f, vk: SymmetricKey(data: raw))
        // One-shot migration: same password, new Argon2id salt, vault key unchanged.
        // A wrong password never reaches this write. A failed save leaves the old file.
        if f.kdf.needsArgon2idMigration {
            try vault.migrateLegacyPasswordKDF(password: password, secretKey: secretKey)
        }
        return vault
    }

    static func readFile(_ url: URL) throws -> VaultFile {
        let d = try Data(contentsOf: url)
        let f = try decoder.decode(VaultFile.self, from: d)
        guard f.format == "agentkey-vault", f.version == 1 else { throw VaultError.corrupt("unknown format/version") }
        return f
    }

    init(url: URL, file: VaultFile, vk: SymmetricKey, recordStore: SQLiteSyncReplica? = nil) {
        self.url = url; self.file = file; self.vk = vk; self.recordStore = recordStore
    }

    /// Pick up writes made by another process. SQLite reads are already live; the JSON
    /// envelope is re-read from disk.
    public func reload() throws {
        if recordStore != nil { return }
        let f = try Self.readFile(url)
        guard f.vaultID == file.vaultID else { throw VaultError.corrupt("vault id changed") }
        file = f
    }

    public func items() throws -> [VaultItem] {
        if let recordStore { return recordStore.liveItems }
        return try file.items.map { e in
            let pt = try KeyHierarchy.open(e.blob, key: vk, aad: Self.itemAAD(file.vaultID, e.id, e.revision))
            return try Self.decoder.decode(VaultItem.self, from: pt)
        }
    }

    public func upsert(_ item: VaultItem) throws {
        let item = preparedUpsert(item)
        if let recordStore {
            try recordStore.writeThrowing(item)
            return
        }
        let rev = (file.items.first { $0.id == item.id }?.revision ?? 0) + 1
        let blob = try KeyHierarchy.seal(try Self.encoder.encode(item), key: vk, aad: Self.itemAAD(file.vaultID, item.id, rev))
        file.items.removeAll { $0.id == item.id }
        file.items.append(EncryptedItem(id: item.id, revision: rev, blob: blob))
        try save()
    }

    /// History and rotation bookkeeping shared by the JSON envelope and the SQLite record store.
    private func preparedUpsert(_ item: VaultItem) -> VaultItem {
        var item = item
        item.updatedAt = Date()
        if let old = try? self.item(id: item.id) {
            let pid = item.primaryFieldID
            if let of = old.fields.first(where: { $0.id == pid }), let nf = item.fields.first(where: { $0.id == pid }), of.value != nf.value {
                item.recordHistory("changed", fields: [of])
                item.passwordChangedAt = item.updatedAt
            }
        } else if item.passwordChangedAt == nil {
            item.passwordChangedAt = item.createdAt
        }
        return item
    }

    /// Store an item exactly as given (no history/timestamp bookkeeping). Used by the sync bridge,
    /// where the item already carries merged history from other devices.
    public func put(_ item: VaultItem) throws {
        if let recordStore {
            try recordStore.writeThrowing(item)
            return
        }
        let rev = (file.items.first { $0.id == item.id }?.revision ?? 0) + 1
        let blob = try KeyHierarchy.seal(try Self.encoder.encode(item), key: vk, aad: Self.itemAAD(file.vaultID, item.id, rev))
        file.items.removeAll { $0.id == item.id }
        file.items.append(EncryptedItem(id: item.id, revision: rev, blob: blob))
        try save()
    }

    public var vaultID: UUID { file.vaultID }

    public func item(id: UUID) throws -> VaultItem? {
        if let recordStore { return recordStore.item(id) }
        guard let e = file.items.first(where: { $0.id == id }) else { return nil }
        let pt = try KeyHierarchy.open(e.blob, key: vk, aad: Self.itemAAD(file.vaultID, e.id, e.revision))
        return try Self.decoder.decode(VaultItem.self, from: pt)
    }

    /// Mark an item as used (agent release / AutoFill) for staleness tracking.
    public func touch(id: UUID, at date: Date = Date()) throws {
        guard var i = try item(id: id) else { return }
        i.lastUsedAt = date
        if let recordStore {
            try recordStore.writeThrowing(i)
            return
        }
        let rev = (file.items.first { $0.id == id }?.revision ?? 0) + 1
        let blob = try KeyHierarchy.seal(try Self.encoder.encode(i), key: vk, aad: Self.itemAAD(file.vaultID, id, rev))
        file.items.removeAll { $0.id == id }
        file.items.append(EncryptedItem(id: id, revision: rev, blob: blob))
        try save()
    }

    /// Keyed hashing for hygiene analysis (never exported).
    public var healthKey: SymmetricKey { KeyHierarchy.subkey(vk, purpose: "health") }

    /// Candidate ids for a plaintext search token. See ``SQLiteSyncReplica/candidateIDs(matching:)``.
    /// A legacy JSON envelope has no `search_index` and returns an empty list.
    public func candidateIDs(matching token: String) throws -> [UUID] {
        guard let recordStore else { return [] }
        return try recordStore.candidateIDs(matching: token)
    }

    public func delete(id: UUID) throws {
        if let recordStore {
            try recordStore.deleteThrowing(id)
            return
        }
        file.items.removeAll { $0.id == id }
        try save()
    }

    /// Resolve by UUID, exact title (case-insensitive), or URL-encoded title.
    public func resolve(_ ref: ItemRef) throws -> VaultItem {
        let all = try items()
        if let u = UUID(uuidString: ref.item), let i = all.first(where: { $0.id == u }) { return i }
        let m = all.filter { $0.title.caseInsensitiveCompare(ref.item) == .orderedSame }
        if m.count > 1 { throw VaultError.ambiguous(ref.item) }
        guard let i = m.first else { throw VaultError.notFound(ref.item) }
        return i
    }

    public var auditKey: SymmetricKey { KeyHierarchy.subkey(vk, purpose: "audit") }

    /// Re-wrap VK under Argon2id. Item ciphertext stays sealed with the same VK.
    private func migrateLegacyPasswordKDF(password: String, secretKey: SecretKey) throws {
        let newParams = KDFParams.argon2idDefault()
        let auk = try KeyHierarchy.accountUnlockKey(password: password, secretKey: secretKey,
                                                    accountID: file.accountID, params: newParams)
        let wrapped = try KeyHierarchy.seal(vk.data, key: auk, aad: Self.vkAAD(file.vaultID))
        let previousKDF = file.kdf
        let previousWrap = file.wrappedVaultKey
        let previousUpdated = file.updatedAt
        file.kdf = newParams
        file.wrappedVaultKey = wrapped
        do {
            try persistHeader()
        } catch {
            file.kdf = previousKDF
            file.wrappedVaultKey = previousWrap
            file.updatedAt = previousUpdated
            throw error
        }
    }

    /// JSON envelopes rewrite `vault.akv`. A SQLite vault updates `meta` and does not
    /// touch a legacy envelope, and `save()` must not encode JSON over `records.sqlite`.
    private func persistHeader() throws {
        if let recordStore {
            try recordStore.updateVaultHeader(file)
        } else {
            try save()
        }
    }

    public func save() throws {
        if recordStore != nil { return }
        file.updatedAt = Date()
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let data = try Self.encoder.encode(file)
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600])
        // POSIX rename(2) is atomic within a directory: readers see old or new file, never half.
        guard rename(tmp.path, url.path) == 0 else {
            try? FileManager.default.removeItem(at: tmp)
            throw VaultError.corrupt("atomic rename failed (errno \(errno))")
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

extension Vault {
    /// Read the (unencrypted) account id so the Secret Key can be fetched before unlocking.
    public static func accountID(at url: URL) throws -> UUID { try readFile(url).accountID }
    public static func vaultID(at url: URL) throws -> UUID { try readFile(url).vaultID }

    /// Account id from `records.sqlite` when that file exists, otherwise from `vault.akv`.
    public static func accountID(in directory: URL) throws -> UUID { try identity(in: directory, \.accountID) }
    /// Vault id from `records.sqlite` when that file exists, otherwise from `vault.akv`.
    public static func vaultID(in directory: URL) throws -> UUID { try identity(in: directory, \.vaultID) }

    private static func identity(in directory: URL, _ key: KeyPath<VaultFile, UUID>) throws -> UUID {
        let sqlite = RecordStoreLocation.databaseURL(directory: directory, filename: AKPaths.recordStoreFilename)
        if FileManager.default.fileExists(atPath: sqlite.path) {
            return try SQLiteSyncReplica.readHeader(at: sqlite).file[keyPath: key]
        }
        return try readFile(directory.appendingPathComponent(AKPaths.legacyVaultFilename))[keyPath: key]
    }
}
