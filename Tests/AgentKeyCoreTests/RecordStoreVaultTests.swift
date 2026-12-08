import XCTest
@testable import AgentKeyCore

/// Runtime vault: SQLite record store, read-only import of vault.akv, sync bridge sees pending/seq.
final class RecordStoreVaultTests: XCTestCase {
    var dir: URL!
    let fast = KDFParams(algorithm: KDFParams.legacyPBKDF2Algorithm, iterations: 1000,
                         memoryKiB: nil, parallelism: nil, salt: AKRandom.bytes(16))

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("ak-sqlite-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    func testCreateUpsertDeleteUsesCiphertextTombstoneAndSeq() throws {
        let url = dir.appendingPathComponent(AKPaths.recordStoreFilename)
        let secret = "record-secret-ZZ9-unique"
        let (vault, secretKey) = try Vault.createRecordStore(at: url, password: "correct horse battery", kdf: tinyArgon)
        let store = try XCTUnwrap(vault.recordStore)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent(AKPaths.legacyVaultFilename).path))
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)

        var item = VaultItem.login(title: "GitHub", username: "neil", password: secret, url: "https://github.com")
        try vault.upsert(item)
        let row = try XCTUnwrap(try store.persistedRecord(item.id))
        XCTAssertFalse(row.meta.deleted)
        XCTAssertNotNil(row.ciphertext)
        XCTAssertEqual(row.pending, true)
        XCTAssertEqual(row.seq, 1)
        XCTAssertEqual(row.meta.revision, 1)
        XCTAssertEqual(try vault.items().count, 1)
        XCTAssertEqual(try vault.item(id: item.id)?.fields.first { $0.id == "password" }?.value, secret)
        XCTAssertFalse(String(decoding: try Data(contentsOf: url), as: UTF8.self).contains(secret))
        XCTAssertFalse(String(decoding: row.ciphertext!, as: UTF8.self).contains(secret))

        item.fields[1].value = "record-secret-ZZ9-rotated"
        try vault.upsert(item)
        let edited = try XCTUnwrap(try store.persistedRecord(item.id))
        XCTAssertEqual(edited.meta.revision, 2)
        XCTAssertEqual(edited.seq, 2)
        XCTAssertEqual(edited.pending, true)
        let history = try XCTUnwrap(try vault.item(id: item.id)?.history)
        XCTAssertTrue(history.contains { $0.fields.contains { $0.value == secret } })

        try vault.delete(id: item.id)
        let tomb = try XCTUnwrap(try store.persistedRecord(item.id))
        XCTAssertTrue(tomb.meta.deleted)
        XCTAssertNil(tomb.ciphertext)
        XCTAssertGreaterThan(tomb.seq, edited.seq)
        XCTAssertNil(try vault.item(id: item.id))
        XCTAssertTrue(try vault.items().isEmpty)

        let again = try Vault.unlockRecordStore(at: url, password: "correct horse battery", secretKey: secretKey)
        XCTAssertTrue(try again.items().isEmpty)
        let reopened = try XCTUnwrap(again.recordStore)
        XCTAssertEqual(try reopened.persistedRecord(item.id)?.meta.deleted, true)
    }

    func testWriteIsVisibleToSyncBridgeAsPending() throws {
        let url = dir.appendingPathComponent(AKPaths.recordStoreFilename)
        let secret = "bridge-secret-ZZ9-unique"
        let (vault, _) = try Vault.createRecordStore(at: url, password: "correct horse battery", kdf: fast)
        let item = VaultItem.apiToken(title: "OpenAI", token: secret)
        try vault.upsert(item)

        let row = try XCTUnwrap(try vault.recordStore?.persistedRecord(item.id))
        XCTAssertEqual(row.pending, true)
        XCTAssertGreaterThan(row.seq, 0)
        XCTAssertNotNil(row.ciphertext)
        XCTAssertFalse(row.meta.deleted)

        let node = try SyncNode(dir: dir.appendingPathComponent("sync"), deviceName: "test-mac")
        _ = try node.initHome(vaultID: vault.vaultID)
        let counts = try node.reconcile(vault: vault)
        XCTAssertEqual(counts.toReplica, 1)
        XCTAssertEqual(counts.toVault, 0)
        XCTAssertEqual(node.replica?.item(item.id)?.fields.first?.value, secret)
        let still = try XCTUnwrap(try vault.recordStore?.persistedRecord(item.id))
        XCTAssertEqual(still.pending, true)
        XCTAssertEqual(still.seq, row.seq)
        XCTAssertFalse(String(decoding: try Data(contentsOf: url), as: UTF8.self).contains(secret))
    }

    func testOpenStorageImportsJSONVaultWithoutChangingBytes() throws {
        let json = dir.appendingPathComponent(AKPaths.legacyVaultFilename)
        let sqlite = dir.appendingPathComponent(AKPaths.recordStoreFilename)
        let secret = "migrate-secret-ZZ9-unique"
        let (created, secretKey) = try Vault.create(at: json, password: "correct horse battery", kdf: fast)
        try created.upsert(.login(title: "ImportTitleZZ9Unique", username: "neil", password: secret))
        try created.upsert(.apiToken(title: "OpenAI", token: "sk-migrate-ZZ9"))
        let before = try Data(contentsOf: json)

        XCTAssertThrowsError(try Vault.openStorage(directory: dir, password: "wrong horse battery", secretKey: secretKey)) { error in
            guard case VaultError.badPassword = error else { return XCTFail("expected badPassword, got \(error)") }
        }
        XCTAssertEqual(try Data(contentsOf: json), before)
        XCTAssertFalse(FileManager.default.fileExists(atPath: sqlite.path))

        let opened = try Vault.openStorage(directory: dir, password: "correct horse battery", secretKey: secretKey)
        XCTAssertEqual(try Data(contentsOf: json), before, "import must not rewrite vault.akv")
        XCTAssertEqual(try opened.items().count, 2)
        let titles = Set(try opened.items().map(\.title))
        XCTAssertEqual(titles, ["ImportTitleZZ9Unique", "OpenAI"])
        XCTAssertEqual(try opened.items().first { $0.title == "ImportTitleZZ9Unique" }?.fields.first { $0.id == "password" }?.value, secret)
        XCTAssertNotNil(opened.recordStore)
        XCTAssertEqual(opened.file.kdf.algorithm, KDFParams.argon2idAlgorithm)
        XCTAssertEqual(try Vault.readFile(json).kdf, created.file.kdf, "source envelope keeps its PBKDF2 header")
        XCTAssertFalse(String(decoding: try Data(contentsOf: sqlite), as: UTF8.self).contains(secret))
        XCTAssertFalse(String(decoding: try Data(contentsOf: sqlite), as: UTF8.self).contains("ImportTitleZZ9Unique"))

        let snap = try Data(contentsOf: sqlite)
        XCTAssertThrowsError(try Vault.unlockRecordStore(at: sqlite, password: "still wrong", secretKey: secretKey))
        XCTAssertEqual(try Data(contentsOf: sqlite), snap, "a wrong password must not rewrite records.sqlite")
        XCTAssertEqual(try Data(contentsOf: json), before)

        let again = try Vault.openStorage(directory: dir, password: "correct horse battery", secretKey: secretKey)
        XCTAssertEqual(try again.items().count, 2)
        XCTAssertEqual(again.file.kdf, opened.file.kdf, "a second unlock must not rotate the KDF")
        XCTAssertEqual(try Data(contentsOf: json), before)
    }

    func testSQLiteWinsWhenLegacyEnvelopeAlsoExists() throws {
        let sqlite = dir.appendingPathComponent(AKPaths.recordStoreFilename)
        let (vault, secretKey) = try Vault.createRecordStore(at: sqlite, password: "correct horse battery", kdf: tinyArgon)
        try vault.upsert(.secureNote(title: "OnlySQLite", text: "sqlite-note-ZZ9-unique"))
        let json = dir.appendingPathComponent(AKPaths.legacyVaultFilename)
        let (legacy, _) = try Vault.create(at: json, password: "correct horse battery", kdf: fast)
        try legacy.upsert(.secureNote(title: "OnlyJSON", text: "json-note-ZZ9-unique"))
        let before = try Data(contentsOf: json)

        let opened = try Vault.openStorage(directory: dir, password: "correct horse battery", secretKey: secretKey)
        XCTAssertEqual(try opened.items().map(\.title), ["OnlySQLite"])
        XCTAssertEqual(try Data(contentsOf: json), before)
        XCTAssertEqual(opened.file.kdf, tinyArgon)
    }

    /// Argon2id with the smallest parameters the KDF accepts, so unlock does not run the 64 MiB default.
    private var tinyArgon: KDFParams {
        KDFParams(algorithm: KDFParams.argon2idAlgorithm, iterations: 1,
                  memoryKiB: 8, parallelism: 1, salt: Data(repeating: 7, count: 16))
    }
}
