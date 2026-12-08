import XCTest
@testable import AgentKeyCore

/// Same sync/merge scenarios as `SyncTests`, plus SQLite persistence, per-peer bases, and JSON import.
final class SQLiteSyncReplicaTests: XCTestCase {
    func testDisjointFieldEditsBothSurvive() throws { try withFactory(SyncReplicaChecks.disjointFieldEdits) }
    func testSameFieldConflictHigherStampWinsLoserKeptInHistory() throws { try withFactory(SyncReplicaChecks.sameFieldConflict) }
    func testDeleteVsEditKeepsEditAndDeleteVsUnchangedDeletes() throws { try withFactory(SyncReplicaChecks.deleteVsEdit) }
    func testConvergenceRandomized() throws { try withFactory(SyncReplicaChecks.convergenceRandomized) }

    func testTombstoneCiphertextIsNullAndFileHasNoSecret() throws {
        let secret = "tombstone-secret-ZZ9-unique"
        let (replica, url, key) = try makeReplica(device: "mac")
        var item = VaultItem.login(title: "TitleZZ9UniqueMailbox", username: "user", password: secret)
        replica.write(item)
        let stored = try XCTUnwrap(try replica.persistedRecord(item.id))
        XCTAssertFalse(stored.meta.deleted)
        XCTAssertNotNil(stored.ciphertext)
        XCTAssertEqual(stored.pending, true)
        XCTAssertEqual(stored.seq, 1)
        XCTAssertFalse(String(decoding: stored.ciphertext!, as: UTF8.self).contains(secret))

        replica.delete(item.id)
        let tomb = try XCTUnwrap(try replica.persistedRecord(item.id))
        XCTAssertTrue(tomb.meta.deleted)
        XCTAssertNil(tomb.ciphertext)
        XCTAssertNil(replica.item(item.id))
        XCTAssertEqual(tomb.seq, 2)
        item.fields[1].value = "should-not-matter"
        replica.close()
        try assertFileHasNoSecret(url, secret)
        try assertFileHasNoSecret(url, "TitleZZ9UniqueMailbox")

        let reopened = try SQLiteSyncReplica(device: DeviceID("mac"), key: key, at: url)
        XCTAssertNil(reopened.item(item.id))
        XCTAssertEqual(try reopened.persistedRecord(item.id)?.meta.deleted, true)
        XCTAssertEqual(reopened.seq, 2)
        reopened.close()
    }

    func testReopenContinuesLamportSeqAndPending() throws {
        let (replica, url, key) = try makeReplica(device: "mac")
        let item = VaultItem.apiToken(title: "Keep", token: "token-value-ZZ9-unique")
        replica.write(item)
        replica.close()

        let again = try SQLiteSyncReplica(device: DeviceID("mac"), key: key, at: url)
        XCTAssertEqual(again.item(item.id), item)
        XCTAssertTrue(again.pending.contains(item.id))
        XCTAssertEqual(again.seq, 1)
        var edited = item
        edited.fields[0].value = "token-value-ZZ9-rotated"
        again.write(edited)
        XCTAssertEqual(again.item(item.id)?.fields[0].value, "token-value-ZZ9-rotated")
        XCTAssertEqual(try again.persistedRecord(item.id)?.meta.stamp.lamport, 2)
        XCTAssertEqual(again.seq, 2)
        XCTAssertThrowsError(try SQLiteSyncReplica(device: DeviceID("other"), key: key, at: url)) { error in
            guard case RecordStoreError.wrongDevice(let expected, let found) = error else {
                return XCTFail("expected wrongDevice, got \(error)")
            }
            XCTAssertEqual(expected, "other")
            XCTAssertEqual(found, "mac")
        }
        XCTAssertEqual(again.item(item.id)?.fields[0].value, "token-value-ZZ9-rotated")
        again.close()

        let wrongKey = try SQLiteSyncReplica(device: DeviceID("mac"), key: SymmetricKey(size: .bits256), at: url)
        XCTAssertThrowsError(try wrongKey.persistedRecord(item.id))
        wrongKey.close()
    }

    func testSchemaCreatesSearchIndexOnWriteAndMode0600() throws {
        let (replica, url, key) = try makeReplica(device: "mac")
        XCTAssertEqual(try replica.schemaTableNames(), ["bases", "meta", "records", "search_index"])
        XCTAssertEqual(try replica.searchIndexRowCount(), 0)
        let note = VaultItem.secureNote(title: "n", text: "note-secret-ZZ9-unique")
        replica.write(note)
        XCTAssertEqual(try replica.searchIndexRowCount(), 1)
        XCTAssertEqual(try replica.candidateIDs(matching: "N"), [note.id])
        let mac = SearchIndex.tokenMAC("n", vaultKey: key)
        XCTAssertEqual(try replica.searchIndexEntries(), [.init(tokenMAC: mac, id: note.id)])
        XCTAssertNotEqual(mac, Data("n".utf8))
        replica.close()
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
    }

    func testPerPeerBasesSeqAndIncrementalPull() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256)
        let hub = try SQLiteSyncReplica(device: DeviceID("hub"), key: key, at: dir.appendingPathComponent("hub.sqlite"))
        let phone = try SQLiteSyncReplica(device: DeviceID("phone"), key: key, at: dir.appendingPathComponent("phone.sqlite"))
        let laptop = try SQLiteSyncReplica(device: DeviceID("laptop"), key: key, at: dir.appendingPathComponent("laptop.sqlite"))
        defer { hub.close(); phone.close(); laptop.close() }

        let item = VaultItem.login(title: "GitHub", username: "neil", password: "base-pw", url: "https://github.com")
        hub.write(item)
        hub.write(.secureNote(title: "extra-1", text: "e1"))
        hub.write(.secureNote(title: "extra-2", text: "e2"))
        try sync(phone, hub)
        try sync(laptop, hub)
        XCTAssertEqual(try phone.pending(for: hub.device.raw).count, 0)
        XCTAssertEqual(try phone.pending(for: "other-peer").count, phone.liveItems.count, "a peer with no base still needs every record")
        XCTAssertEqual(phone.item(item.id), item)
        XCTAssertEqual(phone.cursor(for: hub.device.raw), hub.seq)

        var macEdit = phone.item(item.id)!
        macEdit.fields[1].value = "phone-pw"
        phone.write(macEdit)
        var lapEdit = laptop.item(item.id)!
        lapEdit.title = "GitHub (work)"
        lapEdit.tags = ["work"]
        laptop.write(lapEdit)
        try sync(phone, hub)
        try sync(laptop, hub)
        try sync(phone, hub)
        for replica in [hub, phone, laptop] {
            let merged = replica.item(item.id)
            XCTAssertEqual(merged?.fields.first { $0.id == "password" }?.value, "phone-pw")
            XCTAssertEqual(merged?.title, "GitHub (work)")
            XCTAssertEqual(merged?.tags, ["work"])
        }
        XCTAssertEqual(try phone.pending(for: hub.device.raw).count, 0)
        XCTAssertEqual(try laptop.pending(for: hub.device.raw).count, 0)
        XCTAssertTrue(phone.conflicts.isEmpty && laptop.conflicts.isEmpty)

        let doomed = VaultItem.apiToken(title: "gone", token: "doomed-token-ZZ9")
        phone.write(doomed)
        try sync(phone, hub)
        phone.delete(doomed.id)
        try sync(phone, hub)
        try sync(laptop, hub)
        XCTAssertNil(hub.item(doomed.id))
        XCTAssertNil(laptop.item(doomed.id))
        XCTAssertEqual(try hub.persistedRecord(doomed.id)?.ciphertext, nil)
        XCTAssertEqual(try hub.persistedRecord(doomed.id)?.meta.deleted, true)
        XCTAssertEqual(try laptop.pending(for: "someone-else").isEmpty, false)

        let before = hub.seq
        hub.write(.secureNote(title: "late", text: "only-this"))
        let page = try hub.delta(since: before, limit: 10)
        XCTAssertEqual(page.records.count, 1)
        XCTAssertEqual(try page.records[0].open(key: key)?.title, "late")
    }

    func testSameFieldConflictPerPeerKeepsLoser() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256)
        let hub = try SQLiteSyncReplica(device: DeviceID("hub"), key: key, at: dir.appendingPathComponent("hub.sqlite"))
        let a = try SQLiteSyncReplica(device: DeviceID("aaa"), key: key, at: dir.appendingPathComponent("a.sqlite"))
        let b = try SQLiteSyncReplica(device: DeviceID("bbb"), key: key, at: dir.appendingPathComponent("b.sqlite"))
        defer { hub.close(); a.close(); b.close() }
        let item = VaultItem.login(title: "Bank", username: "neil", password: "base-pw")
        a.write(item)
        try sync(a, hub)
        try sync(b, hub)
        var left = item
        left.fields[1].value = "mac-pw"
        a.write(left)
        var right = b.item(item.id)!
        right.fields[1].value = "phone-pw"
        b.write(right)
        b.write(right)
        try sync(a, hub)
        try sync(b, hub)
        try sync(a, hub)
        XCTAssertEqual(a.item(item.id)?.fields[1].value, "phone-pw")
        XCTAssertEqual(b.item(item.id)?.fields[1].value, "phone-pw")
        XCTAssertEqual(hub.item(item.id)?.fields[1].value, "phone-pw")
        let hist = try XCTUnwrap(b.item(item.id)?.history)
        XCTAssertTrue(hist.contains { $0.fields.contains { $0.value == "mac-pw" } })
        XCTAssertFalse(b.conflicts.isEmpty)
    }

    func testImportUnlockedVaultLeavesSourceUntouched() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let source = dir.appendingPathComponent("vault.akv")
        let fast = KDFParams(algorithm: KDFParams.legacyPBKDF2Algorithm, iterations: 1000,
                             memoryKiB: nil, parallelism: nil, salt: AKRandom.bytes(16))
        let secret = "import-secret-ZZ9-unique-value"
        let (vault, secretKey) = try Vault.create(at: source, password: "correct horse battery", kdf: fast)
        try vault.upsert(.login(title: "ImportTitleZZ9Unique", username: "neil", password: secret, url: "https://example.test"))
        try vault.upsert(.apiToken(title: "OpenAI", token: "sk-import-ZZ9-token"))
        let before = try Data(contentsOf: source)
        let destination = RecordStoreLocation.databaseURL(directory: dir)

        let imported = try SQLiteSyncReplica.importUnlockedJSONVault(
            at: source, password: "correct horse battery", secretKey: secretKey,
            device: DeviceID("mac"), to: destination)
        XCTAssertEqual(try Data(contentsOf: source), before)
        XCTAssertEqual(imported.liveItems.count, 2)
        let titles = imported.liveItems.map(\.title)
        XCTAssertEqual(titles, ["ImportTitleZZ9Unique", "OpenAI"])
        XCTAssertEqual(imported.liveItems[0].fields.first { $0.id == "password" }?.value, secret)
        XCTAssertEqual(try imported.metaBlob("vault_id").flatMap { String(decoding: $0, as: UTF8.self) },
                       vault.file.vaultID.uuidString.lowercased())
        XCTAssertEqual(try imported.metaBlob("wrapped_vk"), vault.file.wrappedVaultKey)
        let login = try XCTUnwrap(imported.liveItems.first { $0.title == "ImportTitleZZ9Unique" })
        let api = try XCTUnwrap(imported.liveItems.first { $0.title == "OpenAI" })
        XCTAssertEqual(try imported.searchIndexRowCount(), 4)
        XCTAssertEqual(try imported.candidateIDs(matching: "ImportTitleZZ9Unique"), [login.id])
        XCTAssertEqual(try imported.candidateIDs(matching: "https://www.example.test/login"), [login.id])
        XCTAssertEqual(try imported.candidateIDs(matching: "OpenAI"), [api.id])
        XCTAssertNotEqual(try imported.candidateIDs(matching: "example.test"), [api.id])
        imported.close()
        try assertFileHasNoSecret(destination, secret)
        try assertFileHasNoSecret(destination, "ImportTitleZZ9Unique")
        XCTAssertEqual(try Data(contentsOf: source), before)
        let still = try Vault.unlockInMemory(at: source, password: "correct horse battery", secretKey: secretKey)
        XCTAssertEqual(try still.items().count, 2)

        let blocked = dir.appendingPathComponent("not-a-directory")
        try Data("keep".utf8).write(to: blocked)
        XCTAssertThrowsError(try SQLiteSyncReplica.importUnlockedJSONVault(
            at: source, password: "correct horse battery", secretKey: secretKey,
            device: DeviceID("mac"), to: blocked.appendingPathComponent("records.sqlite")))
        XCTAssertEqual(try Data(contentsOf: source), before)
        XCTAssertEqual(try Data(contentsOf: blocked), Data("keep".utf8))

        XCTAssertThrowsError(try SQLiteSyncReplica.importUnlockedJSONVault(
            at: source, password: "wrong horse battery", secretKey: secretKey,
            device: DeviceID("mac"), to: dir.appendingPathComponent("wrong.sqlite")))
        XCTAssertEqual(try Data(contentsOf: source), before)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("wrong.sqlite").path))

        let corrupt = dir.appendingPathComponent("corrupt.akv")
        try Data("not-a-vault".utf8).write(to: corrupt)
        let corruptBefore = try Data(contentsOf: corrupt)
        XCTAssertThrowsError(try SQLiteSyncReplica.importUnlockedJSONVault(
            at: corrupt, password: "correct horse battery", secretKey: secretKey,
            device: DeviceID("mac"), to: dir.appendingPathComponent("from-corrupt.sqlite")))
        XCTAssertEqual(try Data(contentsOf: corrupt), corruptBefore)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("from-corrupt.sqlite").path))

        XCTAssertThrowsError(try SQLiteSyncReplica.importUnlockedJSONVault(
            at: source, password: "correct horse battery", secretKey: secretKey,
            device: DeviceID("mac"), to: destination)) { error in
            guard case RecordStoreError.exists = error else { return XCTFail("expected exists, got \(error)") }
        }
        XCTAssertEqual(try Data(contentsOf: source), before)
        XCTAssertThrowsError(try SQLiteSyncReplica.importUnlockedJSONVault(
            at: source, password: "correct horse battery", secretKey: secretKey,
            device: DeviceID("mac"), to: source)) { error in
            guard case RecordStoreError.refusingToOverwriteSource = error else { return XCTFail("expected refusingToOverwriteSource, got \(error)") }
        }
        XCTAssertEqual(try Data(contentsOf: source), before)
    }

    private func sync(_ client: SQLiteSyncReplica, _ hub: SQLiteSyncReplica) throws {
        let peer = hub.device.raw
        var since = client.cursor(for: peer)
        while true {
            let page = try hub.delta(since: since, limit: 2)
            for rec in page.records { try client.receive(rec, from: peer) }
            client.setCursor(peer, page.upTo)
            since = page.upTo
            if !page.more { break }
        }
        for _ in 0..<8 {
            let batch = try client.pending(for: peer)
            if batch.isEmpty { return }
            for (rec, base) in batch {
                if let conflict = try hub.accept(rec, base: base) {
                    try client.receive(conflict, from: peer)
                } else {
                    client.didAccept(rec.meta.id, stamp: rec.meta.stamp, peer: peer)
                }
            }
        }
        XCTAssertEqual(try client.pending(for: peer).count, 0)
    }

    func testSearchIndexFollowsSyncUpdateAndTombstone() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256)
        let hub = try SQLiteSyncReplica(device: DeviceID("hub"), key: key, at: dir.appendingPathComponent("hub.sqlite"))
        let phone = try SQLiteSyncReplica(device: DeviceID("phone"), key: key, at: dir.appendingPathComponent("phone.sqlite"))
        defer { hub.close(); phone.close() }

        var item = VaultItem.login(title: "Alpha Mail", username: "a", password: "sync-secret-ZZ9", url: "https://www.Example.com/login")
        hub.write(item)
        try sync(phone, hub)
        XCTAssertEqual(try phone.candidateIDs(matching: "example.com"), [item.id])
        XCTAssertEqual(try hub.candidateIDs(matching: "EXAMPLE"), [item.id])

        item.urls = ["https://github.com"]
        item.title = "Octocat"
        hub.write(item)
        try sync(phone, hub)
        XCTAssertEqual(try phone.candidateIDs(matching: "example"), [])
        XCTAssertEqual(try phone.candidateIDs(matching: "example.com"), [])
        XCTAssertEqual(try phone.candidateIDs(matching: "github.com"), [item.id])
        XCTAssertEqual(try hub.candidateIDs(matching: "alpha"), [])
        XCTAssertEqual(try hub.candidateIDs(matching: "octocat"), [item.id])

        hub.delete(item.id)
        try sync(phone, hub)
        XCTAssertEqual(try phone.persistedRecord(item.id)?.meta.deleted, true)
        XCTAssertTrue(try phone.searchIndexEntries().filter { $0.id == item.id }.isEmpty)
        XCTAssertEqual(try phone.candidateIDs(matching: "github"), [])
        XCTAssertEqual(try hub.searchIndexRowCount(), 0)
    }

    private func withFactory(_ body: (SyncReplicaChecks.Factory) throws -> Void) throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try body { device, key in
            try SQLiteSyncReplica(device: device, key: key, at: dir.appendingPathComponent("\(device.raw).sqlite"))
        }
    }

    private func makeReplica(device: String) throws -> (SQLiteSyncReplica, URL, SymmetricKey) {
        let dir = try tempDir()
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256)
        let url = RecordStoreLocation.databaseURL(directory: dir)
        let replica = try SQLiteSyncReplica(device: DeviceID(device), key: key, at: url)
        return (replica, url, key)
    }

    private func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ak-sqlite-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func assertFileHasNoSecret(_ url: URL, _ secret: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let needle = Data(secret.utf8)
        let data = try Data(contentsOf: url)
        XCTAssertNil(data.range(of: needle), "plaintext \(secret) leaked into \(url.lastPathComponent)", file: file, line: line)
        for suffix in ["-journal", "-wal", "-shm"] {
            let side = URL(fileURLWithPath: url.path + suffix)
            guard FileManager.default.fileExists(atPath: side.path) else { continue }
            let extra = try Data(contentsOf: side)
            XCTAssertNil(extra.range(of: needle), "plaintext \(secret) leaked into \(side.lastPathComponent)", file: file, line: line)
        }
    }
}
