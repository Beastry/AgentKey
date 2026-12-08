import XCTest
@testable import AgentKeyCore

final class SearchIndexTests: XCTestCase {
    func testNormalizationStripsWWWSplitsPunctuationAndDropsURLSecrets() {
        let item = VaultItem(
            kind: .login,
            title: "Hello, World!",
            username: "neil",
            urls: ["https://user:pass@www.Example.com:443/secret/path?q=hidden#frag"],
            notes: "HiddenNoteZZ9",
            fields: [ItemField(id: "password", value: "UniquePasswordZZ9")]
        )
        XCTAssertEqual(SearchIndex.tokens(for: item), ["com", "example", "hello", "world"])
        XCTAssertEqual(SearchIndex.queryTokens("HTTPS://WWW.Example.com/login"), ["com", "example"])
        XCTAssertEqual(SearchIndex.queryTokens("  GitHub  "), ["github"])
        XCTAssertEqual(SearchIndex.queryTokens("www.Example"), ["example"])
        XCTAssertEqual(SearchIndex.queryTokens("Work Mail"), ["mail", "work"])
        XCTAssertEqual(SearchIndex.queryTokens("neil@example.com"), ["com", "example"])
        XCTAssertEqual(SearchIndex.queryTokens("http://localhost/admin"), ["localhost"])
        XCTAssertEqual(SearchIndex.queryTokens("  "), [])
        XCTAssertFalse(SearchIndex.tokens(for: item).contains("www"))
        XCTAssertFalse(SearchIndex.tokens(for: item).contains("pass"))
        XCTAssertFalse(SearchIndex.tokens(for: item).contains("hidden"))
        XCTAssertFalse(SearchIndex.tokens(for: item).contains("neil"))
        XCTAssertFalse(SearchIndex.tokens(for: item).contains("uniquepasswordzz9"))
        XCTAssertFalse(SearchIndex.tokens(for: item).contains("hiddennotezz9"))

        let vk = SymmetricKey(size: .bits256)
        XCTAssertEqual(SearchIndex.hkdfInfo, "agentkey/\(SearchIndex.purpose)/v1")
        let viaPurpose = KeyHierarchy.subkey(vk, purpose: SearchIndex.purpose)
        let viaInfo = HKDF<SHA256>.deriveKey(inputKeyMaterial: vk,
                                             info: Data(SearchIndex.hkdfInfo.utf8),
                                             outputByteCount: 32)
        XCTAssertEqual(viaPurpose.data, viaInfo.data)
    }

    func testAddUpdateDeleteAndReopenMaintainSearchIndex() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ak-search-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent(AKPaths.recordStoreFilename)
        let (vault, secretKey) = try Vault.createRecordStore(at: url, password: "correct horse battery", kdf: tinyArgon)
        let store = try XCTUnwrap(vault.recordStore)

        var alpha = VaultItem.login(title: "Alpha Mail", username: "a", password: "pw-alpha-ZZ9",
                                    url: "https://www.Example.com/login")
        let beta = VaultItem.login(title: "GitHub", username: "b", password: "pw-beta-ZZ9",
                                   url: "https://github.com")
        try vault.upsert(alpha)
        try vault.upsert(beta)

        XCTAssertEqual(try vault.candidateIDs(matching: "example"), [alpha.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "https://www.Example.com/login"), [alpha.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "github"), [beta.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "GITHUB.COM"), [beta.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "www"), [])
        let both = try vault.candidateIDs(matching: "com")
        XCTAssertEqual(both, [alpha.id, beta.id].sorted { $0.uuidString.lowercased() < $1.uuidString.lowercased() })
        XCTAssertEqual(try vault.candidateIDs(matching: "pw-alpha-ZZ9"), [])
        XCTAssertEqual(try vault.candidateIDs(matching: "Alpha Mail"), [alpha.id])

        let exampleMAC = SearchIndex.tokenMAC("example", vaultKey: vault.recordStoreKey)
        let entries = try store.searchIndexEntries()
        XCTAssertTrue(entries.contains { $0.id == alpha.id && $0.tokenMAC == exampleMAC })
        XCTAssertFalse(entries.contains { $0.tokenMAC == Data("example".utf8) })
        let otherKey = SymmetricKey(size: .bits256)
        XCTAssertFalse(entries.contains { $0.tokenMAC == SearchIndex.tokenMAC("example", vaultKey: otherKey) })
        XCTAssertEqual(entries.filter { $0.id == alpha.id }.count, SearchIndex.tokens(for: alpha).count)

        let file = try Data(contentsOf: url)
        for needle in ["pw-alpha-ZZ9", "pw-beta-ZZ9", "example.com", "Example.com", "Alpha Mail", "github.com", "agentkey/search/v1"] {
            XCTAssertNil(file.range(of: Data(needle.utf8)), "plaintext \(needle) leaked into records.sqlite")
        }

        let reopened = try Vault.unlockRecordStore(at: url, password: "correct horse battery", secretKey: secretKey)
        XCTAssertEqual(try reopened.candidateIDs(matching: "example.com"), [alpha.id])

        alpha.title = "Beta Inbox"
        alpha.urls = ["https://github.com"]
        try vault.upsert(alpha)
        XCTAssertEqual(try vault.candidateIDs(matching: "alpha"), [])
        XCTAssertEqual(try vault.candidateIDs(matching: "mail"), [])
        XCTAssertEqual(try vault.candidateIDs(matching: "example"), [])
        XCTAssertEqual(try vault.candidateIDs(matching: "example.com"), [])
        XCTAssertEqual(try vault.candidateIDs(matching: "beta"), [alpha.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "inbox"), [alpha.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "github"), [alpha.id, beta.id].sorted { $0.uuidString.lowercased() < $1.uuidString.lowercased() })
        let afterUpdate = try store.searchIndexEntries().filter { $0.id == alpha.id }
        XCTAssertEqual(afterUpdate.count, SearchIndex.tokens(for: alpha).count)

        try vault.delete(id: alpha.id)
        XCTAssertEqual(try store.persistedRecord(alpha.id)?.meta.deleted, true)
        XCTAssertTrue(try store.searchIndexEntries().filter { $0.id == alpha.id }.isEmpty)
        XCTAssertEqual(try vault.candidateIDs(matching: "github"), [beta.id])
        XCTAssertEqual(try vault.candidateIDs(matching: "inbox"), [])
    }

    func testJSONEnvelopeHasNoSearchIndex() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ak-search-json-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let fast = KDFParams(algorithm: KDFParams.legacyPBKDF2Algorithm, iterations: 1000,
                             memoryKiB: nil, parallelism: nil, salt: AKRandom.bytes(16))
        let (vault, _) = try Vault.create(at: dir.appendingPathComponent("vault.akv"), password: "pw", kdf: fast)
        try vault.upsert(.login(title: "GitHub", username: "a", password: "json-secret-ZZ9", url: "https://github.com"))
        XCTAssertNil(vault.recordStore)
        XCTAssertEqual(try vault.candidateIDs(matching: "github"), [])
    }

    private var tinyArgon: KDFParams {
        KDFParams(algorithm: KDFParams.argon2idAlgorithm, iterations: 1,
                  memoryKiB: 8, parallelism: 1, salt: Data(repeating: 7, count: 16))
    }
}
