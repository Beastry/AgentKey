import XCTest
@testable import AgentKeyCore

final class CryptoTests: XCTestCase {
    // RFC 7914 §11 / widely published PBKDF2-HMAC-SHA256 vectors
    func testPBKDF2Vectors() throws {
        let pw = Data("password".utf8), salt = Data("salt".utf8)
        XCTAssertEqual(PBKDF2SHA256.portable(password: pw, salt: salt, iterations: 1, length: 32).hex,
                       "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        XCTAssertEqual(PBKDF2SHA256.portable(password: pw, salt: salt, iterations: 2, length: 32).hex,
                       "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
        XCTAssertEqual(PBKDF2SHA256.portable(password: pw, salt: salt, iterations: 4096, length: 32).hex,
                       "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
        // Platform path (CommonCrypto on Apple) must agree with the portable one.
        XCTAssertEqual(try PBKDF2SHA256.raw(password: pw, salt: salt, iterations: 4096, length: 40),
                       PBKDF2SHA256.portable(password: pw, salt: salt, iterations: 4096, length: 40))
    }

    func testUnknownKDFRejected() {
        // HKDF-SHA256 mixes the Secret Key into the account unlock key. It is
        // not a password KDF, and a header that names it must not be guessed.
        var p = KDFParams.pbkdf2Default(); p.algorithm = "hkdf-sha256"
        XCTAssertThrowsError(try KDFRegistry.kdf(for: p))
        p.algorithm = "scrypt"
        XCTAssertThrowsError(try KDFRegistry.kdf(for: p))
    }

    /// phc-winner-argon2 20190702 `argon2id_hash_raw`, version 0x13.
    /// Password is 32 bytes of 0x01, salt is 16 bytes of 0x02, no secret, no AD.
    /// m = 32 KiB, t = 3, p = 4, tag length 32. opt.c and ref.c both produce this.
    func testArgon2idKnownAnswerIsStable() throws {
        let password = Data(repeating: 0x01, count: 32)
        let salt = Data(repeating: 0x02, count: 16)
        let expected = Data(hex: "03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e")!
        let first = try Argon2idKDF.raw(password: password, salt: salt, iterations: 3,
                                        memoryKiB: 32, parallelism: 4, length: 32)
        let second = try Argon2idKDF.raw(password: password, salt: salt, iterations: 3,
                                         memoryKiB: 32, parallelism: 4, length: 32)
        XCTAssertEqual(first, expected)
        XCTAssertEqual(second, expected)

        let params = KDFParams(algorithm: KDFParams.argon2idAlgorithm, iterations: 3,
                               memoryKiB: 32, parallelism: 4, salt: Data("somesalt".utf8))
        let derived = try Argon2idKDF().derive(password: "password", params: params, length: 32)
        let again = try Argon2idKDF().derive(password: " password ", params: params, length: 32)
        let wrong = try Argon2idKDF().derive(password: "passworD", params: params, length: 32)
        XCTAssertEqual(derived, again, "trim + NFKD must not change the key")
        XCTAssertNotEqual(derived, wrong)
        XCTAssertEqual(derived.count, 32)
    }

    func testArgon2idDefaultMeetsFloor() {
        let params = KDFParams.argon2idDefault(salt: Data(repeating: 7, count: 16))
        XCTAssertEqual(params.algorithm, "argon2id")
        XCTAssertGreaterThanOrEqual(params.memoryKiB ?? 0, 64 * 1024)
        XCTAssertGreaterThanOrEqual(params.iterations, 3)
        XCTAssertGreaterThanOrEqual(params.parallelism ?? 0, 1)
        XCTAssertEqual(params.memoryKiB, 65_536)
        XCTAssertEqual(params.iterations, 3)
        XCTAssertEqual(params.parallelism, 4)
    }

    func testArgon2idRejectsIncompleteHeader() {
        var params = KDFParams.argon2idDefault(salt: Data(repeating: 3, count: 16))
        params.memoryKiB = nil
        XCTAssertThrowsError(try Argon2idKDF().derive(password: "password", params: params, length: 32))
    }

    func testPasswordNormalization() {
        // "é" precomposed vs combining sequence must derive the same key
        XCTAssertEqual(KDFRegistry.normalize(" caf\u{00E9} "), KDFRegistry.normalize("cafe\u{0301}"))
    }

    func testSecretKeyRoundTripAndChecksum() {
        for _ in 0..<50 {
            let k = SecretKey.generate()
            let s = k.formatted
            XCTAssertTrue(s.hasPrefix("A1-"))
            XCTAssertEqual(SecretKey(formatted: s), k)
            XCTAssertEqual(SecretKey(formatted: s.lowercased()), k)
        }
        var s = Array(SecretKey.generate().formatted)
        let i = s.count - 3
        s[i] = s[i] == "A" ? "B" : "A"
        XCTAssertNil(SecretKey(formatted: String(s)), "single-char typo must fail checksum")
    }

    func testAUKDependsOnBothFactors() throws {
        let params = KDFParams(algorithm: "pbkdf2-sha256", iterations: 1000, memoryKiB: nil, parallelism: nil, salt: Data(repeating: 1, count: 16))
        let sk = SecretKey.generate(), acct = UUID()
        let a = try KeyHierarchy.accountUnlockKey(password: "correct horse", secretKey: sk, accountID: acct, params: params)
        let b = try KeyHierarchy.accountUnlockKey(password: "correct horse", secretKey: sk, accountID: acct, params: params)
        let c = try KeyHierarchy.accountUnlockKey(password: "correct horsf", secretKey: sk, accountID: acct, params: params)
        let d = try KeyHierarchy.accountUnlockKey(password: "correct horse", secretKey: .generate(), accountID: acct, params: params)
        XCTAssertEqual(a.data, b.data)
        XCTAssertNotEqual(a.data, c.data)
        XCTAssertNotEqual(a.data, d.data)
    }

    func testSealOpenAADBinding() throws {
        let k = SymmetricKey(size: .bits256)
        let ct = try KeyHierarchy.seal(Data("hi".utf8), key: k, aad: Data("a".utf8))
        XCTAssertEqual(try KeyHierarchy.open(ct, key: k, aad: Data("a".utf8)), Data("hi".utf8))
        XCTAssertThrowsError(try KeyHierarchy.open(ct, key: k, aad: Data("b".utf8)))
    }
}
