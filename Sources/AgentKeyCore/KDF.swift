import Foundation
import CArgon2
#if canImport(CommonCrypto)
import CommonCrypto
#endif

/// Parameters persisted in the vault header so a later unlock can see which
/// KDF produced the wrapped vault key. `algorithm` is the version: new vaults
/// and backups write `argon2id` plus `iterations` (t), `memoryKiB` (m), and
/// `parallelism` (p). Pre-Argon2id vaults and backups are `pbkdf2-sha256`.
public struct KDFParams: Codable, Equatable, Sendable {
    public static let argon2idAlgorithm = "argon2id"
    /// Deprecated. Only vaults and backups created before Argon2id.
    public static let legacyPBKDF2Algorithm = "pbkdf2-sha256"

    /// RFC 9106 §4 second recommended option (memory-constrained environments):
    /// 64 MiB, 3 passes, 4 lanes, 32-byte tag. The earlier design draft used
    /// 128 MiB. 64 MiB keeps an unlock on a low-end Mac under about a second
    /// (a -O3 build on a recent x86_64 core is far below that). Lanes = 4
    /// matches the RFC profile; the C library runs one thread per lane.
    /// Salt is 16 bytes (RFC minimum is 8).
    public static let argon2idMemoryKiB = 65_536
    public static let argon2idIterations = 3
    public static let argon2idParallelism = 4
    public static let argon2idSaltLength = 16

    public var algorithm: String
    public var iterations: Int        // PBKDF2 rounds, or Argon2 t
    public var memoryKiB: Int?        // Argon2 m, in KiB
    public var parallelism: Int?      // Argon2 p (lanes)
    public var salt: Data

    /// True when an unlock should re-wrap the vault key with Argon2id.
    /// HKDF-SHA256 is the 2SKD mixer (`KeyHierarchy`), not a password KDF.
    /// A header that says `hkdf-sha256` is rejected rather than guessed.
    public var needsArgon2idMigration: Bool { algorithm == Self.legacyPBKDF2Algorithm }

    public static func argon2idDefault(salt: Data = AKRandom.bytes(argon2idSaltLength)) -> KDFParams {
        KDFParams(algorithm: argon2idAlgorithm, iterations: argon2idIterations,
                  memoryKiB: argon2idMemoryKiB, parallelism: argon2idParallelism, salt: salt)
    }

    /// Deprecated. Builds a header for a PBKDF2 vault. `Vault.unlock` migrates
    /// it to Argon2id after the same password unwraps the vault key.
    public static func pbkdf2Default(salt: Data = AKRandom.bytes(16)) -> KDFParams {
        // OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256.
        KDFParams(algorithm: legacyPBKDF2Algorithm, iterations: 600_000, memoryKiB: nil, parallelism: nil, salt: salt)
    }
}

/// Abstraction so Argon2id can drop in without touching the key hierarchy.
public protocol PasswordKDF: Sendable {
    func derive(password: String, params: KDFParams, length: Int) throws -> Data
}

public enum KDFError: Error, CustomStringConvertible, Equatable {
    case unsupported(String)
    case failed(String)
    public var description: String {
        switch self {
        case .unsupported(let algorithm): return "unsupported password KDF: \(algorithm)"
        case .failed(let detail): return "password KDF failed: \(detail)"
        }
    }
}

public enum KDFRegistry {
    public static func kdf(for params: KDFParams) throws -> PasswordKDF {
        switch params.algorithm {
        case KDFParams.argon2idAlgorithm: return Argon2idKDF()
        case KDFParams.legacyPBKDF2Algorithm: return PBKDF2SHA256()
        default: throw KDFError.unsupported(params.algorithm)
        }
    }

    /// Unicode NFKD + whitespace trim, so the same password typed on Mac/iPhone matches.
    public static func normalize(_ password: String) -> Data {
        Data(password.trimmingCharacters(in: .whitespacesAndNewlines)
            .decomposedStringWithCompatibilityMapping.utf8)
    }
}

/// Argon2id (v1.3) password KDF. Backed by the vendored phc-winner-argon2
/// sources in `Sources/CArgon2` (CC0 or Apache-2.0). No network, no telemetry.
///
/// Default parameters live on `KDFParams.argon2idDefault`: m = 64 MiB,
/// t = 3, p = 4, 16-byte salt, 32-byte output. See that type for why.
/// Headers that omit `memoryKiB` / `parallelism`, or that would make the C
/// library silently shrink `m`, are rejected.
public struct Argon2idKDF: PasswordKDF {
    public init() {}

    public func derive(password: String, params: KDFParams, length: Int = 32) throws -> Data {
        guard params.algorithm == KDFParams.argon2idAlgorithm else {
            throw KDFError.unsupported(params.algorithm)
        }
        guard let memoryKiB = params.memoryKiB, let parallelism = params.parallelism else {
            throw KDFError.failed("argon2id header is missing memoryKiB or parallelism")
        }
        let pw = KDFRegistry.normalize(password)
        return try Self.raw(password: pw, salt: params.salt, iterations: params.iterations,
                            memoryKiB: memoryKiB, parallelism: parallelism, length: length)
    }

    /// Local caps so a corrupt header cannot ask for gigabytes or millions of
    /// passes. They sit above the RFC 9106 profile and the old 128 MiB draft.
    static let maxMemoryKiB = 1_048_576
    static let maxIterations = 128
    static let maxParallelism = 16

    public static func raw(password: Data, salt: Data, iterations: Int, memoryKiB: Int,
                           parallelism: Int, length: Int) throws -> Data {
        guard (1...maxIterations).contains(iterations) else {
            throw KDFError.failed("argon2id iterations \(iterations) out of range 1...\(maxIterations)")
        }
        guard (1...maxParallelism).contains(parallelism) else {
            throw KDFError.failed("argon2id parallelism \(parallelism) out of range 1...\(maxParallelism)")
        }
        guard memoryKiB >= 8 * parallelism, memoryKiB <= maxMemoryKiB,
              memoryKiB.isMultiple(of: 4 * parallelism) else {
            throw KDFError.failed("argon2id memoryKiB \(memoryKiB) must be \(8 * parallelism)...\(maxMemoryKiB) and a multiple of \(4 * parallelism)")
        }
        guard (8...256).contains(salt.count) else {
            throw KDFError.failed("argon2id salt must be 8...256 bytes")
        }
        guard (4...128).contains(length) else {
            throw KDFError.failed("argon2id output length must be 4...128 bytes")
        }
        var pwd = password
        defer { pwd.wipe() }
        var out = Data(count: length)
        let rc: Int32 = out.withUnsafeMutableBytes { outBuf in
            pwd.withUnsafeBytes { pwdBuf in
                salt.withUnsafeBytes { saltBuf in
                    argon2id_hash_raw(UInt32(iterations), UInt32(memoryKiB), UInt32(parallelism),
                                      pwdBuf.baseAddress, pwd.count,
                                      saltBuf.baseAddress, salt.count,
                                      outBuf.baseAddress, length)
                }
            }
        }
        guard rc == ARGON2_OK.rawValue else {
            let detail = argon2_error_message(rc).map { String(cString: $0) } ?? "unknown"
            out.wipe()
            throw KDFError.failed("argon2id \(detail) (\(rc))")
        }
        return out
    }
}

/// Deprecated. PBKDF2-HMAC-SHA256 remains only so vaults and backups created
/// before Argon2id can be opened. New vaults use ``Argon2idKDF``. `Vault.unlock`
/// re-wraps a legacy vault with Argon2id after the password checks out.
public struct PBKDF2SHA256: PasswordKDF {
    public init() {}
    public func derive(password: String, params: KDFParams, length: Int = 32) throws -> Data {
        let pw = KDFRegistry.normalize(password)
        return try Self.raw(password: pw, salt: params.salt, iterations: params.iterations, length: length)
    }

    public static func raw(password: Data, salt: Data, iterations: Int, length: Int) throws -> Data {
        #if canImport(CommonCrypto)
        var out = Data(count: length)
        let rc = out.withUnsafeMutableBytes { o in
            password.withUnsafeBytes { p in
                salt.withUnsafeBytes { s in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                        p.baseAddress?.assumingMemoryBound(to: CChar.self), password.count,
                        s.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                        o.baseAddress?.assumingMemoryBound(to: UInt8.self), length)
                }
            }
        }
        guard rc == kCCSuccess else { throw KDFError.failed("pbkdf2 CommonCrypto status \(rc)") }
        return out
        #else
        return portable(password: password, salt: salt, iterations: iterations, length: length)
        #endif
    }

    /// RFC 8018 PBKDF2 on top of CryptoKit/swift-crypto HMAC (used on Linux, and in tests).
    public static func portable(password: Data, salt: Data, iterations: Int, length: Int) -> Data {
        let key = SymmetricKey(data: password)
        var out = Data()
        var block: UInt32 = 1
        while out.count < length {
            var s = salt
            s.append(contentsOf: [UInt8(block >> 24), UInt8((block >> 16) & 0xff), UInt8((block >> 8) & 0xff), UInt8(block & 0xff)])
            var u = [UInt8](HMAC<SHA256>.authenticationCode(for: s, using: key))
            var t = u
            if iterations > 1 {
                for _ in 1..<iterations {
                    u = [UInt8](HMAC<SHA256>.authenticationCode(for: u, using: key))
                    for i in 0..<t.count { t[i] ^= u[i] }
                }
            }
            out.append(contentsOf: t); block += 1
        }
        return out.prefix(length)
    }
}
