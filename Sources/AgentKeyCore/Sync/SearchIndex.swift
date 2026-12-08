import Foundation

/// HMAC search tokens for `search_index`.
///
/// The MAC key is `KeyHierarchy.subkey(VK, purpose: "search")`: HKDF-SHA256 with
/// info `agentkey/search/v1`. That key is derived when writing or querying and is
/// never stored. Rows hold `token_mac` and the item id only.
///
/// Tokens come from `VaultItem.title` (the item name; there is no separate `name`
/// field) and `VaultItem.urls`. Normalization:
/// - Unicode lowercase (`String.lowercased()`, not a locale).
/// - A URL, email, or bare host is reduced to its host: scheme, userinfo, port,
///   path, query, and fragment are dropped. Leading `www.` labels are removed.
/// - The host or the remaining text is split on every character that is not a
///   letter or number. `example.com` becomes `example` and `com`.
///
/// `candidateIDs(matching:)` tokenizes the same way. One token returns every id
/// that has it. Several tokens (a domain or a phrase) return ids that have **all**
/// of them, so `example.com` does not match every host that merely ends in `com`.
public enum SearchIndex {
    public static let purpose = "search"
    /// HKDF-SHA256 info. Same bytes `KeyHierarchy.subkey(_:purpose:)` passes for `purpose`.
    public static let hkdfInfo = "agentkey/search/v1"

    /// Unique tokens for one decryptable item, sorted. Field values, notes, history,
    /// and username are not indexed.
    public static func tokens(for item: VaultItem) -> [String] {
        var found = tokens(in: item.title)
        for url in item.urls {
            found.formUnion(tokens(in: url))
        }
        return found.sorted()
    }

    /// Tokens a plaintext query contributes. Empty when nothing remains.
    public static func queryTokens(_ raw: String) -> [String] {
        tokens(in: raw).sorted()
    }

    /// HMAC-SHA256 of one already-normalized token under the search subkey of `vaultKey`.
    static func tokenMAC(_ token: String, vaultKey: SymmetricKey) -> Data {
        let macKey = KeyHierarchy.subkey(vaultKey, purpose: purpose)
        return Data(HMAC<SHA256>.authenticationCode(for: Data(token.utf8), using: macKey))
    }

    static func tokens(in raw: String) -> Set<String> {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.isEmpty { return [] }
        if let host = normalizedHost(lower) {
            return Set(split(host))
        }
        var prose = lower
        if prose.hasPrefix("www.") { prose.removeFirst(4) }
        return Set(split(prose))
    }

    /// Host of a URL, email, or bare domain, lowercased, without a leading `www.`.
    /// Nil for ordinary words and phrases (`github`, `work mail`).
    static func normalizedHost(_ lowercasedTrimmed: String) -> String? {
        var body = lowercasedTrimmed
        let hadScheme = stripScheme(&body)
        if let cut = body.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            body = String(body[..<cut])
        }
        let hadUser = body.contains("@")
        if let at = body.lastIndex(of: "@") {
            body = String(body[body.index(after: at)...])
        }
        if body.hasPrefix("[") {
            guard hadScheme, let end = body.firstIndex(of: "]") else { return nil }
            let inside = String(body[body.index(after: body.startIndex)..<end])
            return inside.isEmpty ? nil : inside
        }
        while let colon = body.lastIndex(of: ":"),
              body.distance(from: colon, to: body.endIndex) > 1,
              body[body.index(after: colon)...].allSatisfy({ $0.isASCII && $0.isNumber }) {
            body = String(body[..<colon])
        }
        while body.hasSuffix(".") { body.removeLast() }
        while body.hasPrefix("www.") { body.removeFirst(4) }
        guard !body.isEmpty, !body.contains(where: \.isWhitespace) else { return nil }
        guard body.contains(".") || hadScheme || hadUser else { return nil }
        guard body.allSatisfy({ isTokenChar($0) || $0 == "." || $0 == "-" }) else { return nil }
        return body
    }

    private static func stripScheme(_ body: inout String) -> Bool {
        guard let range = body.range(of: "://") else { return false }
        let scheme = body[..<range.lowerBound]
        guard let first = scheme.first, first.isLetter,
              scheme.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "+" || $0 == "-" || $0 == "." })
        else { return false }
        body.removeSubrange(..<range.upperBound)
        return true
    }

    private static func split(_ text: String) -> [String] {
        text.split(whereSeparator: { !isTokenChar($0) }).map(String.init).filter { !$0.isEmpty }
    }

    private static func isTokenChar(_ c: Character) -> Bool {
        c.isLetter || c.isNumber
    }
}
