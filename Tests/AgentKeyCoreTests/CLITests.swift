import XCTest
import Foundation
import AgentKeyCore

/// End-to-end tests that run the built `agentkey` / `agentkeyd` binaries.
final class CLITests: XCTestCase {
    var bin: URL!
    var home: URL!
    var daemon: Process?

    override func setUpWithError() throws {
        // .build/<config>/agentkey sits next to the test bundle
        #if os(macOS)
        let dir = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
        #else
        let dir = Bundle.main.bundleURL
        #endif
        bin = dir
        guard FileManager.default.isExecutableFile(atPath: dir.appendingPathComponent("agentkey").path) else {
            throw XCTSkip("agentkey binary not found in \(dir.path); run `swift build` first")
        }
        home = URL(fileURLWithPath: "/tmp/akt-\(UInt32.random(in: 0...UInt32.max))")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
    }

    override func tearDown() {
        daemon?.terminate(); daemon?.waitUntilExit()
        try? FileManager.default.removeItem(at: home)
    }

    var env: [String: String] {
        var e = ProcessInfo.processInfo.environment
        e["AGENTKEY_HOME"] = home.path
        e["AGENTKEY_PASSWORD"] = "correct horse battery staple"
        e["AGENTKEY_INSECURE_TEST_APPROVE"] = "1"   // honored only by DEBUG builds on non-Apple platforms
        e.removeValue(forKey: "AGENTKEY_OUTPUT")
        return e
    }

    @discardableResult
    func run(_ args: [String]) throws -> (code: Int32, out: String, err: String) {
        let p = Process()
        p.executableURL = bin.appendingPathComponent("agentkey")
        p.arguments = args; p.environment = env
        let o = Pipe(), e = Pipe()
        p.standardOutput = o; p.standardError = e; p.standardInput = FileHandle.nullDevice
        try p.run()
        let od = o.fileHandleForReading.readDataToEndOfFile(), ed = e.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: od, as: UTF8.self), String(decoding: ed, as: UTF8.self))
    }

    func json(_ s: String) throws -> [String: Any] {
        let line = s.split(separator: "\n").last.map(String.init) ?? ""
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], "not JSON: \(s)")
    }

    func assertRuntimeStoreIsSQLite() throws {
        let sqlite = home.appendingPathComponent("records.sqlite")
        XCTAssertTrue(FileManager.default.fileExists(atPath: sqlite.path), "init should create records.sqlite")
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appendingPathComponent("vault.akv").path))
        let mode = try FileManager.default.attributesOfItem(atPath: sqlite.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
    }

    func startDaemon() throws {
        let p = Process()
        p.executableURL = bin.appendingPathComponent("agentkeyd")
        p.environment = env
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run(); daemon = p
        let sock = home.appendingPathComponent("agent.sock").path
        for _ in 0..<100 where !FileManager.default.fileExists(atPath: sock) { usleep(50_000) }
    }

    func testErrorsAreJSONWithStableCodes() throws {
        // no daemon running → DAEMON_UNAVAILABLE, exit 69, valid JSON
        let r = try run(["status", "--json"])
        XCTAssertEqual(r.code, 69)
        let o = try json(r.out)
        XCTAssertEqual(o["ok"] as? Bool, false)
        let e = try XCTUnwrap(o["error"] as? [String: Any])
        XCTAssertEqual(e["code"] as? String, "DAEMON_UNAVAILABLE")
        XCTAssertEqual(e["exit"] as? Int, 69)
        // piped stdout (not a TTY) defaults to JSON for metadata commands
        XCTAssertNoThrow(try json(try run(["status"]).out))
        // --text forces plain text
        XCTAssertTrue(try run(["status", "--text"]).out.isEmpty)
        // usage error
        let u = try run(["add", "--json"])
        XCTAssertEqual(u.code, 64)
        XCTAssertEqual((try json(u.out)["error"] as? [String: Any])?["code"] as? String, "USAGE")
        // generate --json
        let g = try json(try run(["generate", "--json", "--length", "20"]).out)
        XCTAssertEqual((g["password"] as? String)?.count, 20)
        // generate stays raw when piped (so $(agentkey generate) works)
        XCTAssertEqual(try run(["generate", "--length", "16"]).out.trimmingCharacters(in: .newlines).count, 16)
    }

    func testFullFlowPositionalTitleJSONAndShortSecretRedaction() throws {
        XCTAssertEqual(try run(["init", "--json"]).code, 0)
        try assertRuntimeStoreIsSQLite()
        try startDaemon()
        XCTAssertEqual(try json(try run(["unlock"]).out)["locked"] as? Bool, false)

        let st = try json(try run(["status", "--json"]).out)
        XCTAssertEqual(st["ok"] as? Bool, true)
        XCTAssertEqual(st["locked"] as? Bool, false)
        XCTAssertNotNil(st["touchIDReady"] as? Bool)

        // positional title (regression: `agentkey add token Test` failed with '--title required')
        let add = try run(["add", "token", "Test", "--token", "abc", "--json"])
        XCTAssertEqual(add.code, 0, add.out + add.err)
        XCTAssertEqual(try json(add.out)["ref"] as? String, "ak://Test")
        XCTAssertTrue(add.err.contains("SHORT_SECRET"))
        XCTAssertEqual(try run(["add", "token", "--title", "Long", "--token", "a-much-longer-token-value"]).code, 0)
        let store = try Data(contentsOf: home.appendingPathComponent("records.sqlite"))
        XCTAssertFalse(String(decoding: store, as: UTF8.self).contains("a-much-longer-token-value"))
        XCTAssertNotEqual(try run(["add", "token", "Test", "--token", "dup"]).code, 0)

        let list = try json(try run(["list", "--json"]).out)
        XCTAssertEqual(list["count"] as? Int, 2)
        XCTAssertFalse(String(describing: list).contains("abc"))

        let denied = try run(["get", "ak://Test", "--json"])
        XCTAssertEqual(denied.code, 65)
        XCTAssertEqual((try json(denied.out)["error"] as? [String: Any])?["code"] as? String, "POLICY_DENIED")

        #if os(macOS) || os(iOS)
        throw XCTSkip("exec needs a real Touch ID / Apple Watch approval on Apple platforms")
        #else
        // Regression: 3-char secret printed in plaintext. Must be redacted on stdout AND stderr.
        let ex = try run(["exec", "--json", "--env", "TEST_TOKEN=ak://Test", "--", "sh", "-c",
                          "echo out:$TEST_TOKEN; echo err:$TEST_TOKEN 1>&2; printf %s $TEST_TOKEN"])
        XCTAssertEqual(ex.code, 0, ex.err)
        XCTAssertFalse(ex.out.contains("abc"), ex.out)
        XCTAssertTrue(ex.out.contains("out:‹redacted:ak://Test/token›"))
        XCTAssertTrue(ex.out.hasSuffix("‹redacted:ak://Test/token›"))
        XCTAssertTrue(ex.err.contains("err:‹redacted:ak://Test/token›"), ex.err)
        XCTAssertFalse(ex.err.contains("err:abc"))
        XCTAssertTrue(ex.err.contains("\"SHORT_SECRET\""))
        let meta = try json(ex.err)
        let e = try XCTUnwrap(meta["exec"] as? [String: Any])
        XCTAssertEqual(e["exitCode"] as? Int, 0)
        XCTAssertEqual(((e["released"] as? [[String: Any]])?.first)?["weak"] as? Bool, true)

        let t = try run(["exec", "--env", "X=ak://Long", "--", "sh", "-c", "exit 7"])
        XCTAssertEqual(t.code, 7)

        let audit = try json(try run(["audit", "verify", "--json"]).out)
        XCTAssertEqual((audit["audit"] as? [String: Any])?["intact"] as? Bool, true)
        #endif
    }

    func testImportHealthAndPlanFlow() throws {
        let csv = try XCTUnwrap(Bundle.module.url(forResource: "chrome", withExtension: "csv", subdirectory: "Fixtures")
                                ?? Bundle.module.url(forResource: "Fixtures/chrome.csv", withExtension: nil)).path
        // dry run needs no vault and writes nothing
        let dry = try run(["import", "auto", csv, "--dry-run", "--json"])
        XCTAssertEqual(dry.code, 0, dry.out + dry.err)
        let rep = try XCTUnwrap(try json(dry.out)["import"] as? [String: Any])
        XCTAssertEqual(rep["format"] as? String, "chrome-csv")
        XCTAssertEqual(rep["imported"] as? Int, 2)
        XCTAssertEqual(rep["duplicatesInSource"] as? Int, 1)
        XCTAssertFalse(dry.out.contains("Fake-Chrome"), "no secrets in import report")
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appendingPathComponent("vault.akv").path))

        XCTAssertEqual(try run(["init", "--json"]).code, 0)
        try assertRuntimeStoreIsSQLite()
        let imp = try json(try run(["import", "chrome-csv", csv, "--json"]).out)
        XCTAssertEqual((imp["import"] as? [String: Any])?["imported"] as? Int, 2)
        // re-import: everything is already in the vault
        let again = try json(try run(["import", "auto", csv, "--json"]).out)
        XCTAssertEqual((again["import"] as? [String: Any])?["duplicatesOfExisting"] as? Int, 2)
        let imported = try Data(contentsOf: home.appendingPathComponent("records.sqlite"))
        XCTAssertFalse(String(decoding: imported, as: UTF8.self).contains("Fake-Chrome"))
        XCTAssertEqual(try run(["add", "login", "Reuse", "--username", "carol", "--password", "Fake-Chrome-2", "--url", "https://other.example.com"]).code, 0)

        try startDaemon()
        XCTAssertEqual(try run(["unlock"]).code, 0)
        let h = try run(["health", "--json"])
        XCTAssertEqual(h.code, 0, h.err)
        XCTAssertFalse(h.out.contains("Fake-Chrome"), "health output must not contain secrets")
        let findings = try XCTUnwrap((try json(h.out)["health"] as? [String: Any])?["findings"] as? [[String: Any]])
        XCTAssertTrue(findings.contains { $0["kind"] as? String == "reused_password" })

        let created = try json(try run(["plan", "create", "--json", "--agent", "claude-code"]).out)
        let plan = try XCTUnwrap(created["plan"] as? [String: Any])
        let pid = try XCTUnwrap(plan["id"] as? String)
        XCTAssertEqual(plan["status"] as? String, "pending")
        XCTAssertEqual(plan["createdBy"] as? String, "claude-code")

        // invalid agent-supplied plan is rejected
        let badFile = home.appendingPathComponent("bad.json")
        try Data("[{\"id\":\"a1\",\"kind\":\"trash\",\"itemIDs\":[\"\(UUID().uuidString)\"],\"reason\":\"x\"}]".utf8).write(to: badFile)
        XCTAssertEqual(try run(["plan", "create", "--from", badFile.path, "--json"]).code, 64)

        #if os(macOS) || os(iOS)
        throw XCTSkip("plan apply needs a real Touch ID / Apple Watch approval")
        #else
        let first = try XCTUnwrap((plan["actions"] as? [[String: Any]])?.first?["id"] as? String)
        let ap = try run(["plan", "apply", pid, "--actions", first, "--json"])
        XCTAssertEqual(ap.code, 0, ap.out + ap.err)
        let applied = try XCTUnwrap(try json(ap.out)["plan"] as? [String: Any])
        XCTAssertEqual(applied["status"] as? String, (plan["actions"] as? [Any])?.count == 1 ? "applied" : "partially_applied")
        XCTAssertNotEqual(try run(["plan", "apply", pid, "--json"]).code, 0, "cannot apply twice")
        let audit = try String(contentsOf: home.appendingPathComponent("audit.jsonl"), encoding: .utf8)
        XCTAssertTrue(audit.contains("plan_action_applied") && audit.contains("plan_created"))
        XCTAssertEqual(((try json(try run(["audit", "verify", "--json"]).out))["audit"] as? [String: Any])?["intact"] as? Bool, true)
        #endif
    }

    func testSearchReturnsMetadataAndDropsStaleTitleURL() throws {
        let exampleSecret = "example-secret-ZZ9-not-printed"
        let githubSecret = "github-secret-ZZ9-not-printed"
        let totpSeed = "JBSWY3DPEHPK3PXP"

        let missing = try run(["search", "example.com", "--json"])
        XCTAssertEqual(missing.code, 69)
        let missingErr = try XCTUnwrap(try json(missing.out)["error"] as? [String: Any])
        XCTAssertEqual(missingErr["code"] as? String, "DAEMON_UNAVAILABLE")
        XCTAssertEqual(missingErr["exit"] as? Int, 69)

        let usage = try run(["search", "--json"])
        XCTAssertEqual(usage.code, 64)
        XCTAssertEqual((try json(usage.out)["error"] as? [String: Any])?["code"] as? String, "USAGE")

        try startDaemon()
        let noVault = try run(["search", "example.com", "--json"])
        XCTAssertEqual(noVault.code, 69)
        XCTAssertEqual((try json(noVault.out)["error"] as? [String: Any])?["code"] as? String, "LOCKED")

        XCTAssertEqual(try run(["init", "--json"]).code, 0)
        let stillLocked = try run(["search", "example.com", "--json"])
        XCTAssertEqual(stillLocked.code, 69)
        XCTAssertEqual((try json(stillLocked.out)["error"] as? [String: Any])?["code"] as? String, "LOCKED")

        XCTAssertEqual(try run(["unlock"]).code, 0)
        XCTAssertEqual(try run(["add", "login", "Example Mail", "--username", "ada", "--password", exampleSecret, "--url", "https://www.example.com/login"]).code, 0)
        XCTAssertEqual(try run(["add", "login", "GitHub", "--username", "bob", "--password", githubSecret, "--url", "https://github.com"]).code, 0)
        XCTAssertEqual(try run(["add", "totp", "Example OTP", "--secret", totpSeed]).code, 0)

        let hit = try run(["search", "example.com", "--json"])
        XCTAssertEqual(hit.code, 0, hit.out + hit.err)
        try assertSearch(hit.out, count: 1, title: "Example Mail", url: "https://www.example.com/login")
        try assertNoSecrets(hit.out + hit.err, secrets: [exampleSecret, githubSecret, totpSeed])

        let normalized = try run(["search", "https://www.Example.com/login", "--json"])
        XCTAssertEqual(normalized.code, 0, normalized.out + normalized.err)
        try assertSearch(normalized.out, count: 1, title: "Example Mail", url: "https://www.example.com/login")

        let other = try run(["search", "github.com", "--json"])
        XCTAssertEqual(other.code, 0, other.out + other.err)
        try assertSearch(other.out, count: 1, title: "GitHub", url: "https://github.com")
        XCTAssertFalse(other.out.contains("Example Mail"))

        let none = try run(["search", "nomatch.invalid", "--json"])
        XCTAssertEqual(none.code, 0, none.out + none.err)
        XCTAssertEqual(try json(none.out)["count"] as? Int, 0)
        XCTAssertEqual((try json(none.out)["items"] as? [Any])?.isEmpty, true)

        let text = try run(["search", "example.com", "--text"])
        XCTAssertEqual(text.code, 0, text.err)
        XCTAssertTrue(text.out.contains("Example Mail"))
        XCTAssertTrue(text.out.contains("https://www.example.com/login"))
        XCTAssertFalse(text.out.contains("GitHub"))
        try assertNoSecrets(text.out + text.err, secrets: [exampleSecret, githubSecret, totpSeed])

        try assertMCPSearch(query: "example.com", count: 1, title: "Example Mail", absent: ["GitHub", exampleSecret, githubSecret, totpSeed])

        do {
            let vault = try Vault.openStorage(directory: home, password: env["AGENTKEY_PASSWORD"] ?? "", secretKey: try secretKey())
            defer { vault.recordStore?.close() }
            var item = try XCTUnwrap(try vault.items().first { $0.title == "Example Mail" })
            item.title = "Renamed Inbox"
            item.urls = ["https://github.com/agentkey"]
            try vault.upsert(item)
        }

        let stale = try run(["search", "example.com", "--json"])
        XCTAssertEqual(stale.code, 0, stale.out + stale.err)
        XCTAssertEqual(try json(stale.out)["count"] as? Int, 0)
        try assertNoSecrets(stale.out, secrets: [exampleSecret, githubSecret, totpSeed])

        let renamed = try run(["search", "Renamed Inbox", "--json"])
        XCTAssertEqual(renamed.code, 0, renamed.out + renamed.err)
        try assertSearch(renamed.out, count: 1, title: "Renamed Inbox", url: "https://github.com/agentkey")
        XCTAssertFalse(renamed.out.contains("example.com"))
        try assertNoSecrets(renamed.out + renamed.err, secrets: [exampleSecret, githubSecret, totpSeed])

        let both = try run(["search", "github.com", "--json"])
        XCTAssertEqual(both.code, 0, both.out + both.err)
        XCTAssertEqual(try json(both.out)["count"] as? Int, 2)
        try assertNoSecrets(both.out, secrets: [exampleSecret, githubSecret, totpSeed])

        try assertMCPSearch(query: "example.com", count: 0, title: nil, absent: [exampleSecret, githubSecret, totpSeed, "Example Mail"])

        XCTAssertEqual(try run(["lock", "--json"]).code, 0)
        let locked = try run(["search", "github.com", "--json"])
        XCTAssertEqual(locked.code, 69)
        XCTAssertEqual((try json(locked.out)["error"] as? [String: Any])?["code"] as? String, "LOCKED")
    }

    func secretKey() throws -> SecretKey {
        let raw = try String(contentsOf: home.appendingPathComponent("secret-key.txt"), encoding: .utf8)
        let formatted = raw.split(separator: " ").dropFirst().joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return try XCTUnwrap(SecretKey(formatted: formatted))
    }

    func assertSearch(_ output: String, count: Int, title: String, url: String) throws {
        let body = try json(output)
        XCTAssertEqual(body["ok"] as? Bool, true)
        XCTAssertEqual(body["count"] as? Int, count)
        let items = try XCTUnwrap(body["items"] as? [[String: Any]])
        XCTAssertEqual(items.count, count)
        let item = try XCTUnwrap(items.first { $0["title"] as? String == title })
        XCTAssertEqual(item["kind"] as? String, "login")
        XCTAssertNotNil(UUID(uuidString: item["id"] as? String ?? ""))
        XCTAssertEqual(item["urls"] as? [String], [url])
        let fields = try XCTUnwrap(item["fields"] as? [[String: Any]])
        XCTAssertFalse(fields.contains { $0["value"] != nil })
        XCTAssertNil(item["password"])
        XCTAssertNil(item["token"])
        XCTAssertNil(item["notes"])
    }

    func assertNoSecrets(_ output: String, secrets: [String]) throws {
        for secret in secrets {
            XCTAssertFalse(output.contains(secret), "secret leaked: \(secret)")
        }
    }

    func assertMCPSearch(query: String, count: Int, title: String?, absent: [String]) throws {
        guard FileManager.default.isExecutableFile(atPath: bin.appendingPathComponent("agentkey-mcp").path) else {
            throw XCTSkip("agentkey-mcp binary not found")
        }
        let replies = try mcp([
            ["jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": [String: Any]()],
            ["jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": [
                "name": "search_items",
                "arguments": ["query": query],
            ]],
        ])
        let listed = try XCTUnwrap(replies.first { $0["id"] as? Int == 1 })
        let tools = try XCTUnwrap((listed["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let tool = try XCTUnwrap(tools.first { $0["name"] as? String == "search_items" })
        let description = try XCTUnwrap(tool["description"] as? String)
        XCTAssertTrue(description.localizedCaseInsensitiveContains("never secret plaintext") || description.contains("never secret plaintext"))
        let called = try XCTUnwrap(replies.first { $0["id"] as? Int == 2 })
        let result = try XCTUnwrap(called["result"] as? [String: Any])
        XCTAssertEqual(result["isError"] as? Bool, false)
        let structured = try XCTUnwrap(result["structuredContent"] as? [String: Any])
        let items = try XCTUnwrap(structured["items"] as? [[String: Any]])
        XCTAssertEqual(items.count, count)
        if let title {
            let item = try XCTUnwrap(items.first { $0["title"] as? String == title })
            XCTAssertNotNil(item["id"] as? String)
            XCTAssertNotNil(item["urls"])
            XCTAssertEqual(item["kind"] as? String, "login")
        }
        let blob = String(describing: replies)
        for secret in absent {
            XCTAssertFalse(blob.contains(secret), "mcp leaked or mismatched: \(secret)")
        }
    }

    func mcp(_ lines: [[String: Any]]) throws -> [[String: Any]] {
        let p = Process()
        p.executableURL = bin.appendingPathComponent("agentkey-mcp")
        p.arguments = ["--agent", "cli-test"]
        p.environment = env
        let input = Pipe(), output = Pipe(), err = Pipe()
        p.standardInput = input
        p.standardOutput = output
        p.standardError = err
        try p.run()
        for obj in lines {
            let data = try JSONSerialization.data(withJSONObject: obj)
            input.fileHandleForWriting.write(data + Data([0x0a]))
        }
        try input.fileHandleForWriting.close()
        let od = output.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        XCTAssertEqual(p.terminationStatus, 0)
        let text = String(decoding: od, as: UTF8.self)
        var parsed: [[String: Any]] = []
        for line in text.split(separator: "\n") where !line.isEmpty {
            parsed.append(try XCTUnwrap(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]))
        }
        return parsed
    }
}
