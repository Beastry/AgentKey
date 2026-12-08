import CSQLite3
import Foundation

/// Thin wrapper over the system `sqlite3` C API. One connection, statements finalized on deinit.
final class SQLiteConnection {
    private var handle: OpaquePointer?

    /// `readOnly` does not create the file and does not write it. Header reads before
    /// a password check use this so a wrong password cannot change the database bytes.
    init(path: String, readOnly: Bool = false) throws {
        var db: OpaquePointer?
        let flags: Int32 = readOnly
            ? SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX
            : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc: Int32 = path.withCString { sqlite3_open_v2($0, &db, flags, nil) }
        guard rc == SQLITE_OK, let db else {
            let msg = db.map { String(cString: sqlite3_errmsg($0)) } ?? "open failed (\(rc))"
            if let db { sqlite3_close(db) }
            throw RecordStoreError.sqlite("open \(path): \(msg)")
        }
        handle = db
        sqlite3_busy_timeout(db, 5_000)
    }

    func close() {
        if let handle {
            sqlite3_close(handle)
            self.handle = nil
        }
    }

    deinit { close() }

    func exec(_ sql: String) throws {
        try check(sqlite3_exec(handle, sql, nil, nil, nil), sql: sql)
    }

    func prepare(_ sql: String) throws -> SQLiteStatement {
        var stmt: OpaquePointer?
        try check(sqlite3_prepare_v2(handle, sql, -1, &stmt, nil), sql: sql)
        guard let stmt else { throw RecordStoreError.sqlite("prepare produced no statement: \(sql)") }
        return SQLiteStatement(stmt)
    }

    /// `body` runs inside `BEGIN IMMEDIATE` / `COMMIT`. A throw rolls back.
    func transaction(_ body: () throws -> Void) throws {
        try exec("BEGIN IMMEDIATE")
        do {
            try body()
            try exec("COMMIT")
        } catch {
            sqlite3_exec(handle, "ROLLBACK", nil, nil, nil)
            throw error
        }
    }

    func query(_ sql: String, bind: (SQLiteStatement) throws -> Void, row: (SQLiteStatement) throws -> Void) throws {
        let stmt = try prepare(sql)
        try bind(stmt)
        while try stmt.step() { try row(stmt) }
    }

    private func check(_ rc: Int32, sql: String) throws {
        guard rc == SQLITE_OK else {
            let msg = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "rc \(rc)"
            throw RecordStoreError.sqlite("\(msg) — \(sql)")
        }
    }
}

final class SQLiteStatement {
    private var stmt: OpaquePointer?

    fileprivate init(_ stmt: OpaquePointer) { self.stmt = stmt }

    deinit { sqlite3_finalize(stmt) }

    func bindNull(_ index: Int32) throws { try check(sqlite3_bind_null(stmt, index)) }

    func bindInt(_ index: Int32, _ value: Int64) throws { try check(sqlite3_bind_int64(stmt, index, value)) }

    func bindUInt(_ index: Int32, _ value: UInt64) throws {
        try bindInt(index, Int64(bitPattern: value))
    }

    func bindText(_ index: Int32, _ value: String) throws {
        try check(value.withCString { agentkey_bind_text(stmt, index, $0) })
    }

    func bindBlob(_ index: Int32, _ value: Data?) throws {
        guard let value else { try bindNull(index); return }
        if value.isEmpty {
            try check(sqlite3_bind_zeroblob(stmt, index, 0))
            return
        }
        try check(value.withUnsafeBytes { raw in
            agentkey_bind_blob(stmt, index, raw.baseAddress, Int32(raw.count))
        })
    }

    /// True while a row is available.
    func step() throws -> Bool {
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        default:
            throw RecordStoreError.sqlite("step: \(String(cString: sqlite3_errmsg(sqlite3_db_handle(stmt))))")
        }
    }

    func columnInt(_ index: Int32) -> Int64 { sqlite3_column_int64(stmt, index) }

    func columnUInt(_ index: Int32) -> UInt64 { UInt64(bitPattern: columnInt(index)) }

    func columnText(_ index: Int32) -> String {
        guard let p = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: p)
    }

    func columnBlob(_ index: Int32) -> Data? {
        if sqlite3_column_type(stmt, index) == SQLITE_NULL { return nil }
        let n = Int(sqlite3_column_bytes(stmt, index))
        guard n > 0, let p = sqlite3_column_blob(stmt, index) else { return Data() }
        return Data(bytes: p, count: n)
    }

    private func check(_ rc: Int32) throws {
        guard rc == SQLITE_OK else {
            throw RecordStoreError.sqlite("bind: \(String(cString: sqlite3_errmsg(sqlite3_db_handle(stmt))))")
        }
    }
}
