#ifndef AGENTKEY_CSQLITE3_H
#define AGENTKEY_CSQLITE3_H

#include <sqlite3.h>

/// Bind helpers so Swift never has to materialize the `SQLITE_TRANSIENT` sentinel
/// (`(void *)-1`), which is not a real function pointer.
int agentkey_bind_text(sqlite3_stmt *stmt, int index, const char *value);
int agentkey_bind_blob(sqlite3_stmt *stmt, int index, const void *bytes, int length);

#endif
