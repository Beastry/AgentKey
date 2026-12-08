/*
 * AgentKey build glue. Not part of phc-winner-argon2.
 *
 * The upstream library ships two fill_segment implementations that define the
 * same symbol: opt.c (SSE2/AVX) and ref.c (portable). Exactly one is compiled.
 * x86_64 (Linux, Intel Macs, simulators) uses the SSE2 path. arm64 (Apple
 * silicon, iOS devices) uses the portable path. Both match the RFC 9106
 * Argon2id test vectors.
 */
#if defined(__SSE2__)
#include "opt.c"
#else
#include "ref.c"
#endif
