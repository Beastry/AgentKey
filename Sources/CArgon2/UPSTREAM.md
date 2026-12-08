# phc-winner-argon2

Vendored local copy of the Argon2 reference implementation. It is compiled into
AgentKey. It does not phone home, load remote config, or send telemetry.

| | |
|---|---|
| Upstream | https://github.com/P-H-C/phc-winner-argon2 |
| Tag | `20190702` |
| Commit | `62358ba2123abd17fccf2a108a301d4b52c01a7c` |
| License | CC0 1.0 Universal **or** Apache License 2.0, at the user's option. Full text: [`LICENSE`](LICENSE) |

Upstream C and headers are unmodified. `src/fill_segment.c` is AgentKey glue: it
compiles `opt.c` when SSE2 is available and `ref.c` otherwise, so `fill_segment`
is defined once on both x86_64 and arm64.

SHA-256 of the vendored upstream files (paths relative to this directory):

```
df20cb726a2fe6bccc736b81ea0d86219766a0d17f1794c19e048a34830ca1cc  include/argon2.h
72a93deebc5fd76bec0c6d300a2d92b500fb354b26babbddbc6d8b88681e663d  src/argon2.c
52519ccbc1e48f489ff444091f630d05dadcc8f1ee61c5b7361e3a9618299c9a  src/blake2/blake2b.c
3c2de197dd23179f78c57deac7b73a6049778bf651c5db57e508b2cfce5e7559  src/blake2/blake2.h
8ac91f1f57d94235f8de0069b7809be1deb365c3b37adb8e30423cd364aff09a  src/blake2/blake2-impl.h
ba5a9c1fef492cc6ce8d5b5217d6e7cd7983de10f16762f84e284d0ed9972e3b  src/blake2/blamka-round-opt.h
bcfdcf785218cf897f05b144e80b659e611188fee3887d533bdcb7a6aa4c336b  src/blake2/blamka-round-ref.h
0f53eb2370f8971f04fcf043b8083bf81d1530c48b2ead71c0b6c4e22a01aeec  src/core.c
c9665623cb3d306f63b6a3effd87bcfab971c28253c77e111445e42c1523235e  src/core.h
e20124ec0f780f88527e79cf00825e839624ed1f469c7e231596bf070f8c7b14  src/encoding.c
42f283d12ec445cfb423ac2f1f5a5d1a7f152ce2b9363f6ec3e1d5b61cd4ee6d  src/encoding.h
cbebf3245500fd19461cbd475ba6d44b3145538866bdf74091114af471faef74  src/opt.c
4ec47b080c22f4ee416b9dbcfae70ee6007fcfba427f870d7b84395846fa1bc7  src/ref.c
1402085e2f54b021ea31b0d301f4b689a8b300832e2d11901502e62835185e3e  src/thread.c
9eab7f9ff356862a00a3075478dd0059344953ed79daab8b29185be2010efe78  src/thread.h
```
