# codefetcher

**Version: 1.0.0**

Standalone Android CLI that prints the AIDL `TRANSACTION_*` code for a binder
service method. It resolves the service's interface descriptor over raw binder
(`getService` → `INTERFACE_TRANSACTION`) and then scans DEX bytecode for the
`$Stub` class's `static final int` constant. No Java helper, no NDK runtime, no
disk state.

**Status:** verified on one Android 16 / SDK 36 / arm64 ROM, as root and via a
real `adb shell`. See `docs/verification.md` for the scope and remaining gaps.

## Repository layout

```
src/codefetcher.c          single-file CLI implementation
tests/test_codefetcher.c   ASan/UBSan host harness (includes the source)
docs/verification.md       verified facts: host tests, build gate, device matrix
docs/decisions.md          why the non-obvious choices were made
docs/research_report.md    historical protocol/packaging research
docs/internal/plan.md   closed working plan and review history
build/                     generated binaries (ignored by git)
```

## Usage

```
codefetcher [-v] [-j FILE] [-d DESCRIPTOR] [SERVICE] METHOD
```

| Flag | Effect |
|---|---|
| `-v` | Verbose diagnostics: accepted header word count, descriptor, each scanned path, and scan counters |
| `-j FILE` | Scan this JAR/APK/DEX instead of the default locations; repeatable, up to 64 files |
| `-d DESCRIPTOR` | Skip binder entirely (strictly offline); only `METHOD` is then positional |
| `-h` | Usage on stderr |

`METHOD` may be given with or without the `TRANSACTION_` prefix, and is limited
to identifier characters (`A-Z a-z 0-9 _ $`). `SERVICE` and `DESCRIPTOR` are
validated before any binder work; oversized or empty values exit 2.

Examples:

```
codefetcher power acquireWakeLock                 # 1
codefetcher activity startActivity                # 14
codefetcher -d android.os.IPowerManager acquireWakeLock  # offline, no binder
codefetcher -j /system/framework/framework.jar -d android.os.IPowerManager acquireWakeLock
codefetcher -v power acquireWakeLock
```

## How it works

1. **Binder** — opens `/dev/binder` (falling back to `/dev/binderfs/binder`
   on `ENOENT`), verifies the kernel protocol, and probes interface-token
   layouts 3 → 2 → 1 words (`SYST`) until servicemanager accepts one. Only a
   rejected layout (`EPROTO`) triggers another probe; timeouts and access
   errors stop immediately. A 3-second `SIGALRM` timeout with a 100 ms repeat
   guards against a stopped target. The CLI temporarily unblocks `SIGALRM`
   if the caller masked it. It restores the previous `SIGALRM` handler and
   blocking state afterward, leaving other signals alone.
2. **Descriptor** — sends `INTERFACE_TRANSACTION` (`'_NTF'`) to the service
   handle and decodes the bare `string16` reply. Native services answer this
   through libbinder even though the C servicemanager does not implement it.
3. **DEX scan** — converts the descriptor to `L<pkg/Class>$Stub;`, then searches
   `TRANSACTION_<Method>` in `class_data`/`static_values`. `BOOTCLASSPATH`,
   `DEX2OATBOOTCLASSPATH`, `SYSTEMSERVERCLASSPATH`, the framework directories
   and APEX `javalib` JARs are scanned by default; `-j` replaces that list.
   The scan continues past stubs with a missing or out-of-range constant.

Binder transaction codes are hardcoded: `getService = 1`,
`INTERFACE_TRANSACTION = '_NTF'`. These are wire codes, not process exit codes.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Constant found; printed to stdout |
| 1 | Binder device / runtime / timeout error (`EIO` from a zero-consumed write or non-positive `BR_ERROR`, `EPIPE` dead reply, `EBUSY` frozen reply, `ETIMEDOUT`) |
| 2 | Invalid command line or argument |
| 3 | Service not found (`ENOENT`) |
| 4 | Binder access or protocol/layout failure (`EACCES`, `EPERM`, `EPROTO`, `BR_FAILED_REPLY`) |
| 5 | DEX searched, descriptor resolved, no Java `$Stub` class — includes services with no interface descriptor |
| 6 | `$Stub` class found, no valid transaction constant |
| 7 | No searchable DEX bytecode at all (`files=0` or `dex=0`), or an inconclusive scan (a skipped/malformed DEX entry or an unlistable directory) |

A `.vdex`-stripped JAR only increments `jars_without_dex`; it is not itself an
inconclusive skip. If zero DEXes parse across the whole scan (`dex=0`), exit is
`7`. If other JARs contain DEX (`dex > 0`) and only the target's JAR is
stripped, no `$Stub` is found and the result is `5`.

A `$Stub` can be duplicated across jars, so **both** exit `5` (no stub) and exit
`6` (stub found, no valid constant) are deliberately promoted to `7` when
`skipped_deflated`, `skipped_bad_dex`, or `dirs` is nonzero: the stub or its
constant may exist in a skipped entry or directory. This is conservative by
design. Unreadable paths alone do **not** change `5`/`6`.

Callers should treat `5`, `6` and `7` uniformly as "no code resolved, fall
back", and baseline the `skipped_*` counters on each ROM: on an image with one
consistently odd jar, most `5`/`6` results would otherwise become `7`.

Verbose output ends with a counter line, for example:

```
files=199 dex=206 jars_without_dex=0 dex(stored=138 inflated=68) skipped(deflate=0 unreadable=0 baddex=0 dirs=1)
```

`dex` (internally `dex_seen`) counts logical DEX headers that passed
`dex_open()`; it can exceed the ZIP-entry counters for a `041` container with
several logical DEXes. `dex(stored=… inflated=…)` counts ZIP `classes*.dex`
entries that were read successfully — stored directly or inflated from deflate
— **before** `on_dex()` validates the header. Therefore it includes corrupt
entries that inflate cleanly, excludes a raw `.dex` passed via `-j`, and counts
one per ZIP entry (not per logical DEX). This makes APK/JAR compression
observable but is not a parse-success count.

`jars_without_dex` counts JARs with no `classes*.dex` entry, such as
`.vdex`-stripped artifacts. `skipped_deflated` counts deflate failures,
`skipped_bad_dex` counts truncated files (including those under 22 bytes),
malformed DEX entries and unsupported ZIP compression. The `dirs` counter
tracks directories that could not be listed (excluding
the normal `ENOENT` case — for example `/apex` returns `EACCES` to a shell
caller). A nonzero `dirs` promotes a `5`/`6` to `7`, since a stub in that
directory would otherwise be missed silently.

### Retrying on exit 4

Exit `4` for a service the caller is not allowed to call (an SELinux
`binder { call }` denial surfaces as `BR_FAILED_REPLY`) is a retry trigger:
retry with `-d <known descriptor>`, which skips binder entirely and still
performs the DEX scan. Most HAL services are native and have no Java `$Stub`,
so confirm whether the real targets are in system domains before relying on
the scan. Exit `3` can mean either "not found" or a `find` denial; do not cache
it.

### Caller contract

- Treat `5`, `6` and `7` uniformly as "no code resolved, fall back". The split
  between them is strictly diagnostic; do not cache a negative result.
- Cache successes (`exit 0`) keyed by `(build fingerprint, descriptor, method)`,
  plus the APK version when a `-j` target supplied the DEX.
- Only AIDL transaction codes in `1..0x00FFFFFF` are valid. An omitted DEX
  value, explicit zero, negative value or larger code counts as missing.
  Use `-v` to see rejected values.
- `.vdex`-stripped or R8-minified OEM APKs have no Java `$Stub` constant to
  extract (Non-goals: `.vdex` parsing and `onTransact` disassembly). Fall back
  to a build-tested hardcoded code or an unstripped artifact.

## Build and test

```
make                       # build/codefetcher64, build/codefetcher32 (arm, protocol 8),
                           # build/codefetcher32-legacy (legacy arm, protocol 7)
make test                  # build/test_codefetcher under ASan/UBSan
make clean                 # remove build/
```

`NDK`, `HOST_TAG`, `TOOLCHAIN`, `CC64`, `CC32`, `WARNINGS`, `CFLAGS` and
`LDLIBS` are overridable. `HOST_TAG` defaults to Google's official Linux NDK
r30 host tag `linux-x86_64`; set it to `linux-arm64` (r31+) or your local
prebuilt directory name for a non-standard host NDK. `WARNINGS` defaults to
`-Wall -Wextra -Werror -Wredundant-decls` and is applied separately from
`CFLAGS`, so overriding `CFLAGS` on the command line does not drop warnings.

The harness includes a mock at the `ioctl` boundary, so it drives
the real `bwrite()`/`transact()` paths: `BC_TRANSACTION` packing, `BR_REPLY`
and error decoding, zero-buffer replies, and the `EINTR`/`timed_out` retry.
A method-8 raw-deflate ZIP fixture exercises `inflate_dex()` and
`dlopen("libz.so")` as well.

`codefetcher32` is the standard 32-bit `arm` build (protocol 8, no
`-DBINDER_IPC_32BIT`) for 32-bit userspace on a 64-bit kernel. Only use
`codefetcher32-legacy` on a legacy 32-bit kernel that reports protocol 7.
The CLI loads zlib dynamically. Supporting compressed DEX entries in a static
build would require direct zlib calls and linking with `-lz`.

## Limits

- No ZIP64: archives over 4 GiB or with more than 65,535 entries are unsupported.
- The default scan covers `*.jar` in `BOOTCLASSPATH`, `DEX2OATBOOTCLASSPATH`,
  `SYSTEMSERVERCLASSPATH`, `/system/framework`, `/system_ext/framework`,
  `/product/framework`, `/vendor/framework`, `/odm/framework`, and
  `/apex/*/javalib`. APK-hosted OEM/Game Turbo services need explicit `-j`.
- `-j` deduplicates by path string only; symlinks to the same file count separately.
- `skip_value` recursion is capped at depth 8; `already_seen` keeps at most 1024 paths.
- Native AIDL services without a Java `$Stub`, and dexpreopt-stripped JARs whose
  bytecode lives only in `.vdex`, have no DEX constant to extract.
- DEX `041` containers (Android 15/16, experimental) are supported. Each
  120-byte header must start on a four-byte boundary. Its `file_size` must
  lead to the next header or the container end, which can fall on any byte.
  Standard `035`–`040` DEXes are parsed once.

## Verification

`make test` passes under ASan/UBSan, and all four NDK r30 ABIs pass both syntax
and link gates. On-device runs confirmed the 3-word AIDL header, descriptor
fetch, SELinux exit `4`, OEM APK `-j`, and a real DEX `041` container.

See `docs/verification.md` for the full device matrix, skip-counter baseline
and known gaps. Historical planning and review material lives in
`docs/internal/plan.md`; rationale lives in `docs/decisions.md`.
