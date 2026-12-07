# codefetcher — Plan (1.0.0, Dec 2026) — historical working document

> **Status: closed.** This is the working plan and review history for 1.0.0
> release, kept for traceability. It is **not** the current product status:
> see `docs/verification.md` for verified facts and `docs/decisions.md` for
> rationale. All §5 items and §6 findings are marked done; remaining checks
> are listed under "Known gaps" in `docs/verification.md`.
>
> Layout at close: source in `src/`, harness in `tests/`, generated binaries in
> `build/`. File/line references in §6 predate that move.

Standalone native CLI that resolves AIDL `TRANSACTION_*` codes on Android:
raw binder (`getService` → `INTERFACE_TRANSACTION`) for the descriptor, then a
direct DEX scan for the `static final int` constant. No Java helper, no NDK
runtime, no disk state.

## 0. Status summary (December 2026)

- **Code:** all earlier P0/P2/P3 items and core P1 items are implemented in
  `codefetcher.c`. `resolve_boot_codes()`/`resolve_const()`/`boot_resolved` and
  the `untrusted` global are gone; `getService = 1` and `'_NTF'` are hardcoded.
- **Host tests:** `make test` builds and runs an ASan/UBSan harness covering DEX
  lookup, MUTF-8 sorting, synthetic `041` containers, stored and method-8
  raw-deflate ZIPs, `skip_value` bounds, scan-stat accounting, CLI validation,
  reply parsing, and the binder transport loop. All current cases pass.
- **Binder seam:** a single `cf_ioctl` hook at the syscall boundary, with a
  Bionic/glibc `ioctl` adapter, lets the mock drive real `bwrite()`/`transact()`
  code including `BC_TRANSACTION` packing and `BR_*` decoding.
- **Build gate:** all four NDK r30 ABIs (`arm64`, standard `arm`, `arm-bc32`,
  `x86_64`) compile clean with `-Wall -Wextra -Werror -Wredundant-decls`;
  all four ABIs now link clean (§5.14); `arm64` is linked and verified on
  device (§3.3). Runtime checks on the other three ABIs remain open.
- **Real device:** Android 16 / SDK 36 / arm64 on this OEM ROM, tested as
  KernelSU root (`uid 0`) and via a real `adb shell` (`uid 2000`,
  `u:r:shell:s0`) with -v counters (§3.3), including SELinux `binder { call }`
  denial → exit `4`, real OEM priv-app APKs via `-j`, and a real ART/
  `dexdump -h`-verified DEX `041` container. Still unverified: a second ROM.
- **Updates for 1.0.0:**
  - **Done now:** `dex(stored=… inflated=…)` counters in `-v` (§5.6, §6.8);
    `framework.jar` DEXes are stored on this ROM (§3.3, §4). Other JARs are
    inflated (68 on the SurfaceFlinger scan). `skipped_deflated` still counts
    only failures.
  - **Partially done:** the Phase 1 fallback rule for `.vdex`-stripped /
    R8-stripped OEM APKs is documented, and `README` now tells callers to treat
    exits `5`/`6`/`7` as "no code resolved, fall back" — but baselining the
    `skipped_*` counters on OEM ROMs is still open (Phase 1 item 2).
  - **Verified:** real DEX `041` containers exist on this ROM and were checked
    with `xxd` + ART `dexdump -h` (§3.3); the claims "d8 enables `041` at API
    37" and "R8 issue 510734513" about *how* they were produced remain
    unverified and are not relied on.
  - **Code review of this tree (§6):** `make test` passes under ASan/UBSan and
    the NDK r30 syntax-and-link gates are clean for all four ABIs. Confirmed bugs: EOCD
    false positive (§6.1) and MUTF-8 NUL consumption (§6.2, **Low**). Fixed:
    EOCD validation + no-EOCD `skipped_bad_dex` (§6.1, §6.8), the
    incomplete-scan exit `7` rule (§6.7), the frozen/dead/failed-reply errno
    split with pure exit-mapping helpers (§6.3), empty/null descriptor → exit
    `5` with its own errno (§6.4), the `dex_stored`/`dex_inflated` and
    `skipped_dirs` counters (§6.8), MUTF-8 validation (§6.2), non-ASCII service
    validation (§6.6), `binder_start()` errno masking (§6.5), probe rejection
    (§6.9), `classesN.dex` matching (§6.10), `R_BAD`/corrupt-CD counting (§6.8),
    and test hygiene — all with host tests.
    The `5`/`6` → `7` rule
    is deliberately conservative and documented in `README.md`; the `uid 2000`
    matrix, skip-counter baseline, SELinux exit `4` on HAL services with avc
    `{ call }` evidence, and warm-cache scan timing are recorded in §3.3 from
    a real `adb shell` run. The earlier root observation of non-ASCII service
    exiting `1` is obsolete: §5.9 now rejects it with exit `2`. No
    memory-safety defect was found.

---

## 1. Decisions (locked)

Rationale for these and other non-obvious choices is in `docs/decisions.md`
(D1–D12). This section records what is locked; that log records why.

### D1 — Version coverage: Option A (legacy + modern)
Reply parsing accepts both the legacy object-at-offset-0 reply (API ≤ 29) and
the AIDL `Status::ok()` + object-at-offset-4 reply (API 30+). 3→2→1 header
probing continues only on a layout rejection (`TF_STATUS_CODE`, split from
corrupt-reply `EPROTO` in §5.11).

### D2 — Boot codes: Option A (fixed defaults)
`getService = 1`, `INTERFACE_TRANSACTION = B_PACK_CHARS('_','N','T','F')`.
No DEX lookup at startup.

### D3 — Deliberate non-changes & scope boundaries
- **Dynamic Android binary only (no `-static` builds):** `codefetcher` runs on a
  booted device where `libc.so`, `libdl.so`, and `libz.so` exist; `inflate_dex()`
  keeps `dlopen("libz.so")` to avoid a `DT_NEEDED` when DEXes are stored
  uncompressed.
- **No 5 s retry on `ENOENT` for lazy services:** `ServiceManager::getService()`
  starts lazy services asynchronously (`ctl.interface_start`) and returns null
  immediately. Retrying `ENOENT` would stall missing-service checks for 5 s;
  instead, `README.md` warns callers not to cache exit `3` (§5.8).
- **Keep `R_NO_FIELD` for omitted `static_values`:** Trailing omitted entries
  are implicitly `0` per the DEX spec, but AIDL `TRANSACTION_*` codes start at
  `1` (`FIRST_CALL_TRANSACTION`); an implicit `0` would emit an invalid code.
- **Stripped (`.vdex`-only) or R8-minified OEM APKs:** `.vdex` extraction and
  `onTransact` bytecode disassembly remain Non-goals. If Phase 1 item 3 shows
  an OEM APK is stripped or R8-inlined, that is a documented limitation and the
  caller falls back to a build-tested hardcoded code (or unstripped build).
- **Nested AIDL descriptors (`IOuter.IInner`) & `SIGBUS`:** `-d a.b.IOuter$IInner`
  already works (`$` permitted by `valid_descriptor`); dot-to-`$` fallback is
  low-priority, and `sigsetjmp` for concurrently truncated `-j` files is out of
  scope.

---

## 2. Work items status

### P0 — Correctness & safety (all done)

- [x] **Reply parsing via `offsets[0]`** — `lookup_once()` maps `TF_STATUS_CODE`
      and malformed replies to `EPROTO`, empty/zero replies to `ENOENT`, object
      replies to a handle, preserves `BC_ACQUIRE`'s `errno`, and guards
      `free_buffer()`. `fetch_descriptor()` has the same `data`/free guards.
- [x] **Scan continuation on `R_NO_FIELD`** — `on_dex()` returns 0 and records
      `partial` once; only `R_FOUND` short-circuits. `keep_going` was deleted.
- [x] **Parser & bounds fixes** — `skip_value()` `cnt` pre-checks; `dex_lookup()`
      `sf` and `idx += diff` guards; `already_seen()` `strdup()` guard;
      `zip_each_dex()` `uint64_t` arithmetic and EOCD comment validation;
      `search_path()` `S_ISREG` / `SIZE_MAX` checks.

### P1 — Hardening & compatibility
- [x] **DEX `041` containers** — `dex_open(d, base, n, hdr_off)` requires `0x78`
      bytes for `041` and `0x70` otherwise; `on_dex()` steps by `file_size` only
      when the header is `041`, validating each logical header and rejecting
      `fsize < 0x78` or `fsize > n - off`.
- [x] **Transaction timeout** — process-lifetime `SIGALRM` handler with
      `SA_RESTART` cleared, gated by `armed`; `setitimer(ITIMER_REAL, ...)` with
      `it_value = 3 s` and `it_interval = 100 ms`; `armed = 0` before disarming;
      `bwrite()`/`transact()` return `ETIMEDOUT` on `EINTR` when `timed_out`.
- [x] **Early `binder_start()`** — called before descriptor lookup only when
      `-d` is absent; `-d` stays offline.
- [x] **Binder hygiene** — `BINDER_VERSION` errno preserved, version mismatch
      logged unconditionally and `bfd` closed, `tr.flags = 0`,
      `BR_FROZEN_REPLY`/`BR_ONEWAY_SPAM_SUSPECT` matched by numeric `_IO` values,
      `binder_start()` `EACCES`/`EPROTO` mapped to exit `4`, binderfs fallback on
      `ENOENT` (drop `first_errno` in §5.10).
- [x] **Exit codes & incomplete-scan rule** — `0` found, `1` binder/transport/
      timeout (`ETIMEDOUT`, `EBUSY`, `EPIPE`, runtime `EIO`), `2` usage,
      `3` `ENOENT` (service lookup / find denial), `4` `EACCES`/`EPERM`/
      `EPROTO`/`BR_FAILED_REPLY` (`EBADMSG`), `5` no `$Stub` class or no
      interface descriptor (§5.5), `6` constant missing, `7` no searchable DEX
      or incomplete scan (`files_opened == 0 || dex_seen == 0`, or
      `skipped_deflated > 0 || skipped_bad_dex > 0 || skipped_dirs > 0` via
      §5.7). The errno mappings are pure functions with host tests and an
      observed SELinux exit `4` (§3.3).
- [x] **Diagnostics** — `files_opened` (post-`mmap`), `dex_seen` (successful
      `dex_open()`), `jars_without_dex`, `skipped_deflated`,
      `skipped_unreadable`, `skipped_bad_dex`, `skipped_dirs`, `dex_stored` and
      `dex_inflated`, including `R_BAD` / corrupt-CD counting (§5.6).
- [x] **32-bit binder / binderfs**, `-d` validation, service-name length,
      `snprintf` truncation checks.

### P2 & P3 — Simplification & docs
- [x] D2 deletion and hardcoded codes; `untrusted` moved into `struct query`.
- [x] Update `usage()`, exit-6 message, and `README.md` (§5.8) — exit table,
      deliberate `5`/`6` → `7` rule, retry-on-4, caller contract, `R_NO_FIELD`
      implicit-0 deviation and OEM APK limits are documented; verified exit-6
      message on device.

---

## 3. Verification

### 3.1 Host harness (`make test`, ASan/UBSan) — passing

Covered: DEX constants, 1-/2-byte sign extension (`test_dex_edge_cases()`),
missing class/field, unsorted tables × `untrusted` (`test_dex_edge_cases()`),
`skip_value()` with `found > 0` (`test_dex_edge_cases()`), synthetic multi-DEX
`041` container (constant in the second logical
DEX), `file_size == 0`, trailing padding on a 035 DEX, stored ZIP + 0-DEX JAR,
method-8 raw-deflate ZIP (valid and corrupted), oversized `0x1c`/`0x1d` counts,
stats gaps (50-byte DEX, method 9, bad `csize`, directory `-j`), CLI validation,
`lookup_once` legacy/AIDL found/absent/`TF_STATUS_CODE`/corrupt offset/null
buffer/`BC_ACQUIRE` error, 3→2→1 probing, `fetch_descriptor` valid/invalid
`string16`, EOCD comment false positives (including a 65535-byte comment and
CD-signature hardening), no-EOCD counting, the transport loop (`BC_TRANSACTION`
packing, `BR_*`, `EINTR`+`timed_out`, stall), `binder_start()` protocol mismatch, `lookup_once()`
bad-token `EACCES` and `BC_FREE_BUFFER` failure, `skipped_dirs` → 7 through
`cf_main()`, CLI validation (`-d`, method, `TRANSACTION_` prefix, 65 `-j`, `-h`),
a 2000-case corrupt-input fuzz sweep, the pure exit-code mappings
(`EBADMSG`/`EPERM`/`EBUSY`/`EPIPE`/`ENODATA`), empty/null descriptor,
`dex_stored`/`dex_inflated` counters, and incomplete-scan exit `7` versus
unreadable-only `5`/`6`.

Not covered yet (environment-limited): a multi-logical-DEX `041` container,
live-service `kill -STOP` timing (the real `SIGALRM`/timer path itself is
covered by `test_real_alarm()`), legacy API ≤ 29 devices, cgroup
`BR_FROZEN_REPLY`, and `x86_64` device runs. Corrupt-deflate → exit `7` is now
covered by `test_corrupt_deflate_exit7()`.

### 3.2 NDK r30 build gate — all four ABIs syntax-and-link clean

`arm64` (linked + run on device), standard `arm` (protocol 8), `arm-bc32`
(`-DBINDER_IPC_32BIT`, protocol 7), `x86_64`; `-Wall -Wextra -Werror
-Wredundant-decls`. All four now pass both syntax and link steps (§5.14);
`arm-bc32` links here against API 24 (`-ldl` needed only below API 23).
Runtime deflate was exercised on device (68 inflated entries, §3.3); runtime
checks for `arm`, `arm-bc32` and `x86_64` remain open.

### 3.3 On-device matrix — Android 16, SDK 36, arm64 (root + `uid 2000`)

`/dev/binder` → `/dev/binderfs/binder`. Binary: `codefetcher64` (staged as
`/data/local/tmp/cf64`, mode 755, for the `uid 2000` run).

Root (`uid 0`, KernelSU):

| Command | Result |
|---|---|
| `power acquireWakeLock` | exit 0, code `1`; 3-word AIDL header, descriptor `android.os.IPowerManager`, found in `/system/framework/framework.jar` |
| `activity startActivity` | exit 0, code `14` |
| `nosuchservice foo` | exit 3, "No such file or directory" (not `EACCES`) |
| `SurfaceFlinger createDisplay` | exit 5, descriptor `android.ui.ISurfaceComposer`, no Java stub |
| `power noSuchMethod` | exit 6, partial stub path reported |
| `-d android.os.IPowerManager acquireWakeLock` | exit 0, code `1` (offline) |
| `-j /system/framework/framework.jar -d …` | exit 0, code `1` |
| `-j /data/data/com.termux -d …` | exit 7, `files=0 dex=0` |
| `-v power acquireWakeLock` | `files=6 dex=8 jars_without_dex=0 dex(stored=8 inflated=0) skipped(0/0/0 dirs=0)` |

**Real `adb shell` (authoritative):** binary staged at
`/data/local/tmp/codefetcher64` (mode 755), `adb shell id` =
`uid=2000(shell) ... context=u:r:shell:s0`, and `adb shell false` propagated
exit 1, so the codes below are the process exit codes, not adb's own status.

| Command | Result | `-v` counters |
|---|---|---|
| `power acquireWakeLock` | exit 0, code `1`, 3-word header, descriptor `android.os.IPowerManager` | `files=6 dex=8 jars_without_dex=0 dex(stored=8 inflated=0) skipped(0/0/0 dirs=0)` |
| `activity startActivity` | exit 0, code `14`, descriptor `android.app.IActivityManager` | `files=6 dex=6 jars_without_dex=0 dex(stored=6 inflated=0) skipped(0/0/0 dirs=0)` |
| `nosuchservice foo` | exit 3, "No such file or directory" (no scan) | n/a |
| `SurfaceFlinger createDisplay` | exit **7**, incomplete scan (was 5 before `dirs` was added), descriptor `android.ui.ISurfaceComposer` | `files=199 dex=206 jars_without_dex=0 dex(stored=138 inflated=68) skipped(0/0/0 dirs=1)` |
| `SurfaceFlingerAIDL createDisplay` | exit **7**, incomplete scan, descriptor `android.gui.ISurfaceComposer` | `files=199 dex=206 jars_without_dex=0 dex(stored=138 inflated=68) skipped(0/0/0 dirs=1)` |
| `dbinfo foo` / `meminfo foo` | exit 5, `"service … has no interface descriptor"` — no DEX scan | n/a |
| `power noSuchMethod` | exit **7**, incomplete scan (was 6); diagnostic now includes `partial stub /system/framework/framework.jar lacked TRANSACTION_noSuchMethod` | `files=199 dex=206 jars_without_dex=0 dex(stored=138 inflated=68) skipped(0/0/0 dirs=1)` |

**SELinux exit `4` reproduced via real `adb shell` (`u:r:shell:s0`):** these
HAL services returned exit 4 with the special message
`binder transaction failed (BR_FAILED_REPLY); check logcat/dmesg for avc denials`:
`android.hardware.gatekeeper.IGatekeeper/default`,
`android.hardware.biometrics.fingerprint.IFingerprint/default`,
`android.hardware.health.IHealth/default`,
`android.hardware.light.ILights/default`,
`android.hardware.memtrack.IMemtrack/default`. This is now **observed, not
inferred**: `logcat -b all -d` immediately after the gatekeeper call showed
`avc: denied { call } for comm="codefetcher64" scontext=u:r:shell:s0
tcontext=u:r:hal_gatekeeper_default:s0 tclass=binder permissive=0`.

Names that returned exit `3` (`keystore`, `gatekeeper`, `vold`, `installd`,
`zygote`, `apexd`, `dexmanager`) are `not found or denied` — exit 3 cannot
distinguish them (§4). For `keystore` the same avc search showed
`avc: denied { find } ... name=keystore scontext=u:r:shell:s0
tclass=service_manager permissive=0`, confirming the denial case.

**Skip-counter baseline on this OEM ROM:** `deflate=0 unreadable=0 baddex=0`,
`jars_without_dex=0`, and `dirs=1` for a shell caller (`-v` logs
`skip dir /apex: Permission denied`); `dirs=0` for root on every scan, including
`power noSuchMethod` (exit `6`, not `7`). The root-side `dirs=1` previously
caused by `/apex/apex-info-list.xml/javalib` being `ENOTDIR` was fixed with a
`stat()` + `S_ISDIR()` check in `scan_apex()`, covered by
`test_scan_apex_skips_files()`. Compression is mixed: `framework.jar` DEXes are stored
(`stored=8 inflated=0` for `power`, `6/0` for `activity`), other jars contribute
68 inflated entries. Because `dirs=1`, a full scan with no match now returns
`7` rather than `5`/`6` — deliberate, since a stub under `/apex` would be
invisible to a shell caller; use `-j` with explicit paths to avoid this.

The `files`/`dex` count differences are explained by a sorted diff of the
`scan …` lines, not by guessing: root lists 216 files, real `adb shell` 199,
an intermediate `su -Z u:r:shell:s0 2000` run 182. Relative to the su-shell
run, root adds 34 APEX service jars (it can enumerate `/apex`), while real
`adb shell` adds 17 jars from `SYSTEMSERVERCLASSPATH` (set in the adb shell
and in the daemon processes, empty in both `su` runs). The shell's 199 entries
are a subset of root's 216; the 17 root-only files are APEX service jars
neither in the shell's classpath nor reachable through its `/apex` (`EACCES`).
The `dirs=1` counter is direct evidence for that limitation; no unproven
opendir-failure claim remains. The real `adb shell` environment is
authoritative.

**Caller environment and latency:** `ps -AZ` shows the daemon-ish processes
`axeron_server` (`u:r:shell:s0`, pid 16604) and `com.transsion.gamespace.app`
(`u:r:untrusted_app:s0:c188,c257,c512,c768`, pid 17365); reading their
`/proc/<pid>/environ` as root shows `BOOTCLASSPATH`, `DEX2OATBOOTCLASSPATH`
and `SYSTEMSERVERCLASSPATH` all set — matching the real `adb shell` env, so
its scan order/latency is representative. A full no-match scan (199 files,
68 inflated) took ~60–80 ms on five warm-cache runs inside `adb shell`
(`0m00.06s`–`0m00.08s` real), so caching is not urgent at present; cold-cache
timing is still unmeasured.

**OEM APK checks (`-j`, real `adb shell`):** both Soong-built privileged
APKs resolved directly with zero skips:
`/system_ext/priv-app/AppService/AppService.apk` +
`-d com.transsion.aiservice.oxygenbus.IAiService getBinder` → code `3`,
`files=1 dex=1 dex(stored=1 inflated=0) skipped(0/0/0 dirs=0)`;
`/system_ext/priv-app/SecurityCom/SecurityCom.apk` +
`-d android.support.v4.app.INotificationSideChannel cancel` → code `2`,
same counters. Both are unstripped and unminified; `.vdex`-stripped and
R8-minified OEM APKs remain documented limitations. These are baseline data
for two OEM artifacts, not a second ROM.

**Real DEX `041` (found on this ROM):** several APEX jars are `041` (conscrypt,
crashrecovery, profiling, tethering, uprobestats, uwb). For
`/apex/com.android.uwb/javalib/framework-ranging.jar`, `unzip -p … classes.dex
| xxd` shows `dex\n041\0`, `header_size = 0x78`, `file_size = 0x3df50`, and ART
`dexdump -h` reports `DEX version '041'` with
`Landroid/ranging/IRangingCapabilitiesCallback$Stub;` and
`TRANSACTION_onRangingCapabilities`. `codefetcher -j <jar> -d
android.ranging.IRangingCapabilitiesCallback onRangingCapabilities` → `1`,
exit `0`. No multi-logical-DEX `041` container was found (`file_size` ends at
EOF), so the ≥2 logical DEX stride remains covered only by the host synthetic
test.

Still to verify on device: API ≤ 29 devices (1-/2-word headers), a genuine
second ROM skip baseline, `kill -STOP` timeout (not attempted: it would
require stopping a live system service), cgroup-frozen `BR_FROZEN_REPLY`
(exit `1`), protocol-7 `arm-bc32`, and `x86_64`.

---

## 4. Protocol & packaging facts

Status: **S** = source-verified, **D** = observed on test device, **P** = from
spec prose / unverified against real artifact.

| Fact | Status | Reference |
|---|---|---|
| Legacy `servicemanager` reply: found = object at offset `0`; not-found = 4-byte zero; bad token = `TF_STATUS_CODE` (`-1`) | **S** | `service_manager.c` (`SVC_MGR_GET_SERVICE`), `binder.c` (`bio_put_uint32`) |
| `BINDER_TYPE_HANDLE` is `B_PACK_CHARS('s','h','*',B_TYPE_LARGE)` = `0x73682a85`, so the legacy found reply's first word is always non-zero | **S** | `linux/android/binder.h` |
| AIDL `getService` writes `Status::ok()` + object (`off >= 4`), or `Status::ok()` + `offsets_size == 0` when missing/`find`-denied | **S** | `ServiceManager.cpp` (`tryGetBinder`), `Parcel.cpp` |
| Kernel pads 0-byte replies to `sizeof(void *)`; clients must `BC_FREE_BUFFER` | **S** | `binder_alloc.c` (`sanitized_size`), `IPCThreadState::freeBuffer` |
| `BR_FAILED_REPLY` (`_IO('r', 17)`) is returned on SELinux `binder { call }` denial (`-EPERM`) as well as bad-handle/alloc failures; `BR_FROZEN_REPLY` (`_IO('r', 18)`) on sync frozen target; `BR_DEAD_REPLY` (`_IO('r', 5)`) on dead target | **S** | `drivers/android/binder.c` (`security_binder_transaction`), `binder.h` |
| `getService = 1`; `checkService` shifted `2 → 3` in Android 16 | **S** | `IServiceManager.aidl`, `ServiceManager.cpp` |
| Token evolution: 1 word (≤ 28) → + worksource (29) → + `'SYST'` (30+) | **S** | `Parcel.cpp`, `service_manager.c` |
| `INTERFACE_TRANSACTION` reply is a bare `string16` across C++/Java/NDK/Rust; plain `BBinder` / unattached Java `Binder` return `""` (`len == 0`) or `null` (`len == -1`) | **S** | `Binder.cpp`, `Binder.java`, `ibinder.cpp`, `native.rs` |
| DEX `041`: `header_size = 0x78` and `file_size` stride were observed on real APEX jars on this ROM (`xxd`: `dex\n041\0`, `0x78`, `file_size = 0x3df50`); ART `dexdump -h` reports `DEX version '041'` and `codefetcher` resolves a `$Stub` constant from one | **D / P** | §3.3; `container_size`/`header_offset` at `0x70`/`0x74` and container-relative offsets remain from DEX spec prose (`P`). The `d8` API 37 / R8 issue 510734513 build claims are unverified; no multi-logical-DEX `041` was found on this ROM (§5 Phase 1 item 3) |
| `/system/framework/framework.jar` on this Android 16 / OEM ROM preserves `$Stub`/`TRANSACTION_*` fields; its DEXes are **stored** (`stored=8 inflated=0` for `power`, `6/0` for `activity` in the authoritative `adb shell` run), while other jars are inflated (68 on the full scan) | **D** | §3.3 real `adb shell` run with `dex(stored/inflated)` counters (other OEM ROMs & Soong-built OEM APKs unverified, §5 Phase 1 item 2) |
| Protocol 7 (`BINDER_IPC_32BIT`) is 32-bit-kernel-only; 32-bit userspace on 64-bit kernels uses protocol 8 | **S** | kernel Kconfig, `binder.h` |

---

## 5. Remaining work (in execution order)

### Phase 1 — High-priority verification (`uid 2000`, OEM APKs, real `041`)
1. **Run `uid 2000` (`adb shell`) matrix & exercise exit `4` — done:** the
   matrix with `-v` counters and the skip-counter baseline are recorded in §3.3.
   A real `adb shell` (`u:r:shell:s0`) call to HAL services produced
   `BR_FAILED_REPLY` → `EBADMSG` → exit `4` with the special "check
   logcat/dmesg for avc denials" message. Still open: `binder_start()`
   permission failures (no such denial observed on this ROM).
2. **Verify against a real OEM ROM & OEM APK (`-j`) — done on one ROM:**
   Two Soong-built privileged APKs (`AppService.apk`, `SecurityCom.apk`) were
   checked (§3.3): both unstripped/unminified, `stored=1`, all skip counters
   `0`, and `codefetcher -j` resolved constants directly (exit `0`).
   `.vdex`-stripped or R8-minified APKs remain a documented limitation with
   caller-side fallback (Non-goals: `.vdex` parsing / `onTransact`
   disassembly). **Still open:** the same baseline on a genuinely different
   ROM (only one device is available here).
3. **Verify against a real DEX `041` container — done for a single logical DEX:**
   Real `041` jars were found in APEX (§3.3). `xxd` showed `dex\n041\0` and
   `header_size = 0x78`, ART `dexdump -h` reported `DEX version '041'`, and
   `codefetcher -j framework-ranging.jar -d …IRangingCapabilitiesCallback
   onRangingCapabilities` returned `1`/exit `0`. No multi-logical-DEX `041`
   container was found on this ROM (`file_size` ends at EOF), so the ≥2 logical
   DEX stride is still covered only by the synthetic host test. The build
   claims ("d8 enables `041` at API 37", "R8 issue 510734513") remain
   unverified and are not relied on.

### Phase 2 — Core behavior fixes & diagnostics
4. **Distinguish frozen/dead from `BR_FAILED_REPLY` — done at mapping level:**
   `CF_BR_FROZEN_REPLY` → `EBUSY` (exit `1`), `BR_DEAD_REPLY` → `EPIPE` (exit
   `1`), `BR_FAILED_REPLY` → `CF_E_FAILED_REPLY = EBADMSG` (exit `4`), and
   zero-consumed `bwrite` / non-positive `BR_ERROR` → runtime `EIO` (exit
   `1`). `EPERM` joined the exit-4 group so SELinux `binder { call }` denials
   stay visible at code `4`. Both mappings are pure functions with host tests;
   SELinux exit `4` was reproduced via real `adb shell` (§3.3).
5. **Distinguish empty/null interface descriptor — done:** `fetch_descriptor()`
   returns `CF_E_NO_DESCRIPTOR = ENODATA` for `len == 0 || len == -1`; `main()`
   reports `"service %s has no interface descriptor"` and exits `5` before the
   DEX scan. Host tests assert the errno and the exit mapping. Confirmed on
   device with `dbinfo` and `meminfo`.
6. **Add `dex_inflated` / `dex_stored` counters & fix missing `skipped_bad_dex` — done:**
   - **Done:** `stats.dex_inflated++` on successful `inflate_dex()` and
     `stats.dex_stored++` on valid stored entries (before `on_dex()`
     short-circuits), printed in `-v` as `dex(stored=… inflated=…)`. Host tests
     cover stored/deflated/corrupt cases; device counters in §3.3.
   - **Done:** `n < 22` and no-EOCD now increment `skipped_bad_dex` (host test:
     truncated 64-byte zip).
   - **Done:** `skipped_dirs` counts `opendir()` failures other than `ENOENT`;
     on real `adb shell` this is `dirs=1` for `/apex` (`EACCES`), and a stub in
     an unlistable directory would otherwise yield a clean `5`/`6`. `scan_apex()`
     now `stat()`s each `/apex` entry and requires `S_ISDIR()`, so the regular
     file `apex-info-list.xml` no longer produces a spurious `ENOTDIR` `dirs=1`
     as root (regression test `test_scan_apex_skips_files()`).
   - **Done:** `R_BAD` in `on_dex()` and corrupt-CD `return 0` paths in
     `zip_each_dex()` now increment `skipped_bad_dex`
     (`test_bad_dex_stats()` covers malformed class_data, bad CD signature,
     and CD name length past EOF).
7. **Incomplete-scan rule (exit `7` on inconclusive exit `5`/`6`) — done:**
   `main()` returns `7` before the state-2/state-0 checks when
   `skipped_deflated > 0 || skipped_bad_dex > 0 || skipped_dirs > 0`.
   `skipped_unreadable` alone is excluded. Host tests: `test_truncated_exit7()`
   (bad dex → 7) and `test_unreadable_only_exit()` (unreadable only → 5/6).
   Note: on a shell caller `/apex` EACCES sets `dirs=1`, so every miss becomes
   `7`; callers should use `-j` with explicit paths when that is undesirable.

### Phase 3 — CLI wording & `README.md`
8. **Update `usage()`, exit-6 message, and `README.md` — done:**
   - Exit `6` now prints `"(typo or minified/stripped constant)"`; verified via
     `-j framework.jar -d android.os.IPowerManager noSuchMethod` on device.
   - `README.md` documents treating `5`/`6`/`7` uniformly, not caching exit
     `3`, caching successes by `(fingerprint, descriptor, method)` plus APK
     version, exit `1` vs `4`, `R_NO_FIELD` implicit-0 deviation, and
     `.vdex`/R8 OEM APK limitations.
   - `usage()` exit line documents the 1/4 split and the incomplete-scan
     meaning of `7`.

### Phase 4 — Remaining fixes, tests & NDK cross-compile
9. **Validate ASCII on `service` — done:** `main()` rejects bytes ≥ 0x80 in
   `service` with exit `2` before any binder work; CLI test added and confirmed
   on device (`pöwer` → exit 2 instead of exit 1).
10. **Fix `binder_start()` fallback `errno` masking — done:** `first_errno` is
    gone; a `/dev/binderfs/binder` `EACCES` after `/dev/binder` `ENOENT` now
    reports `EACCES` (exit `4`), while both-missing keeps `ENOENT` (exit `1`).
    Added a `cf_open` test hook and `test_binder_start_fallback()` covering all
    three cases (denied fallback, both missing, denied first open).
11. **Separate layout rejection from corrupt-reply `EPROTO` — done:**
    `lookup_once()` takes `int *rejected`, set only for `TF_STATUS_CODE`;
    `lookup_handle()` probes `2`/`1` words only when `EPROTO && rejected`.
    Mock tests assert 3 transactions for a rejected layout and 1 for a corrupt
    reply.
12. **Fix `mutf8_unit()` NUL-consumption bug — done:** bounds and
    `(& 0xc0) == 0x80` are checked on all continuation bytes in both branches;
    an invalid continuation returns `0xfffd` without consuming the following
    byte, so `0x00` still ends the string. Host test `test_mutf8()` covers
    `0xC3 0x00`, `0xE3 0x80 0x00` and valid 2-/3-byte sequences.
13. **Fix EOCD comment false-positive scan — done:** Move the comment-length
    equality (`i + 22 + rd16(z + i + 20) == n`) inside the backward search loop
    in `zip_each_dex()`; the `i + 22 <= n` guard is redundant because the loop
    starts at `n - 22`. Also require `cd_off <= eocd` and
    `cd_off + cd_size <= eocd` (size field at `+12`), continuing the scan when
    that fails. A *complete* fake EOCD at the highest matching address is
    inherently ambiguous in ZIP and is accepted by design. Host tests: fake
    EOCD with non-matching length, 65535-byte comment, no-comment regression,
    fake EOCD with bogus CD, and no-EOCD counter.
14. **Remaining tests, devices & NDK link gate — partly done:**
    - **Done:** deterministic 2000-iteration corrupt-input fuzz sweep under
      ASan/UBSan (`test_fuzz_sweep()`); full NDK r30 link for `arm64`, `arm`
      (protocol 8), `arm-bc32` (protocol 7) and `x86_64`; runtime deflate
      exercised on device (68 inflated entries in the shell scan); `cf_open`
      seam added for `binder_start()` tests.
    - **Done now:** real `SIGALRM`/`setitimer` timing via `test_real_alarm()`
      (3.2 s wait, `timed_out == 1`, `armed == 0` after disarm).
    - **Not run (environment-limited / disruptive):** `kill -STOP` on a live
      system service (would risk device stability), legacy API ≤ 29 device
      (1-/2-word headers), cgroup `BR_FROZEN_REPLY`, and any `x86_64` device
      run. The `EINTR`/`timed_out` retry logic remains covered by the host
      mock.
15. **Code cleanups — done:** `binder_start()` and lookup `errno` mappings
    stay separate; `usage()` indent fixed; stale `reset_seen()` comment
    dropped; `/* test hook */` added to `cf_ioctl`; `valid_ident`/
    `valid_descriptor` merged into `valid_name(s, allow_dot)`; `libz.so.1`
    fallback added under `#ifndef __ANDROID__`. All four NDK syntax gates
    and `make test` re-run clean.

**Non-goals:** `-static` builds, native AIDL services without Java stubs,
odex/vdex/boot-image parsing, R8/smali `onTransact` bytecode disassembly,
ZIP64, lazy-service 5 s retry loop, `SIGBUS` recovery on modified `-j` files,
a general-purpose binder client.

---

## 6. Code review — as-built vs. the 1.0.0 plan (Dec 2026)

Scope: `codefetcher.c` (1007 lines), `test_codefetcher.c`, `Makefile`,
`README.md`, and this plan. Line references are from the reviewed snapshot.

**Verification performed:** `make test` passes under ASan/UBSan; NDK r30
`-fsyntax-only -Wall -Wextra -Werror -Wredundant-decls` is clean for `arm64`,
`arm`, `arm-bc32` (`-DBINDER_IPC_32BIT`) and `x86_64`; two parsing bugs were
reproduced with an out-of-tree harness; one exit-code bug was confirmed on
device as root (`su`, `uid 0`). The review itself changed no repo files;
findings 1 and 7 and the no-EOCD counter were fixed afterwards (§6.1, §6.7,
§6.8) with `make test` and the NDK gate re-run clean.

**Verdict:** the core DEX/ZIP/binder paths are sound — no memory-safety defect
was found in the exercised paths. The code was behind the earlier plan: several
user-visible exit-code/diagnostic contracts (Phase 2 items 4–7, Phase 3/4
items 8–13) were unimplemented, and two correctness bugs existed in the ZIP
EOCD scan and the MUTF-8 comparator. All of these are now fixed, including
§5.8 wording/caller contract, all four NDK links, and the host test gaps;
only environment-limited device checks remain (§5.14).

| # | Severity | Location | Issue | Plan item |
|---|---|---|---|---|
| 1 | Medium | `codefetcher.c:326-329` | ZIP EOCD scan trusts the last signature; valid JARs with a fake signature in the comment are skipped — **fixed** | 13 |
| 2 | **Low** | `mutf8_unit()` | `mutf8_unit()` consumed NUL as a continuation byte — only malformed DEX files trigger it; no memory-safety impact — **fixed** | 12 |
| 3 | Medium | `codefetcher.c:633-637` + `exit_for_lookup_errno()` | Frozen/dead replies get wrong exit codes — **fixed** | 4 |
| 4 | Medium | `fetch_descriptor()` | Empty/null interface descriptor reported as `EPROTO` → exit 4 — **fixed** (`CF_E_NO_DESCRIPTOR` → early exit 5) | 5 |
| 5 | Medium | `binder_start()` | `binder_start()` masked EACCES with an earlier ENOENT — **fixed** | 10 |
| 6 | Medium | `main()` CLI validation | Non-ASCII service exits 1, not usage 2 — **fixed** (`main()` rejects with exit 2) | 9 |
| 7 | Medium | `codefetcher.c:896-900` | Missing constant + skipped DEXes returns 6, not 7 — **fixed** | 7 |
| 8 | Low | `struct stats`, `zip_each_dex()`, `-v` summary | `dex_inflated`/`dex_stored`, unlistable-directory, and `R_BAD`/corrupt-CD counters missing — **fixed** | 6 |
| 9 | Low | `lookup_once()` / `lookup_handle()` | Layout probe retried on any EPROTO, including corrupt replies — **fixed** | 11 |
| 10 | Low | `is_classes_dex()` | Loose `classes*.dex` match — **fixed** (decimal digit check); LFH size matching deliberately rejected because of data-descriptor ZIPs | §6.9–6.11 |
| 11 | Low | `usage()`, exit-6 message, `README.md` | Docs/wording drift; 1-space `usage()` indent — **fixed** (§5.8, §5.15) | 8, 15 |
| 12 | Info | `test_codefetcher.c` | Test gaps vs. the reviewed snapshot — **closed** (see §6.12) | 4–13 |
| 13 | Medium | `codefetcher.c:554-571, 621-637, 854/865/874` | `EIO` had three sources (failed reply, zero-consumed write, non-positive `BR_ERROR`), so exit `4` could not mean "failed transaction" — **fixed** | 4 |
| 14 | Low | `transact()` `BR_ERROR` | `-INT32_MIN` signed-overflow UB in `errno = -e` — **fixed** (`e > INT32_MIN` guard, `test_transport` case) | — |
| 15 | Medium | `on_dex()` 041 stride | Invalid `file_size` broke silently without `skipped_bad_dex++` — **fixed**; `test_dex041()` asserts 0, `<0x78`, and past-EOF cases | 6 |
| 16 | Medium | `dex_lookup()` class offsets | Out-of-bounds `class_data_off`/`static_values_off` returned `R_NO_FIELD` (exit 6) instead of `R_BAD` — **fixed**; `test_bad_class_offsets()` keeps 0 → `R_NO_FIELD` | 6 |
| 17 | Medium | `zip_each_dex()` EOCD/CD bounds | Fake EOCD with `entries > 0`, `cd_size == 0` stopped the backward scan; CD `next` was checked only against `n` — **fixed** (`entries * 46 <= cd_size`, `next <= cd_off + cd_size`); both in `test_eocd_scan()` | 13 |
| 18 | Medium | `bwrite()` / `transact()` / reply parsing | Partial `offsets_size` looked like ENOENT, `timed_out` only checked on EINTR, `BC_FREE_BUFFER` failure masked ENOENT/`CF_E_NO_DESCRIPTOR` — **fixed**; host cases in `test_lookup_once()`, `test_fetch_descriptor()`, `test_transport()` | 4 |
| 19 | Low | Test harness / `main()` hygiene | `usleep(3200000)` replaced by an EINTR-resuming `nanosleep()` loop; `cf_main()` resets stats/verbose/seen; `valid_descriptor_name()` rejects `.` and `a..b`; `cf_opendir` hook lets tests force a real directory failure | 9, 15 |
| 20 | Info | Final audit | Reverse-endian DEX tag rejected (documented limitation, needs endian-aware readers); `read_consumed` bound, `offsets_size` alignment and symmetric `bfd` cleanup implemented; two `clang --analyze` warnings are false positives; shell `dirs=1` → exit 7 is deliberate. See `docs/verification.md` "Audit notes" | — |
| 21 | Low | Makefile / test isolation | `HOST_TAG` defaults to official `linux-x86_64`; `WARNINGS` separated from `CFLAGS`; mocks no longer scan real host dirs or close an arbitrary fd 200 | 14 |
| 22 | Medium | Private errno markers | `CF_E_*` moved off real errno values so `ENODATA` from ioctl cannot be misreported as "no descriptor" (exit 5); `binder_err_text()` handles both markers | 4 |

### 6.1 EOCD false positive (confirmed, fixed)
The backward loop finds the highest-address `PK\x05\x06` and only then
validates the comment length. A real EOCD whose *comment* contains those four
bytes is rejected wholesale, so every `classes.dex` is skipped and the tool
reports exit 5/7 on a valid JAR. Reproducer:
```
zip_each_dex(valid zip with fake EOCD in comment): ret=0, dex callbacks=0 (expected 1)
```
**Fix applied:** move only the comment-length equality
`i + 22 + rd16(z + i + 20) == n` inside the loop; `i + 22 <= n` is redundant
because the loop starts at `i = n - 22`. When a candidate matches, also require
`cd_off <= eocd` and `cd_off + cd_size <= eocd` (size field at `+12`), otherwise
keep scanning; the code previously never read `cd_size`. The loop's lower bound
`n - 22 - 65535` already covers the maximum comment length, and a 65535-byte
comment is now covered by a host test. A *complete* fake EOCD at the highest
matching address (matching length and valid CD bounds) is inherently
indistinguishable from the real one — ZIP has no checksum there — so it is
accepted by design and documented in `zip_each_dex()`. New host tests: fake
EOCD with non-matching length, 65535-byte comment, no-comment regression, fake
EOCD with bogus CD, and no-EOCD counter. Later hardening (finding 17): also
require `entries * 46 <= cd_size` in the EOCD loop and
`next <= cd_off + cd_size` in the CD loop; both added to `test_eocd_scan()`.

### 6.2 MUTF-8 NUL consumption (confirmed, Low, fixed)
The 2-byte branch does `return ((c & 0x1f) << 6) | (*(*p)++ & 0x3f);` without
checking the continuation byte; the 3-byte branch has the same gap. `0xC3 0x00`
is consumed as two bytes, yielding `0xC0` instead of terminating at the
embedded NUL. This can mis-order `dex_cmp()` binary searches and return a false
"class/constant not found". Reproducer:
```
mutf8_unit(0xC3 0x00): value=0xc0, advanced=2 (expected advanced=1)
```
Fix applied: validate `(& 0xc0) == 0x80` on every continuation byte; on failure
return `0xfffd` **without** consuming the following byte. `test_mutf8()` covers
both malformed sequences and valid 2-/3-byte input. Severity was **Low**:
valid DEX strings never contain a raw NUL or a truncated sequence, so only a
malformed file triggers it; there is no memory-safety impact, and the fix
correctly sits late in Phase 4 (item 12).

### 6.3 Frozen/dead reply exit codes (fixed)
`CF_BR_FROZEN_REPLY` used to map to `EIO`, identical to `BR_FAILED_REPLY`, and
`main()` mapped both `EPIPE` and `EIO` to exit 4. `EIO` had **three** sources:
`BR_FAILED_REPLY`, a zero-consumed `bwrite`, and a non-negative `BR_ERROR`, so
exit 4 could not mean "failed transaction". Now `BR_FAILED_REPLY` has its own
`CF_E_FAILED_REPLY = EBADMSG` (exit 4), `CF_BR_FROZEN_REPLY` → `EBUSY` (exit 1),
and the other two are runtime `EIO` (exit 1). Host tests assert all four errno
values. `EPIPE` now also maps to exit 1, through a single pure
`exit_for_lookup_errno()` used by both lookup paths; `binder_start()` has its
own `exit_for_start_errno()` (no `BR_FAILED_REPLY` case, since it never
transacts). `EPERM` was added to the exit-4 group, and `strerror(EBADMSG)`
("Bad message") is special-cased to "binder transaction failed
(BR_FAILED_REPLY); check logcat/dmesg for avc denials". Also fixed in the same
path: `BR_ERROR` with payload `INT32_MIN` no longer negates a signed minimum
(UB); `test_transport()` asserts `EIO`. Item 4 is complete:
the SELinux `binder { call }` denial was reproduced on five HAL services via
real `adb shell`, each returning exit 4 with that message (§3.3).

### 6.4 Empty/null descriptor (fixed)
`len == 0` or `len == -1` used to fall through to `EPROTO` → exit 4. The reply
parser now distinguishes a missing descriptor from a corrupt reply and returns
`CF_E_NO_DESCRIPTOR = ENODATA`; `main()` prints `"service %s has no interface
descriptor"` and returns 5 before the DEX scan. Host tests assert the errno and
`exit_for_lookup_errno() == 5`; device runs on `dbinfo`/`meminfo` confirmed
exit 5 with no scan.

### 6.5 binderfs errno masking (fixed)
`first_errno` is set on `/dev/binder` ENOENT and restored if
`/dev/binderfs/binder` also fails; an EACCES on the fallback is therefore
reported as ENOENT → exit 1 instead of 4. Fixed via `cf_open` test hook and
`exit_for_start_errno()`: last errno is preserved, host tests cover all three
fallback cases (item 10).

### 6.6 Non-ASCII service (confirmed on device, fixed)
`main()` validates only empty/length > 200; `put_string()` rejects bytes ≥
0x80 with `EINVAL`, which maps to exit 1:
```
codefetcher: cannot find service pöwer: Invalid argument
exit=1
```
Fix applied: `main()` rejects non-ASCII `service` before binder work with exit
2; `test_cli_validation()` covers it and device re-run confirmed exit 2.

### 6.7 Inconclusive scan returns 6 (fixed)
`q.state == 2` returned 6 unconditionally, even when
`skipped_deflated`/`skipped_bad_dex` indicated an incomplete scan. `main()` now
returns 7 when `skipped_deflated > 0 || skipped_bad_dex > 0 || skipped_dirs > 0`,
before the state-2/state-0 checks. This is a **deliberate conservative choice**:
the same `$Stub` class can be duplicated across jars, so a skipped copy may
contain the missing constant. It is documented in `README.md` with the caller
guidance to baseline `skipped_*` counters on OEM ROMs. When `q.state == 2`, the
exit-7 message now preserves the diagnostic:
`incomplete scan for <descriptor> (partial stub <path> lacked <field>; … dirs=…)`.
`skipped_unreadable` alone does not trigger it; `test_unreadable_only_exit()`
asserts that a missing `-j` path still leaves a state-2 result at `6` and a
state-0 result at `5`. `test_truncated_exit7()` feeds a truncated zip via `-j`
and expects 7. The shell `/apex` EACCES (`dirs=1`) case was verified on device:
`power noSuchMethod` → 7 with the partial-stub message.

### 6.8 Diagnostics (fixed)
**Fixed:** `struct stats` now has `dex_stored`/`dex_inflated`, incremented in
`zip_each_dex()` before `on_dex()` short-circuits and printed in `-v` as
`dex(stored=… inflated=…)`; the README counter line is updated. Host tests
cover stored, deflated and corrupt entries, and §3.3 records device counters
(`framework.jar` stored; other jars inflated). Also fixed: `n < 22` and
no-EOCD increment `skipped_bad_dex` (previously a truncated/corrupt `.jar`
produced a clean exit 5 and the incomplete-scan rule could never fire — host
test: truncated 64-byte zip plus `test_truncated_exit7()`).
**Also fixed:** `R_BAD` from `dex_lookup()` and corrupt-CD `return 0` paths in
`zip_each_dex()` now increment `skipped_bad_dex`; `test_bad_dex_stats()` covers
malformed class_data, a bad CD signature and a CD name length past EOF (item 6).
`on_dex()` also counts an invalid 041 `file_size` (0, < `0x78`, or past EOF)
before breaking, so a truncated container can no longer yield a false 5/6.
`dex_lookup()` now returns `R_BAD` (not `R_NO_FIELD`) for non-zero
`class_data_off` / `static_values_off` past EOF, while 0 still means no class
data / all-zero defaults (`test_bad_class_offsets()`).

### 6.9–6.11 Smaller items
- **Done (item 11):** `lookup_once()` now has an `int *rejected` out-param set
  only on `TF_STATUS_CODE`; `lookup_handle()` stops on corrupt-reply `EPROTO`
  after one probe. Mock tests assert 1 vs 3 transactions.
- **Done:** `is_classes_dex()` accepts only `classes.dex` or `classesN.dex`
  (decimal digits), so `classesBAD.dex` is rejected. **Do not require LFH
  sizes to match the Central Directory:** streaming writers (`zip`, `jar`) set
  bit `0x0008` and legally write `csize = usize = 0` in the LFH; sizes come
  only from the CD. `test_dex_names_and_data_descriptor()` covers both the
  digit check and a data-descriptor ZIP with zero LFH sizes.
- **Done:** `usage()` indent, exit-6 wording, README caller contract, and the
  cleanups from item 15 (stale comment, `cf_ioctl` hook, merged name validator,
  `libz.so.1` host fallback).

### 6.12 Test gaps
Covered now: EOCD cases from finding 1 (including the CD-signature hardening),
truncated-zip → 7, `skipped_unreadable` alone → 5/6, the EIO/EBADMSG/EBUSY/EPIPE
/EPERM/ENODATA errno split and both pure exit-mapping functions, empty/null
descriptor → 5, `dex_stored`/`dex_inflated` on stored/deflated/corrupt ZIPs,
`skipped_dirs` on ENOTDIR vs ENOENT plus the `/apex` regular-file regression,
MUTF-8 malformed/valid sequences via
`test_mutf8()`, test hygiene (`#ifdef NDEBUG / #error`; `tiny[50]` zeroed;
harness also compiles directly without `-Dmain=cf_main`), `classesN.dex` vs
`classesBAD.dex`, a data-descriptor ZIP with zero LFH sizes, `R_BAD` /
corrupt-CD `skipped_bad_dex`, a 2000-case deterministic fuzz sweep, corrupt
deflate → exit `7` via `cf_main()`, and probe counts (3 vs 1) for a rejected
layout versus a corrupt reply.

### 6.13 Positives
- Reply parsing handles both legacy and AIDL layouts, preserves `BC_ACQUIRE`
  errno, and guards `free_buffer()`.
- `skip_value()` bounds checks, `idx += diff` guard, `fits()` arithmetic and
  `041` stride validation are correct.
- The `sig_atomic_t` timeout handshake (`armed = 0` before disarm) avoids the
  queued-signal race.
- Clean build gate on all four NDK ABIs; ASan/UBSan harness passes.

### 6.14 Next actions
All §6 findings (1–13) and §5 items 4–15 are now implemented and verified
with `make test`, direct harness compilation, all four NDK syntax and link
gates, and real `adb shell` runs. Done: shell matrix, SELinux exit 4 with avc
`{ call }` evidence, daemon-environment check, warm-cache timing (~60–80 ms
per full scan), two OEM priv-app APKs via `-j`, and a real ART/`xxd`-verified
DEX `041` container that `codefetcher` resolves (§3.3). Remaining gaps are
environment-limited: a second ROM baseline, a multi-logical-DEX `041`,
`kill -STOP` on a live service (not attempted — disruptive), legacy API ≤ 29
devices, cgroup `BR_FROZEN_REPLY`, and `x86_64` devices (§5.14). A real
`SIGALRM` timer test is now covered by `test_real_alarm()`.