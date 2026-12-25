# Verification record

As of December 2026. The device observations below are from one Android 16 /
SDK 36 / arm64 OEM ROM (Infinix X6873), KernelSU root and a real `adb shell`
(`uid 2000`, `u:r:shell:s0`). `/dev/binder` → `/dev/binderfs/binder`.

## Build provenance for 1.0.0

The device binaries were built with `make HOST_TAG=linux-aarch64 all`; the
source commit is recorded in the 1.0.0 release tag. SHA-256:

| Binary | SHA-256 |
|---|---|
| `build/codefetcher64` | `ba5af3351157197ce0fa1d7ebedf7a22232bb418753239e29d22b0b423f217fd` |
| `build/codefetcher32` | `60b4dd0cad9bb6147b89b03681e1f8a80470d95b280da423dc1598ab0e36c062` |
| `build/codefetcher32-legacy` | `d76f564aa96b153d3b8a07e83d43ab4be0d0ae7f05c4380b976905df04fc5bf9` |

Toolchain: Android NDK r30 `30.0.16248370`, Clang 21.0.0 from the locally
installed `linux-aarch64` prebuilt (a custom HomuHomu833 build, not the stock
Google `linux-x86_64` package); target `aarch64-linux-android24`. A compile or
link against the stock Google package was **not** possible on this host; the
gate is verified only with the custom prebuilt.

The **27 host test functions** passed under ASan/UBSan on the same Android 16
(SDK 36) / `aarch64` device, kernel `6.1.157-android14`, in Termux, using the
host Clang 21.1.8 (`aarch64-unknown-linux-android24`) via `make test`.

## Host harness

The December 25, 2026 revision passed all 28 host tests under ASan/UBSan.
The binary hashes and root and shell matrix describe the original 1.0.0
build. The new offline checks used D8-generated stubs and a copy of
`framework-ranging.jar` from the device. The updated arm64 CLI also resolved
`-j /system/framework/framework.jar power acquireWakeLock` to `1` in Termux
with `SIGALRM` both blocked and unblocked at launch.

After the DEX and signal fixes, all 28 tests passed again under ASan/UBSan.
A separate arm64 check wrapped `setitimer()` to simulate an `EIO` failure.
With `SIGALRM` initially blocked or unblocked, both normal cleanup and
failure cleanup preserved the previous handler, the alarm blocking state,
an inherited `SIGRTMAX` block and a `SIGUSR1` block added during setup.
The 32-bit binaries compiled but could not run on this arm64-only device.

`make test` builds `build/test_codefetcher` under ASan/UBSan and passes. The
harness also compiles directly (`cc tests/test_codefetcher.c -lz -ldl`) thanks
to the `main` → `cf_main` guard in the source.

Covered:

- `test_out_of_range_codes()` checks that explicit zero, negative and
  above-range constants yield exit 6 or let a later valid stub win.
  `test_truncated_exit7()` pairs 0-, 10- and 21-byte files with a valid stub.
- DEX constants and sign extension (`test_dex_edge_cases()`), missing
  class/field, unsorted string/type tables resolved with `untrusted = 1`,
  synthetic multi-DEX `041` container, `file_size == 0`, trailing padding,
  stored ZIP / 0-DEX JAR, method-8 raw-deflate ZIP (valid and corrupt).
- `test_dex041()` accepts an odd-sized final logical DEX and rejects a
  124-byte header, invalid strides, a misaligned successor and a successor
  with an incorrect `header_offset` even when the first DEX has a match.
- `skip_value()` bounds and a real `found > 0` decode where one encoded value
  is skipped before the target (`test_dex_edge_cases()`), oversized
  `0x1c`/`0x1d` counts, bad `csize`, directory `-j`, `R_BAD` and corrupt
  Central Directory accounting, and out-of-bounds `class_data_off` /
  `static_values_off` returning `R_BAD` instead of `R_NO_FIELD`
  (`test_bad_class_offsets()`).
- EOCD comment false positives (including a 65535-byte comment), CD-signature
  hardening, an EOCD with `entries > 0` but `cd_size == 0` (now skipped during
  the backward search), a CD entry extending past `cd_off + cd_size`, no-EOCD
  counting, `classes12.dex` accepted vs `classesX.dex` rejected, and a
  data-descriptor ZIP with zero LFH sizes.
- Reply parsing (legacy/AIDL, `TF_STATUS_CODE`, corrupt offsets, null buffers,
  `BC_ACQUIRE`), 3→2→1 probing with rejection-vs-corrupt assertions, null/empty
  descriptor, transport loop (`BC_TRANSACTION`, `BR_*`, `EINTR`/`timed_out`,
  stalled write), all pure exit-code mappings, `INT32_MIN` `BR_ERROR`.
- `binder_start()` protocol mismatch (`EPROTO` → exit 4), `lookup_once()`
  bad-token `EACCES`, partial `offsets_size` → `EPROTO`, `BC_FREE_BUFFER`
  failures not masking lookup/descriptor verdicts, `timed_out` checked at the
  top of both ioctl loops, `skipped_dirs > 0`
  promoting a stub-found miss to exit 7 through `cf_main()`, and CLI
  validation (invalid `-d`/method, `-h`, 65 `-j` flags, `TRANSACTION_`
  prefix stripping, descriptor `.`/`a..b` rejection), and repeated `cf_main()`
  calls with reset globals (`stats`/`verbose`/`seen`), with `cf_opendir`
  injecting a genuine directory failure for the exit-7 case.
- Host hygiene: `make test` uses `WARNINGS` (-Wall/-Wextra/-Werror/
  -Wredundant-decls) independently of `CFLAGS`; mocks return `ENOENT` for
  non-`/apex` directories and use `open("/dev/null")` as a safe fd instead of
  a fixed number 200.
- `test_real_alarm()` uses `getitimer()` to check the three-second deadline,
  100 ms repeat and cancellation. The alarm interrupts `nanosleep()` even
  when `SIGALRM` was initially blocked. The test checks that cleanup restores
  the alarm handler and blocking state and preserves a new `SIGUSR1` block.
- `test_fuzz_sweep()` mutates 2000 DEX/ZIP inputs.
- Incomplete-scan exit 7 (bad dex, corrupt deflate) versus unreadable-only
  5/6, `skipped_dirs` on ENOTDIR vs ENOENT, and the `/apex` regular-file
  regression.

## Syscall trace (`strace`)

- Offline `-d android.os.IPowerManager acquireWakeLock` (`strace -f -c`): exit
  0, code `1`, **zero `ioctl` calls**, 64 `openat` (6 errors), 236 `mmap`,
  140 `munmap`. Binder is genuinely skipped offline.
- Root `power acquireWakeLock` (`strace -f -e trace=ioctl,openat,mmap,munmap`):
  exit 0, code `1`, one `openat("/dev/binder", O_RDWR|O_CLOEXEC)`, one
  `BINDER_VERSION`, and seven `BINDER_WRITE_READ` calls — matching
  getService + descriptor + acquire/free traffic.
- A real `adb shell` trace was not attempted: the Termux `strace` binary links
  against Termux-only libraries that `u:r:shell:s0` cannot traverse. The
  SELinux exit-4 path itself is covered by the device runs and avc log above.

## Function trace (`uftrace`)

`uftrace 0.20` (Termux) with dynamic patching (`--force -P …`) works on release
binaries, but `-O2` inlining hides some functions; a `-O0 -fno-inline` build
gives the full graph. For root `power acquireWakeLock` the observed call chain
is `main → binder_start → lookup_handle → lookup_once → transact →
fetch_descriptor → scan_system → zip_each_dex → on_dex → dex_lookup →
find_string → find_type`, with 8 `on_dex`/`dex_lookup` calls and 2 `transact`
calls. `uftrace report` gives `main` 1.597 ms total, `scan_system` 688.9 µs,
8 binder `ioctl`s 610.2 µs, 8 `dex_lookup` 324.4 µs — confirming the scan stops
at the first match. This is diagnostic evidence only; `uftrace` is not a build
or test dependency.

## Build gate

NDK r30, `-Wall -Wextra -Werror -Wredundant-decls`. `make all` produces
`build/codefetcher64` (arm64), `build/codefetcher32` (standard arm, protocol 8)
and `build/codefetcher32-legacy` (legacy arm, protocol 7, `-DBINDER_IPC_32BIT`).

| ABI | Syntax | Link | Device runtime |
|---|---|---|---|
| `arm64` | pass | pass | pass |
| `arm` (protocol 8) | pass | pass | not run |
| `arm-bc32` / `codefetcher32-legacy` (`-DBINDER_IPC_32BIT`, protocol 7) | pass | pass (API 24) | not run |
| `x86_64` | pass | pass | not run |

Runtime deflate is exercised on device: 68 inflated DEX entries in the full
shell scan.

## On-device matrix

### Root (`uid 0`, KernelSU)

| Command | Result |
|---|---|
| `power acquireWakeLock` | exit 0, code `1`; 3-word header, descriptor `android.os.IPowerManager`, found in `/system/framework/framework.jar` |
| `activity startActivity` | exit 0, code `14` |
| `nosuchservice foo` | exit 3, "No such file or directory" |
| `SurfaceFlinger createDisplay` | exit 5, descriptor `android.ui.ISurfaceComposer`, no Java stub |
| `power noSuchMethod` | exit 6, partial stub reported, `dirs=0` |
| `-d android.os.IPowerManager acquireWakeLock` | exit 0, code `1` (offline) |
| `-j /system/framework/framework.jar -d …` | exit 0, code `1` |
| `-j /data/data/com.termux -d …` | exit 7, `files=0 dex=0` |
| `-v power acquireWakeLock` | `files=6 dex=8 jars_without_dex=0 dex(stored=8 inflated=0) skipped(0/0/0 dirs=0)` |

### Real `adb shell` (authoritative)

Binary staged at `/data/local/tmp/codefetcher64` (755). `adb shell false`
propagated exit 1, so the codes below are process exit codes, not adb status.

| Command | Result | `-v` counters |
|---|---|---|
| `power acquireWakeLock` | exit 0, code `1`, 3-word header | `files=6 dex=8 dex(stored=8 inflated=0) skipped(0/0/0 dirs=0)` |
| `activity startActivity` | exit 0, code `14` | `files=6 dex=6 dex(stored=6 inflated=0) skipped(0/0/0 dirs=0)` |
| `nosuchservice foo` | exit 3, no scan | n/a |
| `SurfaceFlinger createDisplay` | exit 7, descriptor `android.ui.ISurfaceComposer` | `files=199 dex=206 dex(stored=138 inflated=68) skipped(0/0/0 dirs=1)` |
| `SurfaceFlingerAIDL createDisplay` | exit 7, descriptor `android.gui.ISurfaceComposer` | same |
| `dbinfo foo` / `meminfo foo` | exit 5, `"has no interface descriptor"`, no scan | n/a |
| `power noSuchMethod` | exit 7, diagnostic includes `partial stub /system/framework/framework.jar lacked TRANSACTION_noSuchMethod` | `files=199 dex=206 dex(stored=138 inflated=68) skipped(0/0/0 dirs=1)` |

Exit 7 for shell misses is deliberate: `/apex` returns `EACCES`, `dirs=1`, and
a stub in that directory would otherwise be invisible. Use `-j` with explicit
paths to avoid it.

### SELinux exit 4 (observed, not inferred)

HAL services under `u:r:shell:s0` returned exit 4 with
`binder transaction failed (BR_FAILED_REPLY); check logcat/dmesg for avc denials`:
`android.hardware.gatekeeper.IGatekeeper/default`,
`android.hardware.biometrics.fingerprint.IFingerprint/default`,
`android.hardware.health.IHealth/default`,
`android.hardware.light.ILights/default`,
`android.hardware.memtrack.IMemtrack/default`.

`logcat -b all -d` right after the gatekeeper call showed
`avc: denied { call } for comm="codefetcher64" scontext=u:r:shell:s0
tcontext=u:r:hal_gatekeeper_default:s0 tclass=binder permissive=0`.
**Evidence strength is mixed:** this avc line was captured only for gatekeeper;
the other four HAL services returned the same exit-4 message but no avc line
was recorded for them individually.

Names returning exit 3 (`keystore`, `gatekeeper`, `vold`, `installd`, `zygote`,
`apexd`, `dexmanager`) are **not found or denied** — exit 3 cannot distinguish
them. For `keystore`, avc showed `{ find } ... tclass=service_manager`,
confirming the denial case.

### Skip-counter baseline

`deflate=0 unreadable=0 baddex=0 jars_without_dex=0` on every scan. `dirs=0`
for root on all scans; `dirs=1` for a shell caller (`skip dir /apex: Permission
denied`). Root previously got a spurious `dirs=1` from
`/apex/apex-info-list.xml` (ENOTDIR), fixed with `stat()` + `S_ISDIR()` in
`scan_apex()`.

`framework.jar` DEXes are stored (`stored=8 inflated=0` for `power`, `6/0` for
`activity`); other jars contribute 68 inflated entries. The file-count
difference is explained by which jars are reachable, not by scan order: the
`su -Z u:r:shell:s0 2000` run opened 182 files; root opened 216 = 182 + 34 APEX
service jars that root can enumerate under `/apex`; the real `adb shell` opened
199 = 182 + 17 jars listed in its `SYSTEMSERVERCLASSPATH` (empty in both `su`
runs). A sorted diff of the `scan …` lines shows the shell's 199 entries are a
subset of root's 216, with 17 root-only APEX service jars; no silent file
failures were involved.

Daemon-like processes (`axeron_server`, `com.transsion.gamespace.app`) have the
same three classpath variables as the real `adb shell`. A full no-match scan
(199 files, 68 inflated) took ~60–80 ms over five warm-cache runs, so caching
is not currently on the critical path; cold-cache timing is unmeasured.

### OEM APKs (`-j`)

Both Soong-built privileged APKs resolved directly with zero skips:
`AppService.apk` + `-d com.transsion.aiservice.oxygenbus.IAiService getBinder`
→ code `3`; `SecurityCom.apk` +
`-d android.support.v4.app.INotificationSideChannel cancel` → code `2`.
Both were `files=1 dex=1 dex(stored=1 inflated=0) skipped(0/0/0 dirs=0)`.
"Unstripped/unminified" was established with ART `dexdump -h` on each APK:
`classes*.dex` entries were present, and the target `$Stub` classes with their
`TRANSACTION_*` static fields were visible — i.e. not `.vdex`-only and not
R8-inlined. `.vdex`-stripped and R8-minified APKs remain documented
limitations.

### Real DEX `041`

Several APEX jars are `041` (conscrypt, crashrecovery, profiling, tethering,
uprobestats, uwb). For `/apex/com.android.uwb/javalib/framework-ranging.jar`:
`unzip -p … classes.dex | xxd` shows `dex\n041\0`, `header_size = 0x78`,
`file_size = 0x3df50`; ART `dexdump -h` reports `DEX version '041'` with
`Landroid/ranging/IRangingCapabilitiesCallback$Stub;` and
`TRANSACTION_onRangingCapabilities`. `codefetcher -j <jar> -d
android.ranging.IRangingCapabilitiesCallback onRangingCapabilities` → `1`,
exit 0. No multi-logical-DEX `041` container was found on this ROM, so that
stride is covered only by the synthetic host test.

In a follow-up check, the updated arm64 CLI and ART `dexdump -h` both
accepted the original 253,776-byte DEX and a 253,777-byte copy with a
one-byte link section. Both copies resolved the callback to code `1`.
Both tools rejected a separate copy with `header_size = 124`. The CLI
returned exit 7 with `baddex=1`. Each modified copy had its DEX signature
and checksum recalculated.

## Audit notes (latent issues, not observed in normal use)

A final passive audit (`clang --analyze`, spec cross-check, `strace`, `uftrace`)
found no new reproducible functional bug, but these are worth recording:

- **Reverse-endian DEX header tag:** `dex_open()` accepts only
  `0x12345678`; AOSP constraint G6 also allows `REVERSE_ENDIAN_CONSTANT`
  (`0x78563412`). A probe confirms such a header is rejected. Not observed on
  the tested ROM (all DEXes are little-endian), and supporting it properly
  requires endian-aware `rd16()`/`rd32()` throughout — accepting the tag alone
  would misparse every other field. Left as a documented limitation.
- **`transact()` `rw.read_consumed` — fixed:** it was used as the read-buffer
  length without checking `<= sizeof(rbuf)`. The binder driver is trusted, so
  this was hardening rather than an observed fault; `test_transport()` now
  feeds an oversized count and expects `EPROTO`.
- **`offsets_size` alignment — fixed:** `lookup_once()` now requires a non-zero
  size to be a multiple of `sizeof(binder_size_t)` before treating it as a
  handle offset; `test_lookup_once()` covers a valid-looking object with an
  unaligned size and expects `EPROTO`.
- **Private errno markers — fixed:** `CF_E_FAILED_REPLY` and
  `CF_E_NO_DESCRIPTOR` now use private values (100001/100002) so a real
  `ENODATA`/`EBADMSG`/`EBUSY` from ioctl maps to exit 1, not 5/4; both private
  values are handled in `binder_err_text()`.
- **`bfd` cleanup — fixed:** the `main()` wrapper now closes `bfd` after
  `cf_run()` as well as before it, mirroring `reset_seen()`. Harmless in a
  one-shot CLI, cleaner for repeated `cf_main()` calls.
- **Static analyzer false positives:** `1u << (size*8-1)` in the
  sign-extension branch of `dex_lookup()` is safe because `size = arg+1` with
  `arg = h>>5` (0–7) and `size > 4` is rejected; `strlen(s)` in `put_string()`
  always receives a validated argv string or a literal. No change made.
- **Shell-context misses:** `/apex` `EACCES` sets `dirs=1`, so every no-match
  returns 7 rather than 5/6. Deliberate and documented; `-j` avoids it.

## Known gaps

Environment-limited or deliberately not attempted: a second ROM skip baseline,
a multi-logical-DEX `041`, a live blocking binder call via `kill -STOP`
(disruptive; the SIGALRM deadline is verified with mocks and the real timer
only), API ≤ 29 devices (1-/2-word headers), cgroup `BR_FROZEN_REPLY`, `x86_64`
devices, cold-cache timing, a compile/link with the stock Google NDK package,
and `binder_start()` permission failures (no such denial was observed on this
ROM).
