# Decision log

Companion to `docs/internal/plan.md` §1 (what was locked) and §6 (review
findings). Section references in the entries below point to that historical
plan. This log records *why* non-obvious choices were made, so a later cleanup
does not reverse them by accident. Format per entry: **Decision / Context /
Consequences / Rejected alternative**.

## D1 — Accept both legacy and AIDL `getService` replies

- **Decision:** parse object-at-offset-0 (API ≤ 29) and `Status::ok()` +
  object-at-offset-4 (API 30+); probe 3→2→1 token words only on
  `TF_STATUS_CODE`.
- **Context:** `servicemanager` changed its wire format without a version
  handshake the client can query.
- **Consequences:** a valid handle is the layout proof; corrupt replies with
  `EPROTO` stop the probe after one transaction (§5.11).
- **Rejected:** assuming a single layout based on build fingerprint or API
  guess — breaks on OEM backports.

## D2 — Hardcode `getService = 1` and `INTERFACE_TRANSACTION = '_NTF'`

- **Decision:** fixed transaction codes, no DEX lookup at startup.
- **Context:** both codes were verified on Android 16 (SDK 36); Android 17 is
  expected to keep them but is **not** evidenced here. The older-API claim for
  `getService = 1` rests on AOSP `frameworks/native/cmds/servicemanager/service_manager.c`
  (`SVC_MGR_GET_SERVICE`), not on the device run. Resolving the codes from
  bytecode would add a scan and a failure mode before binder even starts.
- **Consequences:** offline `-d` mode needs no boot-time code resolution.
- **Rejected:** the earlier `resolve_boot_codes()`/`boot_resolved` machinery.

## D3 — No 5 s retry on `ENOENT`

- **Decision:** exit 3 immediately; document that callers must not cache it.
- **Context:** `getService()` triggers lazy services asynchronously and returns
  null right away; retrying would stall every missing-service check.
- **Consequences:** transient `ENOENT` is a caller-side concern, not a CLI loop.
- **Rejected:** sleeping 5 s and retrying `ENOENT` inside `lookup_handle()`.

## D4 — Accept only AIDL transaction codes in `1..0x00FFFFFF`

- **Decision** — After sign extension, `dex_lookup()` returns `R_NO_FIELD`
  for out-of-range values just as it does for omitted trailing entries.
- **Context** — DEX treats omitted values as zero. AIDL codes run from
  `FIRST_CALL_TRANSACTION = 1` through `LAST_CALL_TRANSACTION = 0x00FFFFFF`.
- **Consequences** — A later stub can provide a valid code. A complete scan
  with only invalid constants returns exit 6.
- **Rejected:** synthesizing `0` for omitted entries to "complete" the table.

## D5 — Single-file C source, dynamic binary, `dlopen("libz.so")`

- **Decision:** keep `src/codefetcher.c` self-contained; no `-static`, no
  `DT_NEEDED` on zlib.
- **Context:** the tool runs on a booted Android system where `libc.so`,
  `libdl.so` and `libz.so` exist; most framework DEXes are stored uncompressed.
- **Consequences:** inflate support is loaded lazily; a host fallback tries
  `libz.so.1` under `#ifndef __ANDROID__`.
- **Rejected:** static linking with `-lz` always required.

## D6 — Private errno markers for failed reply / no descriptor

- **Decision:** `CF_E_FAILED_REPLY = 100001` → exit 4 and
  `CF_E_NO_DESCRIPTOR = 100002` → exit 5; zero-consumed write and non-positive
  `BR_ERROR` remain runtime `EIO` → exit 1; `EPIPE`/`EBUSY` → 1;
  `EACCES`/`EPERM`/`EPROTO` → 4.
- **Context:** `EIO` previously had three sources, so exit 4 could not reliably
  mean "failed transaction" for SELinux `binder { call }` denials. Reusing real
  errno values as markers was also unsafe: a genuine `ENODATA` from an ioctl
  would have been reported as "no interface descriptor" (exit 5) instead of a
  runtime error (exit 1).
- **Consequences:** a single pure `exit_for_lookup_errno()` is testable, with
  cases proving real `ENODATA`/`EBADMSG`/`EBUSY` map to 1; `binder_start()`
  keeps its own mapping because its `ENOENT` means a missing device node, not a
  missing service. `binder_err_text()` special-cases both private markers.
- **Rejected:** private values were chosen over reusing real errno markers.
- **Rejected:** sharing one `exit_for_errno()` across both paths, or treating
  every `EIO` as access/protocol failure.

## D7 — Empty/null interface descriptor → `ENODATA` → exit 5

- **Decision:** `len == 0` (C++) and `len == -1` (Java) are "no descriptor",
  reported before any DEX scan; other malformed string16 replies stay `EPROTO`.
- **Context:** native services such as `dbinfo`/`meminfo` legitimately return a
  null descriptor; calling that a protocol error gives the wrong exit 4.
- **Consequences:** exit 5 means "no stub to find", whether the descriptor is
  absent or the class is missing.
- **Rejected:** mapping null descriptor to `EPROTO`, or scanning DEX with an
  empty class name.

## D8 — Any inconclusive skip promotes a `5`/`6` to exit `7`

- **Decision:** `skipped_deflated > 0 || skipped_bad_dex > 0 ||
  skipped_dirs > 0` → exit 7, even when a stub with no constant was found.
- **Context:** the same `$Stub` class can be duplicated across jars; a skipped
  copy may contain the missing constant. A false negative is worse than a
  conservative "inconclusive" result.
- **Consequences:** in practice a real `adb shell` always has `dirs=1` because
  `/apex` returns `EACCES`, so **every miss from a shell caller exits 7**.
  Callers that want 5 or 6 must pass `-j` with explicit paths. Callers should
  still treat `5`/`6`/`7` uniformly; OEM ROMs should baseline skip counters.
  `skipped_unreadable` alone does **not** trigger 7.
- **Rejected:** letting a definitive-looking exit 6 hide an incomplete scan.

## D9 — ZIP sizes come only from the Central Directory

- **Decision:** read `csize`/`usize` from the CD; never require LFH sizes to
  match; accept only `classes.dex` and `classesN.dex`.
- **Context:** streaming writers (`zip`, `jar`) set general-purpose bit
  `0x0008` and legally write zero LFH sizes, with real sizes in the CD and a
  trailing Data Descriptor.
- **Consequences:** data-descriptor APKs still scan; `classesBAD.dex` is not
  treated as a DEX entry.
- **Rejected:** validating LFH sizes against the CD — it would reject valid
  archives.

## D10 — `skipped_dirs` counts real directory failures, not noise

- **Decision:** count `opendir()` errors other than `ENOENT`; in `scan_apex()`,
  `stat()` each `/apex` entry and require `S_ISDIR()` before appending
  `/javalib`.
- **Context:** `/apex` contains regular files such as `apex-info-list.xml`;
  treating them as directories produced `ENOTDIR` and turned every root miss
  into exit 7. Under a shell caller `/apex` genuinely returns `EACCES`, which
  *is* a blind spot and should be counted.
- **Consequences:** root has `dirs=0`; a shell caller has `dirs=1`. The
  practical consequence (every shell miss exits 7; use `-j` for 5/6) is the
  canonical statement in **D8** — this decision only defines what is counted.
- **Rejected:** counting all `opendir()` failures, or ignoring directory
  failures entirely.

## D11 — Strict MUTF-8 continuation validation

- **Decision:** require `(& 0xc0) == 0x80` on every continuation byte and never
  consume the byte after an invalid sequence.
- **Context:** `0xC3 0x00` previously consumed the NUL and broke string-table
  comparisons. Valid DEX strings never contain raw NUL or truncated sequences,
  so this is a Low-severity malformed-input hardening item.
- **Consequences:** sorting stays faithful to UTF-16 code units; NUL still
  terminates.
- **Rejected:** treating any non-lead byte as a continuation for speed.

## D12 — Repository layout and this log

- **Decision:** `src/`, `tests/`, `docs/`, `build/`; generated binaries are
  git-ignored; rationale lives in `docs/decisions.md`, not in the plan.
- **Context:** the plan already tracks status, verification matrices and review
  findings; mixing rationale into it made contradictions easy to miss.
- **Consequences:** a reviewer can check *what* in the internal plan and *why*
  here; §6 line references are explicitly from the pre-move snapshot.
- **Rejected:** a flat directory with build outputs beside sources, or an ADR
  per trivial change.

## D13 — `SIGALRM` with a 100 ms repeat, not fd polling

- **Decision** — Arm a 3 s `SIGALRM` with `SA_RESTART` cleared,
  plus a 100 ms repeating interval. The CLI unblocks `SIGALRM` even if the
  parent blocked it before exec. It checks `timed_out` before each ioctl.
- **Context:** a synchronous `BINDER_WRITE_READ` to a stopped/frozen target can
  block forever. Polling the binder fd *before* the read ioctl could also bound
  that wait, but would not interrupt a call already in flight; it also needs
  extra fd/state handling.
- **Consequences** — Setup failure returns exit 1 before the first lookup.
  Cleanup restores the previous handler and reblocks `SIGALRM` only if it
  was blocked at launch. Restoring the entire mask with `SIG_SETMASK` would
  lose real-time signal bits on 32-bit Android, where `sigset_t` has only
  32 bits. Tests cover the real timer and mocked ioctls. A live blocked
  Binder call remains untested
  (see Known gaps in `docs/verification.md`).
- **Rejected:** relying on polling alone, or on the kernel to time out.

## D14 — `-j` uses linear lookup and replaces the default scan

- **Decision:** any `-j` argument sets `untrusted = 1`, which switches
  `find_string`/`find_type` to linear scans; `-j` replaces the default classpath
  and directory list rather than adding to it.
- **Context:** `-j` files may be hand-edited (unsorted string/type tables),
  while system jars are expected to obey DEX sorted-table rules.
- **Consequences:** correctness on edited files is preserved at the cost of a
  slower lookup for explicitly supplied files; callers wanting a narrow, fast
  scan pass `-j`, callers wanting the normal scan omit it.
- **Rejected:** binary search for `-j` files, or mixing `-j` with defaults.

## D15 — A partial stub never stops the scan

- **Decision:** `R_NO_FIELD` records the first partial stub and continues;
  only `R_FOUND` short-circuits the scan.
- **Context:** the same `$Stub` class can appear in several jars; an earlier
  copy without the constant must not hide a later copy with it.
- **Consequences:** a found constant wins regardless of earlier partials; if
  nothing is found and a skip occurred, exit 7 preserves the partial-stub path
  in its message.
- **Rejected:** stopping at the first class match with no constant.

## D16 — Reverse-endian DEX is unsupported

- **Decision:** `dex_open()` accepts only `0x12345678`, not AOSP G6's
  `REVERSE_ENDIAN_CONSTANT` (`0x78563412`).
- **Context:** no reverse-endian DEX was observed on the tested device; all
  Android DEXes here are little-endian.
- **Consequences:** such a file is rejected as a bad dex. Accepting the tag
  alone would misparse every other 16/32-bit field, so proper support needs
  endian-aware `rd16()`/`rd32()` throughout.
- **Rejected:** accepting the tag without endian-aware readers.
