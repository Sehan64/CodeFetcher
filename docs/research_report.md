# codefetcher — Binder & DEX Protocol Research Report

> **Historical research snapshot (December 2026).** Source-reasoned claims here
> are background only; observed facts have been superseded by
> `docs/verification.md` (device matrix, counters, avc evidence) and
> `docs/internal/plan.md` §4. Do not rely on the "unverified" rows without
> re-checking a real artifact.

**Scope:** Verification of wire-level Binder, `servicemanager`, and DEX/APK
packaging behavior from Android ≤ 9 (API ≤ 28) through Android 16/17 (`main`),
with specific attention to `codefetcher`'s standalone client and Game Turbo /
OEM ROM targets.

**Date:** December 2026

---

## Executive Summary

1. **All previously unverified protocol assumptions (`U` rows in the earlier plan §6) are
   confirmed by AOSP source.**
   - Legacy `servicemanager` (API ≤ 29) writes returned binder handles at offset
     `0` without an AIDL `Status` prefix. A **not-found** reply is not empty: it
     is a 4-byte zero written by `bio_put_uint32(reply, 0)` after
     `if (!handle) break;`. Bad requests use `TF_STATUS_CODE`.
   - `BINDER_TYPE_HANDLE` is `B_PACK_CHARS('s','h','*',B_TYPE_LARGE)` =
     `0x73682a85`, so the first word of a legacy *found* reply is always
     non-zero. This is why the original `exception == 0 && off >= 4` parser
     could not resolve any service on API ≤ 29, while "not found" already
     produced `ENOENT` correctly.
   - Modern AIDL `ServiceManager` (API 30+) uses the 3-word interface token
     ending in `'SYST'`, keeps `getService` at code `1`, returns `Status::ok()`
     with `offsets_size == 0` when not found, and rejects malformed tokens via
     `TF_STATUS_CODE` (`BAD_TYPE`).
   - `INTERFACE_TRANSACTION` (`0x5f4e5446` / `'_NTF'`) writes a bare `string16`
     with no `Status` prefix across libbinder's C++, Java, NDK and Rust
     backends. The legacy C servicemanager does **not** implement it, but
     `codefetcher` sends `_NTF` to the *service* handle, not to servicemanager.
2. **The kernel pads zero-byte replies.** `binder_alloc.c::sanitized_size()`
   applies `total = max(total, sizeof(void *))` so a 0-byte reply still gets a
   non-null buffer; libbinder's `freeBuffer()` asserts `data != NULL`. The
   `buffer == 0` guards in `codefetcher` are defensive for host mocks only.
3. **SELinux `find` denials are indistinguishable from "not found".** Both
   implementations return `nullptr`/`ENOENT`, never `EX_SECURITY`/`EACCES`.
4. **OEM ROM packaging—not Binder wire drift—is the primary compatibility
   risk.** Dexpreopt-stripped JARs with zero `classes*.dex` entries, APK-hosted
   priv-app services, and experimental DEX `041` containers require explicit
   handling and diagnostics.

---

## 1. Interface Token Evolution (`Parcel.cpp`)

| Android Release | API Level | Header Layout (words before `string16`) | Evidence |
|---|---|---|---|
| Android ≤ 9 | ≤ 28 | **1 word:** `[strict_policy]` | Pre-WorkSource `Parcel.cpp` / `service_manager.c` |
| Android 10 | 29 | **2 words:** `[strict_policy, workSource]` | `Binder.setCallingWorkSourceUid` added in API 29; `service_manager.c` ignores a workSource word; `Parcel.cpp` reverted `'SYST'` in commit `d17bbae2` |
| Android 11–16/17 | 30+ | **3 words:** `[strict_policy, workSource, kHeader]` | Re-landed in `8d4c2137` with the AIDL `ServiceManager` migration (`766c08dccf41`); `Parcel.cpp` (`main`) sets `kHeader = B_PACK_CHARS('S','Y','S','T')` = `0x53595354` |

Other `kHeader` variants: `'VNDR'` (`__ANDROID_VNDK__`), `'RECO'`
(`__ANDROID_RECOVERY__`), `'UNKN'` (host/RPC).

Probing 3 → 2 → 1 with `'SYST'` covers all releases. The probe must continue
only on `EPROTO` (a rejected layout); `ENOENT`, `EPIPE`, `ETIMEDOUT`, `EACCES`
and `EIO` are final.

---

## 2. `servicemanager` Wire Protocol & `getService`

### 2.1 Transaction Codes (`IServiceManager.aidl`)

| Method | Android 11–15 | Android 16+ (`main`) | Notes |
|---|---|---|---|
| `getService` | `1` | **`1`** | Unchanged; Android 16 inserted new methods *after* it |
| `getService2` | — | `2` | `ServiceWithMetadata` / `IAccessor` support |
| `checkService` | `2` | `3` | Shifted by `getService2` |
| `checkService2` | — | `4` | Shifted |

`codefetcher` uses only `getService` (1) and `INTERFACE_TRANSACTION` (`'_NTF'`),
both invariant through Android 16/17.

### 2.2 Reply Wire Formats

| Outcome | Legacy (`API ≤ 29`) | AIDL (`API 30+`) |
|---|---|---|
| **Found** | `flags = 0`, `offsets[0] = 0`, `flat_binder_object` at byte 0 (`bio_put_ref`) | `flags = 0`, `data[0..3] = 0` (`Status::ok()`), `offsets[0] = 4`, object at byte 4 |
| **Not found** | `flags = 0`, `data_size = 4`, `data[0..3] = 0` (`bio_put_uint32(reply, 0)`), `offsets_size = 0` | `flags = 0`, `data[0..3] = 0`, `offsets_size = 0` |
| **SELinux `find` denied** | Same as not-found | Same as not-found |
| **Bad token** | `flags = TF_STATUS_CODE`, `data = int32(-1)`, `offsets_size = 0` | `flags = TF_STATUS_CODE`, `data = BAD_TYPE`, `offsets_size = 0` |
| **AIDL exception** | N/A | `flags = 0`, `data[0..3] != 0`, `offsets_size = 0` |

### 2.3 Why null-binder replies have `offsets_size == 0`
`Parcel::flattenBinder(nullptr)` creates a `flat_binder_object` with
`binder = 0`; `Parcel::writeObject()` records an offset only when
`nullMetaData || val.binder != 0`. Hence a missing service yields
`Status::ok()` + `offsets_size == 0`.

### 2.4 Android 15/16 `getService()` notes
`getService()` calls `tryGetBinder(name, true)`, not `tryGetService()`: the
5-second wait is client-side in `ServiceManagerShim`; `startIfNotFound = true`
can wake lazy services via `ctl.interface_start`; `IAccessor`-backed HALs are
reachable only through `getService2`/`checkService2`, which is acceptable for a
kernel-binder-only tool.

---

## 3. `INTERFACE_TRANSACTION` Across Backends

| Backend | Source | Reply | Missing descriptor |
|---|---|---|---|
| C++ (`libbinder`) | `BBinder::onTransact()` | bare `string16` | `len == 0` |
| Java (`framework`) | `Binder.onTransact()` / AIDL `$Stub` | bare `string16` | `len == -1` |
| NDK | `ABBinder::onTransact()` → `BBinder` | bare `string16` | same as C++ |
| Rust | `native.rs` → `ABBinder` → `BBinder` | bare `string16` | same as C++ |

`fetch_descriptor()` rejects `TF_STATUS_CODE`, `len <= 0` and non-ASCII code
units with `EPROTO`. Note: the legacy C `servicemanager` switch handles only
GET_SERVICE, CHECK_SERVICE, ADD_SERVICE and LIST_SERVICES — no `_NTF`. This is
not a problem: the transaction is sent to the resolved service handle, which
is libbinder-based and answers it generically.

---

## 4. Kernel Binder Driver, ABIs and Freezing

### 4.1 Protocol selection
`CONFIG_ANDROID_BINDER_IPC_32BIT` has `depends on !64BIT` and was removed in
4.18. Protocol 7 therefore exists only on old 32-bit kernels; 32-bit userspace
on a 64-bit kernel speaks protocol 8. `binder.h` maps the choice to
`BINDER_CURRENT_PROTOCOL_VERSION` 7 or 8.

### 4.2 Device nodes and mmap
AOSP mounts binderfs at `/dev/binderfs` and symlinks `/dev/binder`. The tool
falls back to `/dev/binderfs/binder` only on `ENOENT`, preserving the first
error. `binder_alloc_mmap_handler()` allows up to 4 MiB; the tool maps 1 MiB,
an exact multiple of both 4 KiB and 16 KiB pages. `binder_transaction_data`
describes `offsets_size` as a byte count; the driver rejects sizes not aligned
to `sizeof(binder_size_t)` (`IS_ALIGNED` check → `BR_FAILED_REPLY`/`-EINVAL`),
so a partial size is a corrupt reply, not a null binder.

### 4.3 Freezing
Cgroup-frozen targets produce `BR_FROZEN_REPLY` → `EIO`. `kill -STOP` is not
tracked by the freezer; a synchronous `BINDER_WRITE_READ` can block forever
without a client-side `SIGALRM` (`SA_RESTART` cleared) and a non-retrying
`timed_out` guard on `EINTR`. The tool uses a 3 s initial deadline and a
100 ms repeating interval, with `armed = 0` before disarming to avoid a queued
signal killing the process after the exit code is chosen.

---

## 5. DEX Format & OEM ROM Packaging

### 5.1 DEX `041` containers
Per the official DEX format spec:
- `header_size = 0x78` (vs `0x70` for `035`–`040`); version `041` is
  experimental in Android 16.
- `file_size` (`+0x20`) is the distance to the next logical header or EOF.
  AOSP constraints G4/G5 further require it to be at least the `0x78`-byte
  header, stay within the container, be 4-byte aligned, and sum with the other
  logical sizes to `container_size`; a stride `0` or `< 0x78`, or one past EOF,
  is malformed.
- `container_size` at `+0x70`, `header_offset` at `+0x74`.
- All section offsets are relative to the physical container start, so
  `d->b` stays at the container base while headers are read at `base + off`.

**Important:** only `041` headers use `file_size` as a stride. Advancing a
`035`–`040` DEX by that value when the mapped buffer has trailing padding
lands in junk and produces a false `skipped_bad_dex` count. The tool gates the
advance on the `041\0` version bytes and rejects `fsize < 0x78` or
`fsize > n - off`.

### 5.2 Stripped framework JARs
Many OEM ROMs ship valid ZIPs with zero `classes*.dex` entries, bytecode
living in `.vdex`. Without a `jars_without_dex` counter these are misreported
as "native AIDL service". Exit 7 now covers "no searchable DEX bytecode".

### 5.3 DEX bounds
`uleb128` is 1–5 bytes encoding a 32-bit value, so `field_idx_diff` can be
`0xffffffff` and wrap an unguarded accumulator. `encoded_array` elements take
at least 1 byte; `annotation_element` takes at least 2 (`name_idx` +
`encoded_value`). `field_id_item` is 8 bytes with `name_idx` at `+4`.
AOSP `class_def_item` defines `class_data_off` and `static_values_off` as
offsets from the file start, or `0` when absent; a non-zero offset must point
into the data section, so an offset `>= file_size` is malformed (`R_BAD`), not
a missing constant.

AOSP constraint G6 permits `endian_tag` to be either `ENDIAN_CONSTANT` or
`REVERSE_ENDIAN_CONSTANT`. `codefetcher` currently accepts only the little-
endian constant; a big-endian-tagged header is rejected. No such DEX was seen
on the tested ROM, and correct support would require endian-aware field
readers rather than just accepting the tag.

### 5.4 ZIP directory consistency
PKWARE APPNOTE defines each Central Directory record as a fixed 46-byte header
plus variable name/extra/comment fields, and EOCD `cd_size` as the size of the
*entire* central directory. Therefore an EOCD with `entries > 0` and
`cd_size == 0` is inconsistent and must be skipped during backward EOCD search;
a CD record whose 46+variable-byte extent runs past `cd_off + cd_size` is
malformed even when it still fits inside the file.

---

## 6. Real-device observations (Android 16, SDK 36, arm64)

KernelSU root, `/dev/binder -> /dev/binderfs/binder`:

- The 3-word `'SYST'` header was accepted on the first probe.
- `fetch_descriptor()` returned `android.os.IPowerManager` for `power` and
  `android.ui.ISurfaceComposer` for `SurfaceFlinger`.
- `power acquireWakeLock` → `1`; `activity startActivity` → `14`, both from
  `/system/framework/framework.jar`.
- Unknown service → `ENOENT`/exit 3; native service → exit 5; missing method →
  exit 6; directory `-j` → exit 7.
- Verbose counters: `files=6 dex=8 jars_without_dex=0`, all skip counters 0.
- No DEX `041` container was observed on this ROM; `framework.jar` was a
  standard multi-DEX ZIP with 8 logical DEX entries, all **stored** (method 0),
  so `skipped(deflate=0)` and `inflate_dex()` was not exercised on device.
  A method-8 raw-deflate fixture now covers that path in `make test`; a
  device JAR with deflated DEX entries (or a `-static` link) is still needed
  to validate `dlopen("libz.so")` at runtime.

---

## 7. Actionable summary → implementation status

| Area | Research action | Status |
|---|---|---|
| Reply parsing | Parse `offsets[0]`, accept offset 0 and ≥ 4, `EPROTO` on bad tokens, preserve `BC_ACQUIRE` errno | Done |
| Boot codes | Hardcode `getService = 1`, `'_NTF'`; delete DEX resolution | Done |
| Timeouts | Non-restarting `SIGALRM` + `timed_out` guard | Done (host-simulated; device `kill -STOP` test open) |
| DEX/ZIP | `041` iteration, `R_NO_FIELD` continuation, 32-bit/`st_size`/`strdup`/`idx` guards, skip counters | Done |
| Test expectations | Do not expect `EACCES` on SELinux `find` denial | Confirmed on source; device denial path not reproduced |

Sources: AOSP `frameworks/native` (`Parcel.cpp`, `IPCThreadState.cpp`,
`Binder.cpp`, `service_manager.c`, `ServiceManager.cpp`, `IServiceManager.aidl`),
`frameworks/base` (`Binder.java`), kernel `drivers/android/binder.c`,
`binder_alloc.c`, `Kconfig`, and source.android.com DEX format documentation.
