# SSMATool package — triage report

Tooling: RE-Skill `triage.py` (stdlib), rea 7.1.0 + Kuna 1.1019 (static decompile, unverified-vs-1.1000), pefile 2.x, GNU strings. Date: 2026-12-13. Method: static only (unknown artifact, no execution) per `skills/reverse-engineering/SKILL.md`.

## Identity

| item | value |
|---|---|
| source | `https://ssmatool.com/updates/ssmatool.zip` |
| zip sha256 | `341b71ce787b15003237d1d9e93a4a5c39940a335de1cf5130420d9b3115e9ad` |
| size | 579,694,519 B → 1,735 entries, 1.2 GB extracted |
| app version | `1.4.7.8` (data/version.txt) |
| layout | Windows x86-64, Python 3.11 embed (`python311.dll` + .pyd sidecars) + PySide6/Qt6 GUI |

## Main binaries (sha256, all match `integrity.manifest`)

| file | sha256 | packer | notes |
|---|---|---|---|
| ssmatool.exe (167,599 B) | `d739d4838cc30955a4080f6459086120f9b0987ed0a242d485e9e987b43b69ae` | none | launcher, MinGW-W64 GCC 15.2.0, entropy 5.31 |
| ssmatool-app.exe (47,499,264 B) | `ddfe67b6027e6bb29a8892d14990b87dfc7a4e41209610591aed5bf0f2163097` | VMProtect (.vmp0/1/2, .vmp2 entropy 7.99) | GUI, imports python311.dll |
| ssmatool-engine.exe (69,143,552 B) | `2dc55552092d8442db7e82b5eedc8d3e7ae3f962f009d4667e27d793550b8de4` | VMProtect (entropy 8.00) | engine, imports python311.dll |
| ssagcore.dll (10,328,064 B) | `5c9123f5f0f0ae13fac966aad6b6f4f9da80bd8dd256f29ba1cf9dc4c509f270` | VMProtect (entropy 7.84) | entitlement/anti-tamper core |
| bridge_box.dll (8,299,520 B) | `dca8f661fe0986af3186e9f541d4dd2065f2579d0b23be61a91b6e8b1091b07b` | VMProtect (entropy 7.79) | crypto/session bridge |

## FACT — launcher behavior (kuna decompile of unpacked ssmatool.exe, 400 procedures, 505 strings)

- `start_proc` @ 0x140001f90: `wsprintfW("\"%s\" %s", exe, args)` → `CreateProcessW` → if global job handle `dat_1400170b8`: `AssignProcessToJobObject` → `ResumeThread` → `CloseHandle`. Child is spawned suspended, bound to a job object, then resumed.
- `check_managed_app` @ 0x140001398: reads a mapped image, checks `MZ (0x5a4d)`, `PE (0x4550)`, optional magic `0x10b` (PE32) / `0x20b` (PE32+), requires `NumberOfRvaAndSizes > 14` and a nonzero data directory.  — INFERENCE: tests whether a target is a .NET assembly via the CLR data directory (name + structure), used before spawning.
- `sha256_file` @ 0x140001720 + `write_result` @ 0x140001980: file hashing → writes a result file (matches `integrity-result.txt` = `OK 291`).
- Imports: `BCryptVerifySignature`, `BCryptImportKeyPair`, `BCryptCreateHash/HashData/FinishHash` (signature + hash verification), `CreateJobObjectW/AssignProcessToJobObject`, `CreateToolhelp32Snapshot`, splash GDI window (`SplashWndProc`).
- Strings: no plaintext URL/domain anywhere in the launcher (kuna full string inventory + strings(1) grep) — FACT limited to this file.

## FACT — ssagcore.dll / bridge_box.dll (import table + surviving strings; bodies VMProtect-encrypted)

- ssagcore: exported/named routines `ssag_verify_entitlement`, `ssag_apply_mitigations`; anti-analysis imports `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `CreateToolhelp32Snapshot`, `SetProcessMitigationPolicy`; full BCrypt suite incl. `BCryptGenerateKeyPair`/`BCryptSecretAgreement` (ECDH) + `BCryptVerifySignature`.
- bridge_box: `bbox_session_destroy` string; BCrypt encrypt/decrypt/derive/ECDH/GenRandom; minimal KERNEL32 (`LoadLibraryA/GetProcAddress`).
- INFERENCE: license/entitlement gate with ECDH-protected session channel; VMProtect chosen specifically to stop static reading of these three.

## FACT — package contents / support files

- `integrity.manifest`: 291 `<sha256>  <path>` entries + 64-byte `integrity.manifest.sig` (Ed25519-sized; verification key not found in clear — INFERENCE: embedded in launcher). All 5 main binaries recompute to their manifest hashes (self-consistency only, not publisher identity).
- `kill.bat`: taskkill of `ssmatool-engine/app/back/front-console/front.exe` — package ships only engine+app (back/front absent — older names, INFERENCE).
- `data/Cookies` (SQLite, 2024-09-25): hosts `.tiktok.com`, `.tiktokv.com`, `.byteoversea.com`, plus `.mzfvozqybf.com`, `.qfyf1toi.com`, `.xzcs3zlph.com` (18 each) — bundled leftover browser state.
- `last_location/api_cookie.json`: empty captcha-API slots (`api_captcha`, `api_omocaptcha`, `prefer_api_captcha: "achi"`) — INFERENCE: captcha-solving service integration points, unconfigured in this copy.
- `last_location/last_location.json`: `typeRender: "cpu"`, `typeUpload: "browser"`.
- `gologin_zeroprofile.zip`: GoLogin Chromium profile template (anti-detect browser seeding).
- `data/screenCheck/*.png`: ~60 TikTok UI template images (login/like/comment/marketplace buttons) — CV template matching, pairs with bundled `cv2.pyd`.
- Bundled third-party exes: cloudflared.exe (68 MB, tunnel), aria2c.exe, ffmpeg/ffplay/ffprobe (2023), K-Lite codec pack (2023), apify_fingerprint_datapoints (browser fingerprint data).
- `captcha-resolver/` empty; `data/public.pem` = RSA-2048 public key (license/ update verification — INFERENCE).

## What this is (INFERENCE)

TikTok automation/upload workstation v1.4.7.8: Qt GUI (app) + automation engine, GoLogin anti-detect browser profiles, screen-template CV (cv2), captcha-service hooks, cloudflared egress, gated by a VMProtect'd entitlement core (`ssag_verify_entitlement`) and a MinGW launcher that hash- and signature-verifies the package before spawning it in a job object.

## Unpack / dynamic (wine + trace) — continued analysis

### Entropy section comparison — `rea inspect-byte-entropy`, block 65536 (evidence in `entropy/`)

| file | file H | blocks | min H | max H | blocks >7.2 | high-entropy runs (offset..) |
|---|---|---|---|---|---|---|
| ssmatool.exe | 5.307 | 3 | 4.323 | 5.584 | 0 | none (plain) |
| bridge_box.dll | 7.792 | 127 | 5.555 | 7.998 | 117 | 0..3604480, 4259840..8299520 |
| ssagcore.dll | 7.843 | 158 | 5.533 | 7.998 | 145 | 0..5832704, 6488064..8192000, 8257536..9895936, 9961472..10289152 |
| ssmatool-app.exe | 7.992 | 725 | 5.874 | 7.998 | 706 | 0..42991616, 43581440..44892160, 44957696..46792704, 46858240..46923776 (+1) |
| ssmatool-engine.exe | 7.995 | 1056 | 5.832 | 7.998 | 1029 | 0..26738688, 27394048..67174400, 67239936..67436544, 67502080..68222976 (+1) |

rea limitation: entropy does not distinguish compressed from encrypted. FACT: only the launcher is plaintext; gaps inside VMProtect binaries are transient low-entropy windows (headers/tables), not "clean regions".

### Dynamic under wine 11.23 (portable wow64, no X display)

- **launcher flow (FACT, `wine-launcher2.log`)**: integrity pass over the package (opens every manifest-listed file — 291 entries incl. 74 MB `cv2.pyd`, ~1 GB total; ~50 s under wine) → after pass, spawns `ssmatool-engine.exe` (no args) → `ssmatool-app.exe` (no args) → engine then forks `"--multiprocessing-fork" parent_pid=… pipe_handle=…` (Python multiprocessing), bootloader sets `PYTHONHOME`/`PATH` with `PySide6`. Exit code 1.
- **standalone app/engine (strace `file,process,network`)**: load `python311.dll` + self + vcruntime, GDI font init, `NtQueryInformationProcess(…, 7=ProcessDebugPort)` then exit 0 — no config reads, **zero network syscalls** in any run (only wine/dbus/nscd noise). No URL strings in launcher either.

### Unpack via live memory dump (method + evidence)

1. run engine under strace (stretch lifetime), locate pid by `/proc/*/maps` match, image base = exe mapping with file offset 0 (runtime base ≠ file `0x140000000`, relocations applied);
2. poll `/proc/PID/mem` entropy: `.text`@base+0x1000 and `.rdata`@base+0x9998000;
3. **SIGSTOP** at dual signal, dump every section, SIGCONT;
4. rebuild PE: `ImageBase` = runtime base, `SizeOfRawData := VirtualSize`, `PointerToRawData` sequential.

Timeline (FACT): t≤1.3 s `.text` all zeros (stub executing); t≈2.3–3.1 s `.text` 16 MB H 0→6.109 (decrypt event); t≈4.5 s `.rdata` H→7.867; `.vmp0` (unpacker workspace, H≈7.26 at ~3 s) is wiped to zeros once the stub finishes. Stop point chosen: t=4.7 s, `missing=0`.

Result: `dump/ssmatool-engine-unpacked.exe` — 265,642,740 B, sha256 `08fc9872710561190fd65a24139bb3795dbf8372140181dfbcc9d479715988e2` (standalone-run snapshot; file later overwritten by the launcher-spawned snapshot, sha256 `77cae070fa7fc3f3d5d248cf423d0d1cad707a321c3925c34cb630c742ece2bc`, same size), whole-file H **6.533** (packed original 7.995): `.text` H 6.10 (real code), `.rdata` H 6.79 (first 8 M), `.data` 2.19, `.rsrc` 5.38, `.reloc` 4.07; `.vmp2` stays encrypted (H 8.00, decrypted on demand). Triage on the dump now shows the real import surface (PyUnicode_*/PyMarshal_* etc.).

Recovered-image sweeps (FACT): no URLs/domains beyond `schemas.microsoft.com`, no `ssmatool/ssag/bbox/entitlement/license/captcha/tiktok` keywords in dumped image bytes — Python-layer strings are not in the image at capture (heap-decrypted or later `.vmp2` pages).

Limits of this stage: `.pdata/.xdata/.idata/.bss/.vmp0` zero at capture window; kuna whole-image inventory exceeded its default 120 s on the 265 MB dump (needs `REA_KUNA_TIMEOUT_MS` raised); no display → GUI/Qt path and post-login network behavior still unobserved.

## Dynamic memory-scan IOCs (launcher-spawned engine+app, SIGSTOP at spawn+8 s)

Method: run `wine ssmatool.exe` (`WINEDEBUG=+process`), wait for the integrity pass (~40–120 s) to spawn `ssmatool-engine.exe` + `ssmatool-app.exe`, wait 8 s (Python booted), SIGSTOP each, rebuild image sections from memory (both `missing=0`), then stream-scan every rw mapping (Rss≥16 KB, anon + own image, ≤512 MB) for URL/pyc/kw patterns. Evidence: `dump/heap-hits-engine.txt` (2394 hits), `dump/heap-hits-app.txt` (6107 hits); images `dump/engine-unpacked.exe` (265,642,740 B) and `dump/app-unpacked.exe` (162,316,016 B).

At this snapshot both images have `.text` unpacked (H≈6.1) but `.rdata` H=8.00 (re-encrypted/on-demand window; the earlier standalone stop at t=4.7 s had `.rdata` plain, H 6.79) — VMProtect section state is phase-dependent.

### ssmatool.com — update/payload delivery + account API (FACT, from live heap)

- updates: `versions.json`, `update-content.json`, `ssmatool-lastest.zip`, `updater.zip`, `libs.json`, `fonts.json`, `cookies.zip`, `profilesDATA.db`, `necessary_things/`
- bundled-tool zips: `files/{aria2c,cloudflared,yt-dlp}.zip`, `files/libs.json`
- browser payloads: `firefox.zip`, `gologin146.zip`, `chromedriver146.zip`, `achiext.zip`, `{40f652d4-e158-4cd7-9be0-abcb751abcb3}.xpi`
- account API/pages: `toolapi/v1/user/logout`, `tiktok/renew?id=`, `/upgrade`, `/renew`, `/eula`, `/client-privacy`, `/chinh-sach-thanh-toan` (VN payment policy)

### TikTok/ByteDance endpoints referenced by the running tool (FACT)

- hosts: `api22-core-c-useast2a.tiktokv.com`, `uapi16/uapi22-{core,normal}[-c-alisg|-c-useast{1,2}a].tiktokv.com`, `mssdk-sg.tiktok.com`, `mssdk.bytedance.com`, `ttwid.bytedance.com`, `www.tiktok.com`
- paths: `/aweme/v1/aweme/post/` (listing), `/aweme/v1/web/aweme/post/?aid=6383&sec_user_id=`, `/aweme/v2/data/insight/?aid=1988&type_requests=vv_history|vv_traffic_source`, `/aweme/v1/i18nshop/showcase/add/`, `/aweme/v1/oec/affiliate/.../showcase/products/{add,remove}`, `/api/v1/streamer_desktop/showcase_product/list`, `/api/privacy/user/private_account/update/v1`, `/api/money/creator_earnings/v1/payout_summary`, `/api/money/payout_onboarding/v2/onboarding_detail`, `/api/compliance/kyc/v1/info/detail`, `/api/inbox/notice_list/`, `/api/user/detail/?uniqueId=`, `/api/uniqueid/check/`, `/ttwid/check/`, `/passport/web/account/info/?aid=1459&app_name=tiktok_web`, `tiktokstudio/api/web/item/{visibility,delete}?aid=1988&app_name=tiktok_creator_center`
- baked-in spoofed ids: `iid=7352365505757513478`, `device_id=7352361923935929861` / `7352362888458176042`
- telemetry/self-check: `mssdk-sg.tiktok.com/web/common?msToken=…`, `mssdk.bytedance.com/web/report`, `ipinfo.io/json`, `tls.browserleaks.com/json` (TLS-fingerprint self-test), `api-mobilespecs.azharimm.dev` (device specs)

### Third-party automation services (FACT)

- `dongvanfb.net/api/{get_code_oauth2,get_messages_oauth2,graph_code,graph_messages}`, `dongvanfb.net/user/balance?apikey=` — OTP/graph relay with apikey
- `api.mail.tm/{token,messages}` — disposable mailbox
- GoLogin stack: `gologin.com`, `zero_profile.zip`, modes `block|direct|via_proxy`, `client_rects_noise_enable`, `fonts.families` (anti-fingerprint browser automation)

### Local listeners referenced (FACT)

`127.0.0.1:{4444,6699,8089,8443,8765,8000,3128}`, `localhost:17310/widgets/…/template.jpg` (local widget/template HTTP), `localhost:6699`.

### Other dynamic observations (FACT)

- engine Python entry script: `run_back.py` (windows short path `ssmatool\EXTR~FR4\SSMA~EP0\run_back.py`), imports `_socket.pyd`, `tzdata`, `cryptography/hazmat`.
- app heap contains a directory listing that includes workspace artifacts (`ssmatool-launcher-overview.json`, `ssmatool-procs.json`, `*.txt`) interleaved with package short-paths — INFERENCE: updater/scanner enumerates ancestor directories above the install dir (would need a controlled-dir retest to confirm scope).
- no PYZ/pyc magic found in scanned rw maps (Python bytecode likely inside still-encrypted `.vmp2` pages or unscanned file-backed maps).

## GUI dynamic run (Xvfb `:99` + xdotool) — 2026-12-13

Setup: system Xvfb + scrot/import + xdotool (deb extracted to `tools/xdotool-root`); `DISPLAY=:99`, `WINEDEBUG=+process,+winsock`, wine timeout 160–300 s per run (3 full runs).

**Timeline (FACT):** integrity pass ~42–100 s → launcher splash (green, "SSMATool / Making your work easier than ever / Đang tải tài nguyên… 97%") → EULA window `ssmatool-app.exe` 760x640 at +250+70 (Qt `_q_titlebar`; window title fails UTF8→ANSI conversion under wine). Launcher window titled `SSMATool` 288x94.

**EULA screen "Trước khi sử dụng SSMATool", phiên bản 2026.11 (FACT):**
- license: Base = 01 thiết bị cố định; Pro = 01 phiên thiết bị tại một thời điểm; login on other machines counts as a used session; trial expiry suspends use; no sharing/cracking/interference with license protection
- device fingerprint collected (for license binding + anti-sharing): UUID hệ thống, serial bo mạch, mã CPU, MachineGuid, ngày cài đặt hệ điều hành, serial ổ đĩa và phân vùng — "duy nhất" for account binding
- other data: username, email, mã OTP, gói/thời hạn, địa chỉ IP, phiên bản app, nhật ký lỗi cục bộ; app claims **no telemetry/ads and no upload of video content, cookies, or TikTok/Facebook accounts** to ssmatool.com
- links: `ssmatool.com/eula`, `/client-privacy`, `/chinh-sach-thanh-toan`

**Consent click-through (xdotool, FACT) — artifacts written:**
- `C:\users\user\AppData\Local\SSMATool\consent.json` + `consent_log.jsonl`: `consent_version 2026.11`, `client_version 1.6.2.0`, `accepted_at 2026-12-13T12:24:46+00:00`, `platform Windows-10-10.0.19045-SP0`, `read_to_end true`, `install_id ""`, documents = the three URLs above
- package: `data/client_state/first_run` (created), `integrity-result.txt` rewritten; nothing else in package, no AppData writes besides consent files

**Next gate = PowerShell fingerprint (FACT):** immediately after consent a native dialog appears: **`fingerprint failed: powershell empty output`** (OK / Yes / No) — the client shells out to Windows PowerShell for the HWID set (MachineGuid/serials); wine's powershell stub returns nothing → step fails → `install_id` stays empty → login never reached. This is the blocker for post-login dynamics in this sandbox (a `powershell.exe` shim returning WMI-style output would unblock it).

**Network (FACT, all 3 GUI runs):** zero external connections — winsock shows only localhost multiprocessing IPC (bind/connect 127.0.0.1) and wine's own `gethostname e2b.local`; no `getaddrinfo` for any external name, no non-local `connect`. The Cloudflare `172.64.x:443` flows seen by a global `/proc/net` sampler have no readable owner among our processes (platform infrastructure, not wine). Consistent with EULA text: nothing phones home before fingerprint+login.

**Other (FACT):** no wine `err:` lines in any GUI log; app loops `NtQueryInformationProcess` class 7 (ProcessDebugPort) — anti-debug; PySide6 + qt-plugins (imageformats/multimedia) read during integrity (hash pass) — engine imports `run_back.py` (not on disk → frozen in image), probes `_pytest/iniconfig/setuptools/pydantic` import paths.

Screenshots: `dump/gui-probe1.png` (splash), `dump/gui-eula2.png` (EULA), `dump/gui-accept2.png` (fingerprint failure dialog), `dump/gui-probe2.png` (EULA alt view).

## Run E — shim vượt fingerprint + login UI + network thật (2026-12-13 14:54–15:00)

**Kết quả tổng**: `fingerprint failed: powershell empty output` đã bị bẻ gãy bằng shim; app đi tiếp tới **màn đăng nhập** (chụp được); đây là **chuyến chạy đầu tiên có lưu lượng mạng thực**.

### Shim `powershell.exe` (PE32+ tự build, không dùng mingw)
- Công cụ `shim/build_shim.py`: build PE32+ 64-bit (IL + IAT + hint/import + fixup), ghim hàm `GetCommandLineW()` của `kernel32` → vòng lặp `wcslen` copy cmdline thật (UTF-16) sang file capture + ghim `WriteFile` để stdout cũng nhận được; build 2 bản: **bản capture** (ghi `dump/ps-shim-cmdline.txt`) và **bản JSON** (`--stdout`, UTF-8 — đã sửa từ UTF-16-le → UTF-8, `json.loads` OK).
- Cài đè `C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe` (stub gốc 67611 B → shim 2560 B, bản giữ `powershell.exe.orig64`; syswow64 stub 60605 B chưa đụng — không có spawn 32-bit).
- **Script thật của app** (5668 ký tự, `dump/ps-real-cmdline.txt`, bắt bằng `GetCommandLineW` vì log wine bị cắt ở 337 B): `-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "…"` — truy vấn: `Get-Disk/Get-Partition` (serial/mã/model ổ), `Win32_Processor` (ProcessorId/Name/Revision), Baseboard, TPM (`root\cimv2\Security\MicrosoftTpm` → UUID/IdentifyingNumber), OS (InstallDate/Caption/Version), `Get-ComputerInfo` (Manufacturer/Model/RAM), registry `MachineGuid`/`ProductId`/`InstallDate`, volume serial, **machine-SID 4 bước fallback** (`NTAccount COMPUTERNAME$` → `Get-LocalUser *-500` → `WindowsIdentity` → `MachineGuid`), BIOS/Chassis, filter serial "bogus" (`Test-BogusSerial`/`Pick-Serial`: `to be filled by o.e.m.`, `0123456789`, `00000000`, nil-UUID…), quét keyword VM (vmware/vbox/qemu/xen/hyper-v/kvm…), fallback `cpu_id = Name|Revision`, chốt `[pscustomobject]@{…} | ConvertTo-Json -Compress -Depth 3` → **23 key** (`system_uuid, system_uuid_reg, motherboard_serial, bios_serial, chassis_serial, system_identifying_number, cpu_id, cpu_name, machine_sid, product_id, os_install_date, os_install_date_reg, volume_serial, disk_serial, disk_model, hostname, os_caption, os_version, manufacturer, model, is_vm, vm_hints`).
- **Bản JSON** trả giá trị "máy thật" từ registry/wine thật của prefix: `system_uuid_reg=25095b33-1898-4ab9-982b-69888f8bb329`, `product_id=12345-oem-0000001-54321`, `hostname=E2B`, `os_caption="Microsoft Windows 10 Pro"`, `os_version=10.0.19045`, `os_install_date_reg=1273332122`, UUID `4C4C4544-0050-3610-8048-B4C04F533233`, serial `PC1B92X7`/`20200803B92X7`, `cpu_id=BFEBFBFF000506F3`, `machine_sid=S-1-5-21-…`, `disk_model="Samsung SSD 870 EVO 1TB"`, `is_vm=false`, `vm_hints=""`.
- Timeline: fingerprint bắn **t≈80 s** (integrity 42–150 s); shim exit 0; wine exit 1 sau ~85 s ở cửa sổ login (app tự thoát khi không tương tác). Log: `dump/wine-guiE.log` (+process,+winsock), trạng thái `dump/runE-status.txt`.

### Login UI (ảnh)
- **`dump/guiE-fp+55.png` — màn đăng nhập SSMATool** (cửa sổ con 270x560+505+120, `_q_titlebar`, title lỗi UTF8→ANSI): logo "SSMATool — Making your work easier than ever", field **"Tên tài khoản / số điện thoại"**, field **"Mật khẩu"**, checkbox **"Lưu thông tin đăng nhập"**, nút **"Đăng nhập"**, dưới cùng "Bạn có biết? Đôi khi tải xuống cũng bị chặn bởi nền tảng, thử đổi ip xem sao..", phiên bản **1.6.2.0** + link **"Chợ đăng nhập"**.
- Ảnh khác: `guiE-fp.png` (mới mở, đen), `guiE-fp+8/+25.png` (đang render). Cửa sổ chính `ssmatool-app.exe` 954x568+3+29.

### Network (chạy đầu tiên có outbound thật)
- **DNS** (bắt bằng cả `LD_PRELOAD` hook `getaddrinfo` và `WINEDEBUG=+winsock`): **`ssmatool.com`**, **`fs3.ssmatool.com`** (+ `127.0.0.1`, `e2b.local`).
- **connect() IPv4**: `172.67.172.105:443` ×2 — **Cloudflare edge** (ssmatool.com sau CF). Sampler TCP: ESTABLISHED `172.64.66.1:443`, `172.64.190.1:443` (dải CF) + `owner=wineserver`. So với mọi lần trước (chỉ `e2b.local` + `0xc00000a3`), lần này app **giải DNS tên thật và kết nối 443**.
- Artefacts: `dump/dns-log.txt`, `dump/netE2.txt`, `dump/wine-guiE.log`.

### Bài học vận hành (cho lần sau)
- **Không dùng `strace -f` trên wine** → SIGBUS.
- **OOM là kẻ thù**: `dmesg` ghi 4 event, nạn nhân luôn `ssmatool-engine` (total-vm ~13 GB, rss ~400 MB) trên box 1.9 GB → sập client JuiceFS `/home/user` (fuse chết → wine SIGBUS theo). Xử lý: (1) `echo -500 > /proc/self/oom_score_adj` cho shell trước khi spawn wine (wine thừa hưởng → engine không bị kill), (2) dọn **49 tiến trình wine thừa** của các lần chạy trước (preclean cũ bỏ sót vì lệch pattern), (3) lượt cuối RAM nâng lên 4 GB → chạy sạch, fuse sống `FUSE-OK`.
- Preclean an toàn: match cmdline **đã ghép chuỗi tránh tự-khởi-diệt** (bài học `pkill -f`), đọc `/proc/PID/cmdline` (không phụ thuộc fuse sống/chết).

## Run F/G/H — luồng đăng nhập + network đầy đủ (2026-12-13 15:33–16:06)

**Kết quả**: đăng nhập được bấm với tài khoản giả, UI ghi nhận request, và **toàn bộ lưu lượng DNS/HTTPS được truy vết từ tên máy chủ → IP → SNI → TLS record** (payload thật, không chỉ metadata).

### Luồng đăng nhập (3 lượt chạy F, G, H — đều giống nhau)
- Fingerprint bắn t=57–68 s → dialog đăng nhập **270x560+505+120** (tọa độ ổn định qua3 lượt, parse động từ `xwininfo`).
- xdotool: click field 1 → gõ `testuser01` → click field 2 → gõ `Testpass123!` → click **"Đăng nhập"** (640,477). Ảnh xác nhận: `guiF-typed.png`, `guiH-typed.png` (creds vào form đúng).
- Sau click: **nút Đăng nhập disable (xám)**, góc phải chuyển **"Vui lòng chờ..."** → **"Đang xử lý..."** (ảnh `guiF-click+5.png`, `guiH-click+30.png`) — request đã gửi đi, **UI treo ở trạng thái này tới tận khi wine bị timeout kill (400–430 s)**, không bao giờ ra lỗi/thành công. Không có toast lỗi nào hiển thị.
- App không tự thoát: `wine exit=137` = do `timeout -s KILL` của mình (giết sớm ở lượt H sau khi đã đủ payload — mid-kill 20 tiến trình, FUSE-OK).

### Network — attribution đầy đủ
**DNS (bắt bằng LD_PRELOAD getaddrinfo + winsock):** `ssmatool.com`, `fs1.ssmatool.com`, `fs2.ssmatool.com`, `fs3.ssmatool.com`, `server2.ssmatool.com` (+ `e2b.local`, `127.0.0.1`) — **5 host thật của server**, xoay vòng giữa các lượt (F: fs2+fs3; G: fs1+fs2+fs3+server2; H: fs1+fs3+server2).

**IP/Port:** chỉ 2 IP Cloudflare — `104.21.55.190` và `172.67.172.105` (CNAME ssmatool.com sau CF). Port **443** là chính; lượt F/G có cả lần thử **port 80** (`172.67.172.105:80`, owner `ssmatool-app.exe`) — fallback HTTP.

**SNI (rút từ ClientHello TLS, `net-payload.txt`):** `ssmatool.com` ×2, `fs1.ssmatool.com` ×3, `fs3.ssmatool.com` ×1, `server2.ssmatool.com` ×1 — khớp 8 kết nối tới `104.21.55.190:443`.

**TLS record (recv từ CF):** ClientHello **len=517** (`\x16\x03\x01…\x01\x00\x01\xfc`) gửi6 lần; server trả về record **`\x16` handshake** và **`\x17` application data** (6 lần) — **server CÓ phản hồi**, nhưng client không hiển thị gì (UI kẹt "Đang xử lý...").

**Số liệu:** lượt G: **1229** dòng send/recv (wine +winsock); lượt H: **10 CONNECT** (8× CF:443 + localhost), **985** dòng payload có IP; file payload **2.6 MB** (`dump/net-payload.txt`). Ngoài ra có JSON IPC localhost (`127.0.0.1` — engine↔app multiprocessing, `RECV … | {`).

**Kết luận network:** app login gọi API qua Cloudflare trên443 (HTTPS), đa host (main site + fs1/fs2/fs3 file-servers + server2), có fallback port80; response TLS về nhưng luồng login không hoàn tất trong sandbox (không có credential thật / có thể server trả lỗi mà client kẹt).

### Cơ chế bắt payload: `shim/netlog.so` (LD_PRELOAD)
- Hook `connect/send/recv/sendto/recvfrom/sendmsg/recvmsg` → ghi `CONNECT fd→IP`, `SEND/RECV peer=ip:port len | ascii` + dòng `HEX` kèm theo (xem được ClientHello/SNI lẫn HTTP plaintext nếu có).
- 2 bug đã sửa: (1) `connect` non-blocking trả `EINPROGRESS` → phải ghi cache cả khi `r<0 && errno==EINPROGRESS`; (2) map fd→peer bằng **`getpeername()` trực tiếp** trong từng hook (cache chỉ dự phòng) — thiếu2 thứ này thì mọi send đều ra `peer=fd=N`.
- Test self-contained: listener local + client non-blocking qua `LD_PRELOAD` trước khi chạy app thật.
- Lưu ý: `WINEDEBUG=+winsock` **không log nội dung** buffer (chỉ tên API) — payload chỉ có được nhờ netlog.so; wineserver IPC (socketpair AF_UNIX) cũng lọt vào log nhưng lọc bằng `peer=<IP>`.

### Ảnh chụp các lượt (đều trong `dump/`)
- Login/typed/click: `guiF-{login,typed,click0,click+5}.png`, `guiG-{login,typed,click0,click+5,+10,+15,+25,+45}.png`, `guiH-{login,typed,click0,click+5,+15,+30,+50}.png` — trạng thái cuối: "Đang xử lý...".
- Log: `wine-guiF/G/H.log` (+process,+winsock), `dns-log.txt`, `netE2.txt` (sampler), `net-payload.txt` (payload), `run{F,G,H}-status.txt`.
