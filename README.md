# PokeAlliance — Anti-Cheat / Anti-Analysis Audit

Analysed build: `PokeAlliance_gl.exe`, 2026-11-25 (x86-64 PE, 111,984,640 bytes, base `0x7ff66d7a0000`, MSVC C++, Themida-packed). All addresses are RVAs into that image. Last updated 2026-11-30.

PokeAlliance is a PokéTibia — an OTCv8-based Pokémon MMO with a large botting scene. It does not stop you from debugging, hooking or tampering in any readable code. What exists instead is reporting: on request the client enumerates running processes, loaded modules and window titles, and at login it uploads a hardware fingerprint. Every punitive decision is made server-side. Two things are local — a scanner that reports the processes holding a handle to the client, including their command lines, and a hypervisor check that nothing calls.

One methodological caveat applies to every absence claim below. The client resolves imports by hash: `GetProcAddress`, `LoadLibraryA` and `VirtualProtect` are not strings anywhere in the image, yet are certainly used. A missing name therefore proves little, and each absence here is stated as *not found*, never as *does not exist*. The only `GetProcAddress` hits in the file are substrings of `glGetProcAddressREGAL` in the REGAL GL extension table. §7 lists the regions where no search can reach at all.

## 1. Verdict

| Technique | How it was searched | Result |
| --- | --- | --- |
| `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `OutputDebugStringA/W` | ASCII + UTF-16 over `.rdata`, `.data`, `.S,s` | Not found. Weak on its own — hash-resolved — but consistent with the absence of any debugger branch |
| `NtSetInformationThread` (ThreadHideFromDebugger) | ASCII + UTF-16 | Not found |
| PEB `BeingDebugged` / `NtGlobalFlag` | `gs:[0x60]` patterns for every register form (`65 48 8B 04/0C/14/1C/24/2C/34/3C 25 60 00 00 00`) over `.text` | Zero matches |
| Timing traps (QPC / RDTSC deltas) | Every `0F 31` in `.text`: 25 sites in 15 functions | No delta check tied to a debugger test |
| `INT3` (0xCC) scan / `.text` CRC | Pattern scan + the only hashing path in the client | Not found. The only file hashing is the Authenticode/SHA-256 path applied to other processes (§3) |
| IAT / inline hook detection | String census + module list | Not found. The import table is a decoy — 35 DLLs, one thunk each |
| VM / sandbox detection | Hypervisor brand strings + every `0F A2` (46 sites) | **Present** — `0x8c7800` (§5) |
| Kernel driver / watchdog | `.sys`, `\Device\`, `NtLoadDriver`, `SeLoadDriverPrivilege` | Not found |
| `ReadProcessMemory`, `WriteProcessMemory`, `CreateRemoteThread`, `SetWindowsHookEx`, `GetAsyncKeyState`, `Thread32First` | ASCII + UTF-16 | Not found as names. No readable path reads or writes another process's memory either |
| `NtQuerySystemInformation`, `NtQueryInformationProcess` | ASCII + UTF-16 | **Present as strings** — `0x208dfe0` and `0x209f380` |
| `OpenProcess` | ASCII + UTF-16 | Not a string. Hash-resolved; called by the command-line reader `0x8c87a0` with `0x1000` |
| `CreateToolhelp32Snapshot`, `Module32First`, `Module32Next` | ASCII + UTF-16 | **Present as strings** — `0x1eaaba0`, `0x1eaabc0`, `0x1eaabd0`. The `0x50` collector's first call takes `(2, 0)` and walks a 0x130-byte entry, the toolhelp process-snapshot shape |
| `VirtualProtect`, `VirtualAlloc`, `AddVectoredExceptionHandler` | ASCII + UTF-16 | Not found as names, yet a guard-page handler exists at `0x8c7720` |
| Screenshot capability | `doScreenshot`, `screenshot` | **Present** — RTTI symbols for `GraphicalApplication::doScreenshot(std::string, std::function<void(bool)>)` at `0x2361cd3`, `0x23ee22a` (§7) |
| `QueryPerformanceCounter` | ASCII | Present at `0x4f97d46`, inside `.S,s`, where no reference can be resolved |
| Process enumeration (`0x50`) | Dispatcher decompilation | **Present**, server-triggered — collector `0x8dc3e0` |
| Module enumeration (`0x51`) | Dispatcher decompilation | **Present**, server-triggered — handler `0x7eb290`, collector `0x8dc1a0` |
| Window-title enumeration (`0x52`) | Dispatcher decompilation | **Present**, server-triggered — handler `0x7eb400`, collector `0x8dc770` |
| Process handle-table scan (`0x638`) | Dispatcher decompilation | **Present** — handler `0x808370` (§3) |
| Command-line capture of other processes | `NtQueryInformationProcess` class `0x3C` | **Present** — reader `0x8c87a0` |
| File hashing + Authenticode verification of other processes | `WinVerifyTrust` string at `0x53691a2` | **Present** — inferred from the API, not from a resolvable call site (§3) |
| Memory-tamper tripwire (guard page) | Handler `0x8c7720` | **Present but inert** — the flag it sets is never read (§5) |
| Hardware fingerprint | Collector strings + registry anchors | **Present** — CPU, MachineGuid, OS edition, disk serial; uploaded at login (`0x000A`) and re-requestable mid-session (`0x1F`) (§4) |
| Registry persistence | `Software\PokeAlliance`, `InstallId`, `FirstSeen` | **Present** — install identifier written to the registry (§4) |
| Startup blacklists (process / file / DLL checksum) | `BAD_FILES`, `BAD_PROCESSES`, `BAD_DLLS`, `DLL_CHECKSUM` | Not found; the client reads no local list (§6) |
| Server-driven visual bot check (`0x5EA`) | Dispatcher decompilation | **Present** — handler `0x7d6f30` (§2.2) |
| Bot-protection gate on protected `g_game` calls | `g_game.checkBotProtection` + Lua VM | Not found. A native equivalent was not investigated (§6) |

## 2. Server-controlled inventory — `0x50` / `0x51` / `0x52`

Three opcodes, all reachable from the game-packet dispatcher `0x7c6520` at any point in a session.

| Opcode | Handler | Collector | Payload |
| --- | --- | --- | --- |
| `0x50` | `0x7c6dff` (inline in the dispatcher) | `0x8dc3e0` (244 B) | every process name |
| `0x51` | `0x7eb290` (355 B) | `0x8dc1a0` (563 B) | every loaded DLL, full absolute path |
| `0x52` | `0x7eb400` (358 B) | `0x8dc770` (140 B) | every top-level window title, 2+ chars |

The two out-of-line handlers share the same tail (`0x5568e0`, `0x54ed70`, `0x8bebe0`, `0x8bedc0`), so all three replies go through one serialiser. Its shape:

```c
collector(0, &vec);                                     // fill the vector
OutputMessage msg;
msg.addU16(opcode);                                     // request opcode echoed
msg.addU32((end - begin) >> 5);                         // count, stride 0x20
for (p = begin; p != end; p += 0x20)
    msg.addString(p);                                   // one entry per string
send(msg);
```

The `0x20` stride is confirmed in the collector itself: `0x8dc770` walks its vector in `lVar2 += 0x20` steps. The send is an indirect call through the Control Flow Guard dispatch stub, so the transmit has no direct call edge (§9).

Both collectors that could be read confirm the shape:

- **`0x8dc770`** (windows): clears the vector, calls `EnumWindows` through a VM stub at `0x3b990bc` with callback `0x8dc5e0`, then copies the vector out.
- **`0x8dc3e0`** (processes): calls a stub with `(2, 0)` — the `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` shape — then walks a 0x130-byte entry structure through a second stub, then closes the handle. A failed first iteration runs into the VM thunk at `0x197a220` rather than returning a partial list.

So the toolhelp cluster is on the `0x50` path. The three names survive as plaintext — `CreateToolhelp32Snapshot` at `0x1eaaba0`, `Module32First` at `0x1eaabc0`, `Module32Next` at `0x1eaabd0` — referenced from four wrappers at `0x1633890`, `0x1633b40`, `0x163397d` and `0x1633c0f`; the collector itself reaches them through the hash-resolved stubs. The other enumeration APIs do not appear as strings: `EnumProcessModules`, `EnumWindows` and `GetWindowTextA/W` are reached through `.XE@`.

**The module list has no filtering.** No allow-list, no deny-list, no path normalisation, no dedup, no case folding — whatever the loader reports goes on the wire. Two consequences:

- A whitelist is impossible. Most entries are OS DLLs that vary by Windows build; the rest vary by GPU vendor, driver version (a per-machine DriverStore path), install path and Windows username. Only the few game-directory entries are stable.
- `dbghelp.dll` is present in a clean client — it survives as a string at `0x68b6eb6`, inside `.S,s` — which is consistent with a crash dumper that loads it at startup. `dbgcore.dll` does not appear. Any "debugger DLL present" heuristic that keys on `dbghelp.dll` bans everyone.

So `0x51` cannot be a self-sufficient real-time ban trigger. It is either a substring blacklist (`frida`, `cheat`, `inject`, …) or a store-for-review forensic reporter.

Visibility is the part a defender can use:

| Invisible to `0x51` | Visible the moment it fires |
| --- | --- |
| manually-mapped images that unlink from `InLoadOrderLinks` | `frida-agent.dll` — Frida injects via remote `LoadLibrary`, so it lands in the loader list |
| anything living in another process | anything loaded via `LoadLibrary` / `LdrLoadDll` |
| kernel-mode components | hook libraries installed via `SetWindowsHookEx` |
| a tool that closes its handle before the scan runs | overlays that inject (RTSS, Discord, Steam, MSI Afterburner) |

### 2.1 Dispatcher

`0x7c6520` is 8,780 bytes, reads the opcode as a `u16` and dispatches through four nested levels, tested at `0x7c66ad`, `0x7c66bd`, `0x7c6fbb` and `0x7c7c31`: an inline case for `0x50` at `0x7c6dff`, a byte map at `0x7c826c` into the dword table `0x7c8208` for `0x0A–0x4B`, the dword table `0x7c82b0` for `0x51–0x11D` (205 entries), and the dword table `0x7c85e4` for `0x5DD–0x63E` (98 entries).

`0x404` and `0x405` are special-cased before the third level (`0x7d64e0`, `0x7d6690`); `0x5DC` has an inline case at `0x7c7bce`. Every case ends by writing the opcode back and jumping to the loop head `0x7c6579`; the default at `0x7c81c2` logs. Of the 98 custom slots, 17 fall to the default, one (`0x601`) returns straight to the loop head, and five point at addresses that are not code — `0x907c79`, `0x90902a`, `0x909090` and `0x7c7d90` twice. `0x909090` is three `NOP`s, i.e. an unused slot the packer filled.

Custom opcodes worth naming: `0x5EA` is the visual bot check below, `0x638` is the handle scanner (§3), `0x639` is a pinned-text UI display (`0x806ee0`).

### 2.2 Visual bot check — `0x5EA`

Case `0x7c7c4f` calls `0x7d6f30` (1,059 bytes), a `ProtocolGame` member that reads two u16 coordinates plus flag bytes, then loops a count byte of effect IDs. Each ID resolves through the thing-type table (category 2 = Effect) and spawns an object at that position with three `rand()%256`-scaled float offsets and highlight fields set. Invalid IDs log `"invalid effect id %d"` (string at `0x2087880`).

Its neighbour `0x7d6830` (1,777 bytes) references the same string but is reached from a standard-range case at `0x7c7203`, so it is a different parser of the same family; the opcode table is the only reliable way to tell them apart.

This is a server-driven captcha decoy: a client that does not implement the opcode never reacts, and the absence of a reaction is itself the signal.

### 2.3 Observation — no trigger seen

None of the three reporters has been observed firing.

- ~3.5 minutes of logged-in play on this build: zero `0x50`/`0x51`/`0x52` requests, zero `0x5EA` challenges.
- A passive Frida tracer hooked all three senders and histogrammed every inbound opcode: roughly one hour of instrumented play across 9 sessions, recorded not a single sender invocation. The instrumentation predates this build, which has not been traced.

The tracer was working — over the same runs it caught `0x1F` (fingerprint re-request) at the login screen and a steady stream of custom-block opcodes (`0x5DD`, `0x5F1`, `0x5F5`, `0x606`, `0x627`). Only the inventory reporters stayed silent. Catching those opcodes proves the hook fires; it does not prove the three senders were hooked correctly, since they may leave through a different path.

Whatever arms them, it is not a short burst of unusual input. The most likely explanation is server-side behavioural scoring over a long session, with the inventory pulled once a threshold is crossed. That threshold is not observable from this binary.

## 3. The handle-table scanner — `0x638`

This is the most consequential component in the build, and the reason is step 4 below: the report carries not only *where* a tool lives but *how it was launched*.

Server-driven by opcode `0x638`. The case block is `0x7c803c` and it calls `0x808370` — one caller, the dispatcher. The decrypted `.pdata` copy places a single entry at `0x808370..0x808f98`, 3,112 bytes.

That body cannot be read from this image. The bytes are high-entropy from `0x808370` to `0x808f98` and decode to nonsense: the first "instruction" is `CALL 0x3ba02a1`, then `RETF`, `OUTSB`, `MOV AL,[0x652bf9dc9a0ad0e7]`. Ghidra salvages a 197-byte function out of the first bytes and gives up; normal code resumes only at `0x808fa0` (`48 89 4c 24 08 53 48 83 ec 20`). The neighbours `0x8082f0`, `0x808320` and `0x808ff0` are ordinary functions, so this is not a broken section: the region is encrypted at rest and was not decrypted in the session that produced the dump. The `.pdata` section is in the same state — every entry in it decodes to garbage — which is why the function table used throughout this document comes from the copy at `0x69ee5e0` rather than from the section at `0x3a99000`.

So the payload format, the control bits that select which parts of the scan run, and the reply builder are unknown for this build. What is known is the machinery the parser has to drive, which is readable in a cluster at `0x8c7720`–`0x8cb0a0`:

| Address | Size | Role | Callers |
| --- | --- | --- | --- |
| `0x8c7720` | 66 | guard-page exception handler: tests `EXCEPTION_GUARD_PAGE` and `NumberParameters > 1`, reads `ExceptionInformation[1]`, checks it against a `[base, base+size)` pair held in globals, sets `[0x3a3b6e9] = 1`, returns `-1` | none |
| `0x8c7770` | 133 | lazy resolver: `GetModuleHandleA("ntdll.dll")` + `GetProcAddress(…, "NtQuerySystemInformation")`, cached at `0x3a54058` behind a once-flag | `0x8c92ce` (worker) |
| `0x8c7800` | 697 | anti-VM classifier: `cpuid(1)`, test `ECX` bit 31, then `cpuid(0x40000000)`, match the 12-byte brand against six strings and return a code 0–7 (§5) | none |
| `0x8c8390` | 275 | `SeDebugPrivilege`: `OpenProcessToken(GetCurrentProcess(), 0x28)` → `LookupPrivilegeValueW(NULL, L"SeDebugPrivilege")` → `AdjustTokenPrivileges(tok, FALSE, tp, 0x10)`; result byte at `+0x19` | `0x8c9344` (worker) |
| `0x8c8520` | 338 | UTF-16 → UTF-8 | `0x8c87a0`, `0x8c9270`, `0x43c37bd` |
| `0x8c87a0` | 786 | `OpenProcess(0x1000, 0, pid)`, then `NtQueryInformationProcess(h, 0x3C, …)` twice, then `0x8c8520` → `std::string` | `0x8ca00d` (worker) |
| `0x8c8ac0` | — | not analysed | `0x8caaea` (worker) |
| `0x8c9270` | 7,728 | the scan worker: calls `0x8c7770`, `0x8c8390`, `0x8c87a0`, `0x8c8ac0`, `0x8c8520` | none |

What the worker does:

1. Resolve `NtQuerySystemInformation` once (`0x8c7770`) and cache the pointer. The name is a plaintext string at `0x208dfe0`, resolved against `ntdll.dll`, because the import table is a decoy.
2. Enable `SeDebugPrivilege` (`0x8c8390`) so the handle table can be read at all. Nothing branches on the result: the scan runs either way and only the status is recorded. The privilege name is a UTF-16 string at `0x20a0698`.
3. Walk the kernel handle table with class `0x40` (`SystemExtendedHandleInformation`), find the client's own process object, and keep every other entry whose `Object` matches — skipping the client's own PID and PID 4.
4. For each such PID, open it with `PROCESS_QUERY_LIMITED_INFORMATION` and read its command line (`0x8c87a0`): `NtQueryInformationProcess` with class `0x3C` (`ProcessCommandLineInformation`), called twice — once with a null buffer for the size, once to fill a `VirtualAlloc`'d buffer — then converted from the returned `UNICODE_STRING` to UTF-8 by `0x8c8520`. `--script`, an injector's payload path, a debugger's command line: all of it lands in that string. The API name is a plaintext string at `0x209f380`, next to `ntdll.dll` at `0x209f3a0`.
5. Hash and verify the file behind it. `WinVerifyTrust` survives as a string at `0x53691a2`; the SHA-256 side is reached through the VM section, so its call sites are not resolvable. Steps 4 and 5 are inferred from the APIs the worker calls, not observed end to end.

### It does not enumerate the filesystem

No directory or volume enumeration exists in the component: `FindFirstFileW`, `FindFirstFileA`, `GetLogicalDrives`, `FindFirstVolumeW` and `GetVolumeInformationW` are not strings in the image. It opens specific files by path in order to hash them and does nothing else. Subject to the caveat in §7, an executable sitting idle on disk produces nothing. Only a running process holding a memory-capable handle to the client can appear in a report — and a tool that opens the client, does its work and closes the handle before the scan runs leaves no trace.

The one disk reference in the image, the format string `\\.\PhysicalDrive%d.%02X` at `0x20a211c`, does not belong to this component. It sits in the fingerprint block of §4, next to the registry anchors.

### The worker has no caller

Nothing in readable code calls `0x8c9270`. Four independent searches agree: the Ghidra reference manager; `refs.json` over every immediate and RIP-relative operand in `.text`; a brute-force `E8`/`E9` sweep of `.text`, `.XE@` and `.S,s` against the address; and an absolute-pointer scan of the whole image. The control group resolves every time — `0x8bfda0` from `0x33c1a3` and `0x34e766`, `0x8c16e0` from `0x8c1599` and `0x9ebcdc`, `0x8e30d0` from `0x8e3018` — so the tooling is sound.

The one function that would call it is `0x808370`, the function whose body is unreadable. The scanner is present, complete, and unreachable from anything readable.

### No dynamic observation

This build has not been instrumented. From the disassembly alone the component does not run at startup, on a timer or on connect: nothing happens unless the server sends `0x638`. It has never been tested live.

## 4. Hardware fingerprinting

The collectors sit in one block around `0x20a15d0`–`0x20a2130`, together with the strings that name their inputs:

| Function | Anchor | Output |
| --- | --- | --- |
| `0x8d9a50` (321 B) | `ProcessorNameString` (`0x20a1660`) → `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` | CPU model |
| `0x8d9fd0` (321 B) | `MachineGuid` (`0x20a15d0`) → `HKLM\SOFTWARE\Microsoft\Cryptography` | MachineGuid |
| `0x8d9ba0` (893 B) | `GetProductInfo` (`0x20a1640`) + `kernel32.dll`, with `ARM`, `ARM64`, `Unknown Architecture` and the edition strings `Enterprise`, `Standard`, `Server 2…` | OS edition and architecture |

`0x8d9ba0` is named `calls_GetProductInfo` in the project. Its caller is `0x8e2830`, the same function that drives `0x8d9a50`; `0x8d9fd0` is driven by `0x8db560` instead, which has no callers of its own.

The disk and install-identity strings sit together at `0x20a20d0`–`0x20a2130`:

```
u:                         0x20a20d8
FirstSeen                  0x20a20e0
InstallId                  0x20a20f0
Software\PokeAlliance      0x20a2100
\\.\PhysicalDrive%d.%02X   0x20a211c
```

The `u:` prefix matches the `u:;s:;b:;d:;g:` pre-image the fingerprint is built from. `Software\PokeAlliance` with `InstallId` and `FirstSeen` is a registry-backed install identifier: the client writes a per-installation value and the timestamp of first run, and reads them back. No function referencing `0x20a211c` was traced, so which collector consumes the `PhysicalDrive` format string is not established, but the format is a disk-serial read by construction.

The fingerprint is assembled into the pre-image, hashed with SHA-1 and sent as 40 hex characters at offset `0x52` of the hello payload. That wire format comes from `protocol.md` and is confirmed against packet captures, not against this binary.

The sender is client→server opcode `0x000A`. It fires on every game connection and again whenever the server sends `0x1F` — a mid-session re-request. Dynamic tracing on the previous build shows `0x1F` firing at the login screen, before character select.

## 5. The client's own detectors

### Anti-VM — `0x8c7800`

697 bytes, narrower than a full sandbox detector, and a **classifier** rather than a kill switch. The sequence:

1. `cpuid` leaf `1`, test `ECX` bit 31 — the hypervisor-present bit. Clear, and it returns 0.
2. `cpuid` leaf `0x40000000`, copy the 12-byte vendor brand out of `EBX`/`ECX`/`EDX` and NUL-terminate it.
3. Measure the brand through the thunk at `0x197a220`, then compare it against the table and return a code: 1 `Microsoft Hv`, 2 `VMwareVMware`, 3 `VBoxVBoxVBox`, 4 `prl hyperv` or ` lrpepyh vr ` (both Parallels forms), 5 a `KVMKVMKVM` substring, 6 `XenVMMXenVMM`, 7 unknown. Zero means no hypervisor.

Codes 1–4 come from exact 12-byte comparisons, 5 from a substring search, 6 from a final comparison. The two Parallels spellings share code 4.

`0x197a220` is a 7-byte thunk — a `call` into `.XE@` followed by `int 3`. Ghidra marks it *noreturn*, but the caller here consumes its return value as a string length, so the `int 3` is the packer's fall-through guard and the thunk returns normally. Its 863 callers fit a VM-protected CRT function, not a brand handler.

Nothing references `0x8c7800`, so the classifier is dead code in this build: the code is computed and discarded. With a caller, it would be a ready-made field for the server to read.

The strings sit in a mixed table that begins at `0x209f370` and runs past `0x20a0708`. In order: `Microsoft Hv` (`0x209f370`), `virtualbox`, `vmware`, `XenVMMXenVMM` (`0x209f498`), `KVMKVMKVM` (`0x209f4a8`), ` lrpepyh vr ` (`0x209f4b8`), `prl hyperv  ` (`0x209f4c8`), `VBoxVBoxVBox` (`0x209f4d8`), `VMwareVMware` (`0x209f4e8`), then `hypervisor` (`0x20a06c6`), `proxmox` (`0x20a06d8`), `nutanix` (`0x20a06e0`), `amazon ec2` (`0x20a06f8`) and `google compute` (`0x20a0708`).

The lowercase `virtualbox` and `vmware` are not CPUID brands and are not in the classifier's table, so they are matched against something else — registry or firmware strings. The table itself is not dedicated to VM detection: it also holds `NtQueryInformationProcess` at `0x209f380`, `ntdll.dll` at `0x209f3a0` and Qt/Lua error text.

### Guard-page tripwire — `0x8c7720`

66 bytes that test `EXCEPTION_GUARD_PAGE` (`0x80000001`), check `NumberParameters > 1`, read `ExceptionInformation[1]`, set `[0x3a3b6e9] = 1` and return `EXCEPTION_CONTINUE_EXECUTION` (`-1`). It also requires the faulting address to fall inside a `[base, base+size)` pair stored in `0x…1eb518` / `0x…1eb510`, so it is scoped to one registered region rather than to any guard page.

That flag byte has exactly one reference in the whole image — the store inside the handler itself. Nothing reads it, so on the evidence available the tripwire latches a state that is never shipped. There is also no readable code that arms a guard page or sets the range pair. `0x8c8680` (194 bytes), which looks like an arming routine at first glance, is not: it calls `(0, buf, 0x104)` and returns a static `std::string`, the shape of `GetModuleFileNameA(NULL, buf, MAX_PATH)` — the client's own path, not `PAGE_READWRITE|PAGE_GUARD`. No 8-byte ASCII canary survives anywhere in the image, ASCII or UTF-16.

## 6. What does not exist locally

**Blacklists.** None. The client reads no local list: no process check, no file check, no DLL checksum. The four globals such a list would need (`BAD_FILES`, `BAD_PROCESSES`, `BAD_DLLS`, `DLL_CHECKSUM`), the scanner's `not clean` evaluator string and the Lua bindings that would feed them (`g_resources.selfChecksum`, `g_resources.filesChecksums`) all return zero hits, ASCII and UTF-16 alike. The `0x638` scanner is not a substitute: it matches nothing against a list, it reports raw evidence and lets the server decide.

**Bot-protection gate.** Not found. The gate would live on the Lua binding `g_game.checkBotProtection`, and this build has no Lua VM: the binding, its `caught a lua call to a bot protected game function, the call was cancelled` string and the interpreter itself are all absent — no `lua_pcall`, no `luaL_newstate`, no `lua_newstate`, no `LUA_VERSION`. The UI is data-driven and the game logic is native throughout. Whether a native equivalent guards the same `g_game` functions is an open question; it was not investigated.

**Driver, watchdog, integrity check.** Not found (§1).

## 7. Limits of this analysis

Three regions defeat every xref tool available:

- `.XE@` (`0x3b81000`–`0x48fe613`) and `.S,s` (`0x4900000`–`0x6ac47c7`) are VM bytecode, not x86. Strings inside them can be found, but the code that reads them cannot be followed. `WinVerifyTrust`, `QueryPerformanceCounter` and `dbghelp.dll` all sit there with zero resolvable references.
- `0x808370` and the encrypted `.pdata` section (§3).
- Anything resolved by hash. A hash constant is indistinguishable from a random 8-byte immediate without the hash function and the name list, and neither is available.

One search is narrower than its conclusion: `dbghelp.dll` in a clean client (§2) is asserted from the string alone, without a call site behind it. The `gs:[0x60]` question is settled — all eight register encodings return zero.

A screenshot capability exists (§1, `GraphicalApplication::doScreenshot`), but whether the server can reach it is not established: the RTTI symbols prove the method exists, not that any opcode calls it.

## 8. Conclusion

The client does not stop you in readable code, and it does report on you. In this build it can also tell the server what your tools were launched with.

- No anti-debugging, no anti-hooking, no integrity check, no driver, no watchdog in any readable x86 code. A debugger attaches and the process stays stable.
- One piece of self-defence on paper, none in practice: the guard-page handler at `0x8c7720` has no arming code, and the flag it sets is never read.
- One detector of its own: the hypervisor classifier at `0x8c7800`, which returns a 0–7 vendor code that nothing reads.
- Extensive reporting: hardware fingerprint at login and on demand (`0x1F`) covering CPU, MachineGuid, OS edition, disk serial and a registry-backed `InstallId`; on-demand process, module and window inventories (`0x50`/`0x51`/`0x52`) that expose injected DLLs, cheat-tool windows and debug agents; a handle-table scan (`0x638`) that reports the path, hash, signer and command line of every process holding a memory-capable handle to the client.
- No local enforcement: no blacklist, no checksum list, no Lua to read one from.
- The server's verdict logic is not observable from the binary.
- The parser driving the scan cannot be read in this build, so the `0x638` payload format and control bits are unknown and the worker has no caller anywhere in readable code.
- The `0x50`/`0x51`/`0x52` reporters are dormant in observation: 3.5 minutes on this build, one hour across 9 sessions on the previous one, no server trigger. The collectors themselves work — two were read end to end — so what is missing is the request. `0x638` has never been tested dynamically.

## 9. Open items

1. The unwind info for `0x808370` was quoted as `0x21dbc08`, which falls in `.rdata` and cannot hold unwind data. The 3,112-byte extent should be re-derived from the decrypted table at `0x69ee5e0`.
2. The CFG dispatch stub was quoted as `0x1a876c0`, but that address lies in `.rdata` (non-executable) and holds no code. The "no direct call edge" claim stands on the absence of a direct call in the handlers, not on that address.
3. Function count: 91,049 in Ghidra, 73,086 in the decrypted `.pdata` copy. The section in the file is encrypted, so `vsize/12` = 72,136 is meaningless. The quoted end of the table, `0x6ac4888`, is 0x100 past the end of `.S,s` (`0x6ac47c7`), so the count or the end address is off.
4. Which collector consumes `\\.\PhysicalDrive%d.%02X` was not traced. The format string and the registry anchors are adjacent, which places it in the fingerprint path, but the call site is unproven.

## Appendix — Addresses

Section layout, from the PE header (virtual size, not page-rounded):

| Section | Range | Executable |
| --- | --- | --- |
| `.text` | `0x1000`–`0x1a8576b` | yes |
| `.rdata` | `0x1a86000`–`0x22dc2f5` | no |
| `.data` | `0x22dd000`–`0x3a98e6f` | no |
| `.pdata` | `0x3a99000`–`0x3b6c55f` | no |
| `_RDATA` | `0x3b6d000`–`0x3b80307` | no |
| `.XE@` | `0x3b81000`–`0x48fe613` | yes |
| `.5E%` | `0x48ff000`–`0x48ff567` | no |
| `.S,s` | `0x4900000`–`0x6ac47c7` | yes |
| `.rsrc` | `0x6ac5000`–`0x6aca70f` | no |
| `.reloc` | `0x6acb000`–`0x6acb13f` | no |

| Role | Address |
| --- | --- |
| Game-packet dispatcher | `0x7c6520` (8,780 B), loop head `0x7c6579` |
| Base-opcode table (`0x0A–0x4B`) | byte map `0x7c826c` → dword table `0x7c8208` |
| Second table (`0x51–0x11D`) | `0x7c82b0` |
| Custom table (`0x5DD–0x63E`) | `0x7c85e4` |
| Default / unknown opcode | `0x7c81c2` |
| `0x50` case / collector | `0x7c6dff` / `0x8dc3e0` (244 B) |
| `0x51` case / handler / collector | `0x7c7b24` / `0x7eb290` (355 B) / `0x8dc1a0` (563 B) |
| `0x52` case / handler / collector | `0x7c7b4b` / `0x7eb400` (358 B) / `0x8dc770` (140 B) |
| `0x52` `EnumWindows` stub / callback | `0x3b990bc` / `0x8dc5e0` |
| `0x638` case / handler | `0x7c803c` / `0x808370` (encrypted, `.pdata` extent 3,112 B) |
| `0x639` handler (pinned text) | `0x806ee0` (381 B) |
| `0x5EA` case / handler | `0x7c7c4f` / `0x7d6f30` (1,059 B) |
| `0x404` / `0x405` handlers | `0x7d64e0` / `0x7d6690` |
| Login extended data (`0x000A`) | `0x7c66e0` |
| Fingerprint re-request (`0x1F`) | `0x7c6a47` |
| Scan worker | `0x8c9270` (7,728 B) |
| `NtQuerySystemInformation` resolver | `0x8c7770` (133 B), cache `0x3a54058` |
| `SeDebugPrivilege` enablement | `0x8c8390` (275 B) |
| Command-line reader | `0x8c87a0` (786 B) |
| UTF-16 → UTF-8 | `0x8c8520` (338 B) |
| Guard-page handler / flag / range pair | `0x8c7720` (66 B) / `0x3a3b6e9` / `0x…1eb510` + `0x…1eb518` |
| Anti-VM classifier / brand table | `0x8c7800` (697 B) / `0x209f370`–`0x20a0708` |
| VM thunk (`call` + `int 3`, 863 callers) | `0x197a220` (7 B) |
| Toolhelp wrappers | `0x1633890`, `0x1633b40`, `0x163397d`, `0x1633c0f` |
| HWID collectors | `0x8d9a50` (CPU), `0x8d9fd0` (MachineGuid), `0x8d9ba0` (OS edition) |
| Fingerprint strings | `0x20a15d0`, `0x20a1640`, `0x20a1660`, `0x20a20d0`–`0x20a2130` |
| Function table actually used | `0x69ee5e0`, 73,086 entries, ends `0x6ac4888` (§9.3) |
