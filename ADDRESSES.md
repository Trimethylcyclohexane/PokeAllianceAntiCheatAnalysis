# PokeAlliance — Address index

## Section layout

From the PE header (virtual size, not page-rounded):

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

## Roles, 11-25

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
| VM thunk (`call` + `int 3`) | `0x197a220` (7 B) |
| Toolhelp wrappers | `0x1633890`, `0x1633b40`, `0x163397d`, `0x1633c0f` |
| HWID collectors | `0x8d9a50` (CPU), `0x8d9fd0` (MachineGuid), `0x8d9ba0` (OS edition) |
| Fingerprint strings | `0x20a15d0`, `0x20a1640`, `0x20a1660`, `0x20a20d0`–`0x20a2130` |
| Function table actually used | `0x69ee5e0`, 73,086 entries, ends `0x6ac4888` (§9.1 of the audit) |

## Runtime call sites, 2026-12-01

These are 12-01 RVAs, not 11-25. They were recovered from backtraces with a client frame, not from the image.

| Role | Address | Seen as |
| --- | --- | --- |
| Scan worker | `0x8ed490` (7,781 B) | `+0x8ed526` calling `OpenProcess(0x1000)` on self; `+0x8edb89` on each target; `+0x8ee232` calling the command-line reader |
| Command-line reader | `0x8ec9c0` (786 B) | `+0x8ecb0f` inside the `NtQueryInformationProcess(0x3C)` hook, reached from `+0x8eca55` → `+0x8ec883` → `+0x9b8af4` |
| `0x638` handler body | `0x82ad70` (3,112 B, ciphertext) | **not observed** — the poller saw no change in either session |
| `0x638` report builder | — | not resolvable; the frame it produced was read off the wire |
| Client singleton slot | `0x3a73688` | read-only; null until login, then `client+0x28` holds the 16-byte key |
