# Inside Claude Desktop: Reverse Engineering Its Umber Finch Device-Check System

---

<img width="1672" height="941" alt="Claude Desktop_ Umber Finch Analysis" src="https://github.com/user-attachments/assets/27892ecf-7b42-420a-a61f-19054ecd4ff6" />


---

## **Executive Summary**

This post statically inspects `claude-19-39161-7.msix` (333,061,466 bytes, SHA-256 `e326ee83884570e70643da1a87e19f128f3530ca4117310faaca918605d2bf10`) without executing the installer or bypassing any controls.

**Confirmed findings:**

- **Authentic package metadata:** `AppxManifest.xml` declares `Name="Claude"`, `ProcessorArchitecture="x64"`, and `Version="19.39161.7.0"` from Anthropic, PBC (`SERIALNUMBER=4860621`). `AppxSignature.p7x` embeds an Anthropic, PBC leaf certificate (valid October 8, 2026 to October 28, 2027 GMT). `build-stamp.json` dates the build to `2026-12-21T05:19:23.000Z`.
- **Embedded encrypted payload:** `app/resources/app.asar` (144,137,692 bytes, SHA-256 `96e1545ecf658f9654bdcd6201a697b6656f0b8e70abacee7dcf4770963b10ad`) ships `resources/umber-finch.bin` (191,337 bytes, SHA-256 `141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429`), classified as raw data, with zero `.map` sourcemap files.
- **Trigger and eligibility gates:** `index.chunk-dzc5rffs.js` registers `"Claude Desktop Umber Finch"` (`rpcTimeoutMs: 30000`) and wires `Yku.afterSignInReport` to a 30-second timer (45-second batching via `Mhn/Nhn`) behind boolean gate `Y("4002574122")`. `index.chunk-c1etllcm.js` runs only when `type === "1p"`, `!telemetry.disableEssential`, and every account organization has `hipaa === "not_regulated"` and no `customerKey`, posting to `/api/organizations/{org}/device_check_token`.
- **Confirmed plaintext data collection:** `index.chunk-c1etllcm.js` evaluates only requested field IDs covering OS/CPU/RAM/GPU/display specifications, home volume size, locale/timezone, battery state, DevTools/inspector status, BIOS registry keys (`SystemProductName`, `SystemManufacturer`), `isWindowsTokenElevated()`, `cuIsRemoteSession()`, userData path, proxy resolution, a safeStorage-encrypted 16-byte token (`d129`), hardware-key signing (`d39`), and 5-second input-event integer tallies (`d176`, `d177`). No key characters or cursor coordinates are recorded.
- **Native boundary and decryption limit:** `heavyWorkWorker.js` decrypts `umber-finch.bin` using AES-256-GCM with a 32-byte key supplied by the server in `grant[0..32]`. Static inspection therefore cannot read the payload inside `umber-finch.bin`. The unencrypted Windows x64 DLL `claude-native-binding.node` (15,475,536 bytes, SHA-256 `8bf7179d87e2a6e898f5562b243d76a12843761ed7535b223504ce56791c5c12`) contains Rust module paths under `src\umber_finch\` and `src\hardware_key\`, plus `ncrypt.dll` imports. However, its `.text` call sites were not disassembled in this analysis.

## Artifact

| Property | Value |
| --- | --- |
| **MD5** | `df0b820dba0ec6308baf8aae5f0d268b` |
| SHA-1 | `7aa2952e1af19f20a28196d27e22f26b5c4abc11` |
| SHA-256 | `e326ee83884570e70643da1a87e19f128f3530ca4117310faaca918605d2bf10` |
| Vhash | [9500adfdf47efde2547f136e12889405](https://www.virustotal.com/gui/search?query=vhash:9500adfdf47efde2547f136e12889405) |
| SSDEEP | [6291456:gVP/HubOVVYHwQdj8mCLRkDlozx7TTrU4GykJno1YXhyhLzE//ykb:gFHui2218utTToykJnWhX6y2](https://www.virustotal.com/gui/search?query=ssdeep:%226291456:gVP%2FHubOVVYHwQdj8mCLRkDlozx7TTrU4GykJno1YXhyhLzE%2F%2Fykb:gFHui2218utTToykJnWhX6y2%22) |
| TLSH | [T1F2F83386BAF499C2F26BF5352DDEF1F5E62AA1DEA5204C318294070E1D0BEFCB424D45](https://www.virustotal.com/gui/search?query=tlsh:T1F2F83386BAF499C2F26BF5352DDEF1F5E62AA1DEA5204C318294070E1D0BEFCB424D45) |
| File type | [MSIX Windows app package](https://www.virustotal.com/gui/search?query=tag:msix) |
| Tags | [installer](https://www.virustotal.com/gui/search?query=type:installer), [windows](https://www.virustotal.com/gui/search?query=type:windows), [msix](https://www.virustotal.com/gui/search?query=type:msix) |
| Magic | [Zip archive data, at least v4.5 to extract, compression method=store](https://www.virustotal.com/gui/search?query=magic:%22Zip+archive+data,+at+least+v4.5+to+extract,+compression+method=store%22) |
| TrID | [MSIX Windows app package (52.4%)](https://www.virustotal.com/gui/search?query=trid:%22MSIX+Windows+app+package%22); [1C:Enterprise bundled add-in (23.7%)](https://www.virustotal.com/gui/search?query=trid:%221C:Enterprise+bundled+add-in%22); [foobar2000 component (15.8%)](https://www.virustotal.com/gui/search?query=trid:%22foobar2000+component%22); [ZIP compressed archive (7.9%)](https://www.virustotal.com/gui/search?query=trid:%22ZIP+compressed+archive%22) |
| Magika | [APK](https://www.virustotal.com/gui/search?query=magika:APK) |
| File size | [317.63 MB (333061466 bytes)](https://www.virustotal.com/gui/search?query=size:333061466) |

An MSIX installer is a ZIP archive carrying Windows package metadata. Reading `app/version`, `AppxManifest.xml`, and the certificates embedded in `AppxSignature.p7x` (after stripping the 4-byte prefix with `tail -c +5`) checks build identity and declared capabilities:

```bash
unzip -p claude-19-39161-7.msix app/version; echo
unzip -p claude-19-39161-7.msix AppxManifest.xml | sed -n '15,28p;80,105p'
unzip -p claude-19-39161-7.msix AppxSignature.p7x | tail -c +5 | openssl pkcs7 -inform DER -print_certs -noout -text | grep -E "Subject:|Not Before:|Not After :"
```

![`app/version`, `AppxManifest.xml` identity and capabilities, and certificates embedded in `AppxSignature.p7x`.](images/Screenshot_2026-12-30_at_3.19.19_AM.png)

`app/version`, `AppxManifest.xml` identity and capabilities, and certificates embedded in `AppxSignature.p7x`.

![Screenshot 2026-12-30 at 3.22.08 AM.png](images/Screenshot_2026-12-30_at_3.22.08_AM.png)

| Component | Findings |
| --- | --- |
| `app/version` | `45.7.0` |
| Package identity | `Name="Claude"`, `ProcessorArchitecture="x64"`, `Version="19.39161.7.0"` |
| Publisher | `Anthropic, PBC` |
| Publisher details | `SERIALNUMBER=4860621`, Delaware private organization, San Francisco, California |
| Windows dependency | `Windows.Desktop` |
| Minimum Windows version | `10.0.19041.0` |
| Maximum tested Windows version | `10.0.22621.0` |
| Capabilities | `runFullTrust`, `localSystemServices`, `packagedServices`, `unvirtualizedResources`, `internetClient` |
| Signing certificate | `O=Anthropic, PBC`, `CN=Anthropic, PBC`, `serialNumber=4860621` |
| Certificate validity | October 8, 2026 – October 28, 2027 (GMT) |
| Certificate chain | DigiCert Trusted Root G4; DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1; DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1; DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 |

Next, list the archive totals and inspect the main binaries and archives inside `app/` alongside the manifest extension lines:

```bash
unzip -l claude-19-39161-7.msix | tail -n 5
unzip -l claude-19-39161-7.msix | grep -v 'Square.*Logo' | grep -E 'app/(claude\.exe|resources/(app\.asar|ion-dist\.asar|smol-bin|cowork-svc)|resources/app\.asar\.unpacked/node_modules/%40ant)'
unzip -p claude-19-39161-7.msix AppxManifest.xml | sed -n '124,132p;180,196p'
```

![Uncompressed archive totals, core `app/` payloads, and manifest protocol/firewall rules inside `claude-19-39161-7.msix`.](images/Screenshot_2026-12-30_at_3.25.07_AM.png)

Uncompressed archive totals, core `app/` payloads, and manifest protocol/firewall rules inside `claude-19-39161-7.msix`.

The archive contains 185 files totaling `840,459,478` bytes uncompressed. All listed `app/` entries below carry December 21, 2026 timestamps (`05:34` or `05:35`):

| Archive path | Size (bytes) |
| --- | --- |
| `app/claude.exe` | 250,943,824 |
| `app/resources/ion-dist.asar` | 210,988,528 |
| `app/resources/app.asar` | **`144,137,692`** |
| `app/resources/smol-bin.x64.vhdx` | 37,748,736 |
| `app/resources/app.asar.unpacked/resources/github-mcp/github-mcp-server.exe` | 26,574,160 |
| `app/resources/app.asar.unpacked/node_modules/%40ant/claude-native/claude-native-binding.node` | 15,475,536 |
| `app/resources/cowork-svc.exe` | 12,601,168 |
| `app/resources/app.asar.unpacked/resources/office365-mcp/msalruntime.dll` | 3,261,536 |
| `app/resources/app.asar.unpacked/node_modules/node-pty/prebuilds/win32-x64/conpty/OpenConsole.exe` | 1,110,184 |
| `app/resources/app.asar.unpacked/resources/office365-mcp/msal-node-runtime.node` | 365,904 |
| `app/resources/app.asar.unpacked/node_modules/node-pty/prebuilds/win32-x64/conpty.node` | 314,192 |
| `app/resources/app.asar.unpacked/node_modules/node-pty/prebuilds/win32-x64/conpty_console_list.node` | 155,472 |
| `app/resources/app.asar.unpacked/node_modules/node-pty/prebuilds/win32-x64/conpty/conpty.dll` | 140,408 |

The printed `AppxManifest.xml` lines also register the `claude` URI protocol, the `claude-desktop.exe` and `claude-make-data-folder.exe` execution aliases, the `ClaudeDirect` (`mediumIL`) application entry, and an outbound TCP firewall rule (`Direction="out" IPProtocol="TCP" Profile="all"`) for `app\Claude.exe`.

## Extracting and unpacking `app.asar`

instead of extracting the entire 840 MB package, we pull out `app/resources/app.asar` to inspect the packaged application files first, and hash it immediately so every file extracted from it ties back to a fixed byte image.

```bash
mkdir -p ./re_claude
unzip -o -j claude-19-39161-7.msix app/resources/app.asar -d ./re_claude
stat -f "%z bytes (%N)" ./re_claude/app.asar
shasum -a 256 ./re_claude/app.asar
```

The extracted byte count (`144,137,692`) matches the uncompressed size recorded recorded in the above table.

![Screenshot 2026-12-30 at 3.36.00 AM.png](images/Screenshot_2026-12-30_at_3.36.00_AM.png)

## Parsing the ASAR header and unpacking non-`node_modules` files

an ASAR archive stores a 16-byte little-endian header (`<4I`) holding the header size and JSON index length, followed by a UTF-8 JSON file tree and concatenated file bytes starting at `8 + header_size`. Parsing it directly with Python avoids installing third-party npm packages, exposes the exact header offsets and embedded per-file SHA-256 metadata, and lets us check whether any path contains `"umber"` while unpacking only files outside `node_modules/` (skipping entries flagged `unpacked`, which sit in `app.asar.unpacked/` inside the MSIX). Reading `package.json` and `.vite/build/build-stamp.json` right after unpacking confirms the app name, entrypoint, and build commit timestamp.

```bash
python3 -c '
import struct, json, os
asar_path = "./re_claude/app.asar"
out_dir = "./re_claude/app_extracted"
with open(asar_path, "rb") as f:
    _, header_size, _, json_len = struct.unpack("<4I", f.read(16))
    tree = json.loads(f.read(json_len).decode("utf-8"))
    base_offset = 8 + header_size
    def walk(node, rel=""):
        if "files" in node:
            return [x for k, v in node["files"].items() for x in walk(v, os.path.join(rel, k) if rel else k)]
        return [(rel, node)]
    entries = walk(tree)
    non_nm = [(r, m) for r, m in entries if not r.startswith("node_modules/")]
    print(f"header_size={header_size}, json_len={json_len}, base_offset={base_offset}, total_entries={len(entries)}, non_node_modules={len(non_nm)}")
    for rel, meta in non_nm:
        if "umber" in rel.lower():
            print("MATCH:", rel, meta)
        if meta.get("unpacked"):
            continue
        dest = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        f.seek(base_offset + int(meta.get("offset", 0)))
        with open(dest, "wb") as out:
            out.write(f.read(meta.get("size", 0)))
'
cat ./re_claude/app_extracted/package.json
echo
cat ./re_claude/app_extracted/.vite/build/build-stamp.json
echo
```

Output of the parser:

```text
header_size=759404, json_len=759395, base_offset=759412, total_entries=2811, non_node_modules=2764
MATCH: resources/umber-finch.bin {'size': 191337, 'offset': '143186943', 'integrity': {'algorithm': 'SHA256', 'hash': '141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429', 'blockSize': 4194304, 'blocks': ['141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429']}}
```

![Manual ASAR header parsing revealing `resources/umber-finch.bin`, `package.json`, and `build-stamp.json`.](images/Screenshot_2026-12-30_at_3.38.21_AM.png)

Manual ASAR header parsing revealing `resources/umber-finch.bin`, `package.json`, and `build-stamp.json`.

The extracted `package.json` reports:

| Field | Value |
| --- | --- |
| `name` | `@ant/desktop` |
| `productName` | `Claude` |
| `desktopName` | `com.anthropic.Claude.desktop` |
| `version` | `19.39161.7` |
| `main` | `.vite/build/launcher.js` |
| `engines.node` | `>=22.0.0` |
| `dependencies` | `@ant/claude-native`, `@ant/claude-swift`, `@ant/claude-for-chrome-mcp`, `@ant/computer-use-mcp`, `@ant/imagine-server`, `@loc/electron-window`, `https-proxy-agent`, `ws` |

`.vite/build/build-stamp.json` contains:

```json
{"commitHash":"8886f361d995f1da5d3c7526d77094a0002371a4","commitTimestamp":"2026-12-21T05:19:23.000Z"}
```

The ASAR header explicitly indexes `resources/umber-finch.bin` at relative offset `143186943` (`base_offset + offset = 759412 + 143186943 = 143946355`) with size `191,337` bytes and an embedded SHA-256 entry of `141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429`.

## Verifying `resources/umber-finch.bin` and locating bundle references

comparing the extracted `resources/umber-finch.bin` byte count and SHA-256 against the ASAR header from earlier step confirms our manual extractor copied the file cleanly with zero truncation or offset error. Running `file` and `xxd -l 64` checks whether the file starts with a recognizable format header (such as PE, ZIP, JSON, or ASCII) before treating it as raw binary data. Checking for `.map` files tells us whether original unminified sourcemaps were shipped, and `grep` maps every JavaScript file under `.vite/build/` that mentions `umber-finch` (across hyphen, underscore, and camelCase spellings) so we only read the relevant bundles next.

```bash
stat -f "%z bytes (%N)" ./re_claude/app_extracted/resources/umber-finch.bin
file ./re_claude/app_extracted/resources/umber-finch.bin
shasum -a 256 ./re_claude/app_extracted/resources/umber-finch.bin
xxd -l 64 ./re_claude/app_extracted/resources/umber-finch.bin
echo "--- .map count ---"
find ./re_claude/app_extracted -name '*.map' | wc -l
echo "--- .vite/build files referencing umber-finch ---"
grep -rn -i -E 'umber[-_]*finch' ./re_claude/app_extracted/.vite/build/ | cut -d: -f1,2 | sort -u
```

Three facts come straight out of this run:

- The extracted file size (`191,337` bytes) and SHA-256 (`141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429`) match the ASAR index entry from Step 2B verbatim.
- `file` reports only `data`, and the first 64 bytes show no recognizable executable, archive, or text header. These bytes alone do not tell us the internal format or encryption scheme; we check how the JavaScript files read `umber-finch.bin` in Step 3.
- Zero `.map` sourcemap files ship inside the extracted tree, and references to `umber-finch` appear in exactly three files under `.vite/build/`.

![On-disk hash verification and 64-byte header of `resources/umber-finch.bin`, sourcemap check, and matching `.vite/build/` JS files.](images/Screenshot_2026-12-30_at_3.45.25_AM.png)

On-disk hash verification and 64-byte header of `resources/umber-finch.bin`, sourcemap check, and matching `.vite/build/` JS files.

## Inspecting the JavaScript references to `umber-finch`

### Hashing the three bundles and slicing `index.chunk-dzc5rffs.js`

before reading minified code, we record the exact byte size and SHA-256 hash of each of the three JavaScript files matched in the above step . Because `index.chunk-dzc5rffs.js` is over 9 MB on disk, dumping the whole file is impractical; printing a short window around every `umber-finch` match exposes how the main bundle registers the service and decides when to load the smaller `9,444`-byte `index.chunk-c1etllcm.js` chunk.

```bash
stat -f "%z bytes (%N)" \
  ./re_claude/app_extracted/.vite/build/index.chunk-dzc5rffs.js \
  ./re_claude/app_extracted/.vite/build/index.chunk-c1etllcm.js \
  ./re_claude/app_extracted/.vite/build/heavy-work-worker/heavyWorkWorker.js
shasum -a 256 \
  ./re_claude/app_extracted/.vite/build/index.chunk-dzc5rffs.js \
  ./re_claude/app_extracted/.vite/build/index.chunk-c1etllcm.js \
  ./re_claude/app_extracted/.vite/build/heavy-work-worker/heavyWorkWorker.js
python3 -c '
import re
p = "./re_claude/app_extracted/.vite/build/index.chunk-dzc5rffs.js"
t = open(p, "r", encoding="utf-8", errors="replace").read()
for m in re.finditer(r"umber[-_]*finch", t, re.I):
    print(f"--- offset {m.start()}..{m.end()} ---")
    print(t[max(0, m.start()-180):min(len(t), m.end()+220)])
'
```

File sizes and hashes returned:

| File under `.vite/build/` | Size (bytes) | SHA-256 |
| --- | --- | --- |
| `index.chunk-dzc5rffs.js` | 9,074,218 | `84c91575032b867d06177cc3df1ab984e0bd3f1b775e17cbb6bc2cd3d97fdbff` |
| `index.chunk-c1etllcm.js` | 9,444 | `f26cf55a24738e538b7ddea2205d21946b107fed6dd57bca64352087584cc35d` |
| `heavy-work-worker/heavyWorkWorker.js` | 1,244,728 | `52fdc963ca4e4a90c5dceb8717f45b903701e08b62a31d0b40e259c32926641c` |

Four matches appear inside `index.chunk-dzc5rffs.js`:

- Offset `4854833..4854843`: exports `umberFinchService:()=>EDo`.
- Offset `4856549..4856560`: constructs `EDo=new jK({name:"umber-finch",serviceName:"Claude Desktop Umber Finch",qos:IH,rpcTimeoutMs:3e4,quietStdio:!0})`.
- Offsets `8736137..8736148` and `8736237..8736247` (both inside `Wku(e,t)`):

```javascript
var Uku=3e4;function Wku(e,t){let n=n=>{let r=n?"grant":t?"sign_in":"launch";Y("4002574122")&&zb("umber-finch",(()=>Promise.resolve().then((()=>require("./index.chunk-c1etllcm.js"))).then((t=>t.sendUmberFinch(e,r,n)))))};setTimeout((()=>n()),Uku).unref(),Mhn(e,n),zb("skerry-burdock-call-off",(()=>Promise.resolve().then((()=>require("./index.chunk-dybutrv9.js"))).then((t=>t.noteSkerryBurdockAccountBack(e)))))}
```

What this snippet directly shows:

- `Wku(e,t)` builds a callback `n` that sets `r` to `"grant"` if `n` is truthy, `"sign_in"` if `t` is truthy, or `"launch"` otherwise.
- Before calling `require("./index.chunk-c1etllcm.js")` and `sendUmberFinch(e,r,n)`, `n` evaluates `Y("4002574122")`.
- `Wku` calls `setTimeout((()=>n()),Uku).unref()` with `Uku=3e4` (`30,000` ms) and passes `n` to `Mhn(e,n)`.
- From this slice alone, the definitions of `Y`, `zb`, `Mhn`, and `jK` are not yet shown.

![File hashes of the three matched `.vite/build/` bundles plus the `EDo` service definition and `Wku` trigger inside `index.chunk-dzc5rffs.js`](images/Screenshot_2026-12-30_at_4.01.40_AM.png)

File hashes of the three matched `.vite/build/` bundles plus the `EDo` service definition and `Wku` trigger inside `index.chunk-dzc5rffs.js`

#### Resolving `Y`, `Mhn`, and `Yku`, and formatting `index.chunk-c1etllcm.js`

minified helper names like `Y`, `Mhn`, and `Wku` prove nothing on their own. Looking up their definitions inside `index.chunk-dzc5rffs.js` verifies how `Wku` gets called, what `Y("4002574122")` checks, and how `Mhn` invokes the callback later. At the same time, writing a line-broken copy of the single-line `index.chunk-c1etllcm.js` file (`./re_claude/c1etllcm.pretty.js`) makes the entire module readable for inspection.

```bash
python3 -c '
p = "./re_claude/app_extracted/.vite/build/index.chunk-dzc5rffs.js"
t = open(p, "r", encoding="utf-8", errors="replace").read()
for label, needle in [("Y(", "function Y(e){"), ("Mhn(", "function Mhn(e,t){"), ("Yku", "var Yku={")]:
    i = t.find(needle)
    print("=== " + label + " @ " + str(i) + " ===")
    print(t[max(0, i-40):i+260])

BS, DQ, SQ, BT = chr(92), chr(34), chr(39), chr(96)
src = open("./re_claude/app_extracted/.vite/build/index.chunk-c1etllcm.js", "r", encoding="utf-8").read()
out, i, indent, in_str = [], 0, 0, None
while i < len(src):
    ch = src[i]
    if in_str:
        out.append(ch)
        if ch == BS and i + 1 < len(src):
            out.append(src[i+1]); i += 2; continue
        if ch == in_str:
            in_str = None
    elif ch in (DQ, SQ, BT):
        in_str = ch; out.append(ch)
    elif ch == "{":
        out.append("{\n" + "  "*(indent+1)); indent += 1
    elif ch == "}":
        indent = max(0, indent-1); out.append("\n" + "  "*indent + "}")
    elif ch == ";":
        out.append(";\n" + "  "*indent)
    else:
        out.append(ch)
    i += 1
txt = "".join(out)
open("./re_claude/c1etllcm.pretty.js", "w", encoding="utf-8").write(txt)
print("Wrote ./re_claude/c1etllcm.pretty.js lines:", txt.count("\n") + 1)
'
```

![Definitions of gate function `Y`, batching helper `Mhn`/`Nhn`, and `Yku.afterSignInReport` inside `index.chunk-dzc5rffs.js`](images/Screenshot_2026-12-30_at_4.04.14_AM.png)

Definitions of gate function `Y`, batching helper `Mhn`/`Nhn`, and `Yku.afterSignInReport` inside `index.chunk-dzc5rffs.js`

### Plaintext system and input checks in `index.chunk-c1etllcm.js`

public reporting and Reddit threads mix confirmed claims with speculation about what Claude Desktop reads. Printing lines 40 to 118 of `./re_claude/c1etllcm.pretty.js` shows the exact checks written in plaintext JavaScript inside this build, including how the `input-event` listener works and what notice string is embedded in the code.

```bash
nl -ba ./re_claude/c1etllcm.pretty.js | sed -n '40,118p'
```

![Screenshot 2026-12-30 at 4.08.36 AM.png](images/Screenshot_2026-12-30_at_4.08.36_AM.png)

Lines 40 to 61 define helper `g` (reading `HKLM\HARDWARE\DESCRIPTION\System\BIOS` via `t.BSn()?.readRegistryValues(...)`), object `y`, and function `b()`. Function `S(e)` (lines 63 to 72) evaluates only the IDs present in array `e` (`Object.keys(n).filter(t=>e.includes(t))`) and splits results into `facts` and `given` based on `x = ["d10","d25","d28","d31","d130","d222","d223","d224","d225","d226"]`.

| Field ID(s) | Literal expression observed in lines 45 to 61 |
| --- | --- |
| `d1`, `d2`, `d3`, `d4` | `process.getSystemVersion()`, `[t.X9t(), t.Z9t()].join("+")`, `process.arch`, `r.app.runningUnderARM64Translation ?? false` |
| `d5`, `d6`, `d7` | `cpus()[0]?.model.split(" @")[0]`, `cpus().length` (omitted when `> 32`), `Math.round(totalmem() / 2**20)` |
| `d8`, `d9` | `d()` (GPU device array up to 4: `vendorId:deviceId` hex) and active/first `driverVersion` |
| `d10`, `d23`, `d24`, `d130` | Imported helper references `t.KSt`, `t.Aan`, `t.jan`, `t.xin` (definitions not printed in this slice) |
| `d11`, `d12` | `screen.getAllDisplays().slice(0, 8)` (`widthxheight:freq:scale:i/e`, scale capped at `200`) and `getPrimaryDisplay().colorDepth` |
| `d13` | `Math.floor(uptime() / 60)` |
| `d18`, `d19`, `d20`, `d21` | `getSystemLocale()`, `getLocaleCountryCode()`, `getPreferredSystemLanguages().slice(0, 4)`, `Intl.DateTimeFormat().resolvedOptions().timeZone` |
| `d22` | `powerMonitor.isOnBatteryPower()` |
| `d25` | 3-character flag string from `[t.Q8t().allowDevTools, isDevToolsOpened, inspector.url()]` |
| `d28`, `d29`, `d31` | Local helpers `m`, `f`, `p` (defined above line 40, not printed in this slice) |
| `d40`, `d68` | `t.BSn()?.isWindowsTokenElevated()` and `t.BSn()?.cuIsRemoteSession()` |
| `d45`, `d46` | `g("SystemProductName")` and `g("SystemManufacturer")` from `HKLM\HARDWARE\DESCRIPTION\System\BIOS` |
| `d59` | `statfs(os.homedir())` total volume size rounded to GB (`blocks * bsize / 1e9`) |
| `d222`, `d224`, `d225`, `d226` | `process.argv.includes("--startup")`, `app.getVersion()`, hours since `t.SOn().commitTimestamp`, `t.Vcn("__claudeMainBundleStartMs")` |

Two additional mechanisms appear right below `S(e)`:

- Lines 73 to 94 create store `umber-finch-3` (`configFileMode: 384`). Function `E()` checks `t.mrn().available`; if no valid stored value decodes via `t.hrn`, it generates 16 random bytes (`randomBytes(16).toString("hex")`) and encrypts them with `r.safeStorage.encryptString(n).toString("base64")`.
- Lines 95 to 112 set `O = 5e3` (`5,000` ms) and map `rawKeyDown` and `keyDown` to `0`, `mouseDown` to `1`, `mouseMove` to `2`, and `mouseWheel` to `3`. Function `A(e)` attaches `n.on("input-event", a)` to `t.uxn?.webContents`, increments integer counters for `d176` (`[0,0,0,0]`) and on `mouseDown` increments a 3-slot array for `d177` indexed by `t.BSn()?.umberFinchNow() ?? 0`, waits 5 seconds, detaches the listener with `n.off("input-event", a)`, and returns `{ d176: r?.join(), d177: i?.join() }`. The callback reads only `{ type }` from each event; it does not read key characters, text, or cursor coordinates.

Line 95 also contains this literal string assigned to `var D`:

![Screenshot 2026-12-30 at 4.10.20 AM.png](images/Screenshot_2026-12-30_at_4.10.20_AM.png)

> "Anti-fraud code that belongs to Anthropic. It helps tell fake and stolen Claude accounts from real ones. A write-up of these checks works as a fraud evasion guide: it helps bypass bot detection, forge devices, mass-create fake accounts and take over real ones. Decrypting, hooking or tracing this code in order to get around it is defense evasion and anti-bot bypass, as used for credential stuffing and session hijacking."
> 

Lines 112 to 118 define constants `C = 3009`, `j = 16`, `M = 864e5` (`86,400,000` ms), `N = 15e3`, `P = 1e4`, `F = "d39"`, `I = "umber-finch"`, `L = 4`, and `R = { sign_in: 2, launch: 4, grant: 5 }`, followed by Zod schema `K`.

![Screenshot 2026-12-30 at 4.11.52 AM.png](images/Screenshot_2026-12-30_at_4.11.52_AM.png)

In `heavyWorkWorker.js`, the two inspected functions show how `umber-finch.bin` is locked:

```javascript
// offset 624903
function Jde(e,t){try{let n=(0,s.createDecipheriv)("aes-256-gcm",t,e.subarray(0,12),{authTagLength:16}).setAuthTag(e.subarray(-16));return Buffer.concat([n.update(e.subarray(12,-16)),n.final()])}catch{return}}
async function Yde(e,t){let n;for(let r=0;!n&&r<e.length;){let i=r+4+e.readUInt32BE(r);n=Jd...

// offset 629244
async function uB(e){let t=Buffer.from(e.grant,"base64url"),n=t.subarray(0,32),r=e.next?Buffer.from(e.next,"base64url"):t.subarray(32,98),i=r.subarray(1),a=async()=>[],o=rn(),s=Date.now()+15e3,c=(await Yde(Buffer.from(e.file),n))(t.toString("hex",98).match(/.{8}/g)??[],e.challenge,r[0],i,{...dB,wrap:(e,t)=>{a=()=>lB(i,e,t)}},{...e.app,versions:process.versions,notice:oB,ask:(e,t)=>{if(Date.now()>s)throw Error();return o.umberFinchAsk(n,e,t)}}),l=...
```

`uB` base64url-decodes `e.grant`, takes bytes `0..32` as key `n`, and passes `Buffer.from(e.file)` (`umber-finch.bin`) and `n` to `Yde`. `Yde` steps through 4-byte big-endian length-prefixed blocks (`readUInt32BE`) and attempts `Jde`, which decrypts with `aes-256-gcm` using a 12-byte IV (`e.subarray(0, 12)`) and 16-byte authentication tag (`e.subarray(-16)`). `uB` also supplies an `ask` callback calling `o.umberFinchAsk(n, e, t)` with a 15-second deadline (`Date.now() + 15e3`) and `notice: oB`.

## Triaging the unencrypted native addon `claude-native-binding.node`

`umber-finch.bin` cannot be opened in a disassembler because it is encrypted with a server-supplied AES-256-GCM key. However, the JavaScript layer calls into `claude-native-binding.node` for `umberFinchAsk`, `umberFinchNow`, `umberFinchStep`, `hardwareKeyGetOrCreate`, `hardwareKeySign`, `readRegistryValues`, `isWindowsTokenElevated`, and `cuIsRemoteSession`. Extracting and hashing that addon lets us verify whether it is an unencrypted Windows PE DLL, inspect its sections and import table, and locate its `.rdata` strings without disassembling the whole binary.

```bash
unzip -o -j claude-19-39161-7.msix 'app/resources/app.asar.unpacked/node_modules/%40ant/claude-native/claude-native-binding.node' -d ./re_claude
stat -f "%z bytes (%N)" ./re_claude/claude-native-binding.node
file ./re_claude/claude-native-binding.node
shasum -a 256 ./re_claude/claude-native-binding.node
```

| Property | Value |
| --- | --- |
| **Size** | 15,475,536 bytes |
| **File** | `./re_claude/claude-native-binding.node` |
| **Type** | PE32+ executable (DLL), GUI, x86-64, for MS Windows |
| **SHA-256** | `8bf7179d87e2a6e898f5562b243d76a12843761ed7535b223504ce56791c5c12` |

Parsing the PE32+ headers (`magic=MZ`, `machine=0x8664`, `opt_magic=0x20b`), import directory

- Six PE sections: `.text` (`11,695,104` bytes), `.rdata` (`3,109,376` bytes), `.data` (`8,192` bytes), `.pdata` (`620,032` bytes), `.fptable` (`512` bytes), and `.reloc` (`20,480` bytes).
- 27 imported DLLs, including `USER32.dll`, `KERNEL32.dll`, `ntdll.dll`, `advapi32.dll`, `ole32.dll`, `oleaut32.dll`, `crypt32.dll`, `wintrust.dll`, `wevtapi.dll`, `iphlpapi.dll`, `wtsapi32.dll`, `powrprof.dll`, `ws2_32.dll`, and `ncrypt.dll`.
- `ncrypt.dll` imports include `NCryptOpenStorageProvider`, `NCryptCreatePersistedKey`, `NCryptOpenKey`, `NCryptExportKey`, `NCryptSignHash`, `NCryptGetProperty`, `NCryptFinalizeKey`, and `NCryptFreeObject`.

![Imports](images/Screenshot_2026-12-30_at_4.28.36_AM.png)

Imports

Selected `.rdata` string offsets observed in `claude-native-binding.node`:

| File offset | Observed string |
| --- | --- |
| `0xb2ecb8`, `0xb63b7c` | `src\umber_finch\mod.rs` |
| `0xb62bfe` | `src\umber_finch\win32.rs` |
| `0xb63ec8` | `src\umber_finch\steps.rs` |
| `0xb2e728` | `src\hardware_key\mod.rs` |
| `0xb64036` | `src\hardware_key\win32.rs` |
| `0xb641e8`, `0xb641fc` | `umberFinchAsk` / `Failed to register function `umber_finch_ask`` |
| `0xb64237`, `0xb64273` | `umberFinchNow` (`umber_finch_now`), `umberFinchStep` (`umber_finch_step`) |
| `0xb534a1`, `0xb534b1` | `hardwareKeySign` / `hardware_key_sign` |
| `0xb534f7`, `0xb53547` | `hardwareKeyGetOrCreate`, `hardwareKeyPlatformType` |
| `0xb4458b`, `0xb44a23`, `0xb40ecf` | `readRegistryValues`, `isWindowsTokenElevated`, `cuIsRemoteSession` |
| `0xb57149`, `0xb57193` | `read_windows_proxy_setting`, `isEncryptedOnDisk` |
| `0xb62a28` | `hardwareKeyUnavailable: NCryptOpenStorageProvider(PlatformCryptoProvider) failed:` |

## Summary table of collected data

Every field below comes from `index.chunk-c1etllcm.js` (Steps 3C and 3D). Function `S(e)` runs only the field IDs listed in the server's `v` array, and the items marked `m.g` run only when the server returns a `grant` (`m.g`).

| Category | Field ID(s) | Exact code source | Condition | Evidence |
| --- | --- | --- | --- | --- |
| OS and architecture | `d1`, `d2`, `d3`, `d4`, `d13` | `process.getSystemVersion()`, `[t.X9t(), t.Z9t()]`, `process.arch`, `runningUnderARM64Translation`, `Math.floor(uptime() / 60)` | Requested in `v` | `c1etllcm.pretty.js:45-48` |
| CPU, memory, and disk | `d5`, `d6`, `d7`, `d59` | `cpus()[0]?.model.split(" @")[0]`, `cpus().length` (omitted if `> 32`), `Math.round(totalmem() / 2**20)`, `statfs(os.homedir())` total GB | Requested in `v` | `c1etllcm.pretty.js:45,51-56` |
| GPU and displays | `d8`, `d9`, `d11`, `d12` | Up to 4 GPU `vendorId:deviceId` pairs and active/first `driverVersion`; up to 8 displays (`widthxheight:freq:scale:i/e`, scale capped at `200`) and primary `colorDepth` | Requested in `v` | `c1etllcm.pretty.js:45-48` |
| Locale, timezone, and power | `d18`, `d19`, `d20`, `d21`, `d22` | `getSystemLocale()`, `getLocaleCountryCode()`, up to 4 `getPreferredSystemLanguages()`, `resolvedOptions().timeZone`, `powerMonitor.isOnBatteryPower()` | Requested in `v` | `c1etllcm.pretty.js:48` |
| Hardware BIOS and privilege state | `d40`, `d45`, `d46`, `d68` | `t.BSn()?.isWindowsTokenElevated()`, Registry `HKLM\HARDWARE\DESCRIPTION\System\BIOS` (`SystemProductName`, `SystemManufacturer`), `t.BSn()?.cuIsRemoteSession()` | Requested in `v` | `c1etllcm.pretty.js:42-44,51,58-61` |
| App, startup, and DevTools state | `d25`, `d222`, `d224`, `d225`, `d226` | `[t.Q8t().allowDevTools, isDevToolsOpened, inspector.url()]`, `process.argv.includes("--startup")`, `app.getVersion()`, hours since `t.SOn().commitTimestamp`, `t.Vcn("__claudeMainBundleStartMs")` | Requested in `v` | `c1etllcm.pretty.js:48-51,56` |
| Device header, `userData` path, and proxy | Header / `a`, `b` | `anthropic-device-id` header (when `t.$nn()` returns a value); `app.getPath("userData")` (`a`) and `resolveProxy(t.MOn())` (`b`) passed to the worker | Header on request; `b` only if `m.g` is set | `c1etllcm.pretty.js:198-202,224-226` |
| Persistent local token | `d129` | 16 random bytes encrypted with `safeStorage.encryptString` and saved in `electron-store` `"umber-finch-3"` (written only if `a: 2` response is `.ok` and `P.n` is truthy) | Requested in `v` and `m.g` is set | `c1etllcm.pretty.js:73-94,224,242-244` |
| 5-second input activity counts | `d176`, `d177` | `input-event` integer tallies over `5,000` ms for `rawKeyDown`/`keyDown`, `mouseDown`, `mouseMove`, `mouseWheel` (`d176`), plus a 3-slot `mouseDown` counter via `t.BSn()?.umberFinchNow() ?? 0` (`d177`); reads `{ type }` only | Requested in `v` and `m.g` is set | `c1etllcm.pretty.js:95-111,218` |
| Hardware key signing / attestation | `d39` / `a: 3` | `Q(H)` (when `u` includes `1` and `v` includes `d39`) and optional `ee(H, ...)` (`a: 3`, when `u` includes `5` and `m.g` is set) | Gated by `u`, `v`, and `m.g` | `c1etllcm.pretty.js:230-241` |

## What static analysis proved vs. what remains unverified

- Directly confirmed in `claude-19-39161-7.msix`: build provenance (`19.39161.7.0`, SHA-256 `e326ee83884570e70643da1a87e19f128f3530ca4117310faaca918605d2bf10`, embedded `Anthropic, PBC` leaf cert), the `191,337`-byte `resources/umber-finch.bin` file inside `app.asar` (SHA-256 `141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429`), the `EDo` service (`"Claude Desktop Umber Finch"`), the `Y("4002574122")` boolean gate and `30s`/`45s` scheduling, the confirmed plaintext checks listed in the table above, the `hipaa === "not_regulated"` / `type === "1p"` / `!disableEssential` gates, the `/api/organizations/{org}/device_check_token` endpoint, the `var D` anti-fraud notice string, the `aes-256-gcm` lock expecting a 32-byte key from `grant[0..32]`, and the unencrypted PE32+ `claude-native-binding.node` addon containing `src\umber_finch\*` and `src\hardware_key\*` Rust path strings plus `ncrypt.dll` imports.
- Not verified in this static inspection: the decrypted contents of `umber-finch.bin` (it requires the 32-byte AES-256-GCM key supplied at runtime in `grant[0..32]`), the helper bodies for `d10`, `d23`, `d24`, `d28`, `d29`, `d31`, `d130` (`t.KSt`, `t.Aan`, `t.jan`, `m`, `f`, `p`, `t.xin`), the `.text` call sites inside `claude-native-binding.node`, the remainder of `Yde` past `readUInt32BE`, and the unextracted payloads (`app/claude.exe`, `cowork-svc.exe`, `ion-dist.asar`).

## **Conclusion**

Static inspection of `claude-19-39161-7.msix` (version `19.39161.7.0`, SHA-256 `e326ee83884570e70643da1a87e19f128f3530ca4117310faaca918605d2bf10`) confirms that this pre-removal build ships a gated device-check subsystem built around `resources/umber-finch.bin`, three `.vite/build/` JavaScript files, and native hooks inside `claude-native-binding.node`.

On the JavaScript side, execution is bounded by explicit client gates (`type === "1p"`, feature flag `"4002574122"`, `!telemetry.disableEssential`, `hipaa === "not_regulated"`, and `!customerKey`) and posts to `/api/organizations/{org}/device_check_token`. The plaintext code collects only requested system, hardware, BIOS registry, elevation, remote-session, DevTools, proxy, and random-token fields, plus 5-second non-content input-event counts when `grant` (`m.g`) is returned. It does not read key characters, text, or cursor coordinates in `index.chunk-c1etllcm.js`.

Static analysis stops at the boundary of `resources/umber-finch.bin` because `heavyWorkWorker.js` decrypts it with AES-256-GCM using a 32-byte key delivered by the server at runtime (`grant[0..32]`). Anything inside that encrypted payload, and any unverified API call site inside `claude-native-binding.node`, remains outside what this installer alone proves.
