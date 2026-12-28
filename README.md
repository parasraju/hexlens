<h1 align="center">
  <img src="https://raw.githubusercontent.com/parasraju/hexlens/master/assets/banner.png" alt="HexLens" width="720">
</h1>

<p align="center">Analyze a PE, ELF, Mach-O, WASM, DEX, or .NET binary and get a structured report.</p>

<p align="center">
  <a href="https://www.npmjs.com/package/hexlens"><img src="https://img.shields.io/npm/v/hexlens" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/hexlens"><img src="https://img.shields.io/npm/dm/hexlens" alt="npm downloads per month"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/github/license/parasraju/hexlens"></a>
  <img src="https://img.shields.io/badge/language-TypeScript-3178C6" alt="TypeScript">
</p>

## Why

You have a binary and no source. HexLens reads that file and reports the format, compiler, imports, and security flags. `scan` prints one table for a directory. `diff` compares two files.

## Screenshot

<p align="center">
  <img src="https://raw.githubusercontent.com/parasraju/hexlens/master/assets/analyze.png" alt="Terminal report from hexlens analyze /bin/ls" width="720">
</p>

Terminal report from `hexlens analyze /bin/ls`.

## Install

HexLens needs Node.js 18 or newer.

```bash
npm install hexlens
# Or run without installing globally:
npx hexlens --version
```

## Usage

Run these with `npx`, or with `hexlens` after install.

```bash
npx hexlens analyze program.exe
npx hexlens analyze program.exe --format json
npx hexlens analyze program.exe --format json --no-pretty
npx hexlens analyze program.exe --format html --output report.html
npx hexlens analyze program.exe --format ioc --output iocs.json
npx hexlens analyze program.exe --format stix --output iocs.stix.json
npx hexlens scan ./samples/
npx hexlens scan ./samples/ --all --yara rules.yar
npx hexlens diff old.bin new.bin
npx hexlens tui program.exe
npx hexlens mcp
npx hexlens formats
```

`analyze` prints a terminal report by default. Progress and save messages go to stderr so machine-readable stdout can be piped directly to other tools. Report destinations must be new paths: `--output` refuses to overwrite any existing file, including the original binary, existing reports and file aliases. `--format` also accepts `markdown`, `sarif`, `yaml`, and `csv`. `ioc` and `stix` apply to `analyze` only.

`scan` summarizes each recognized binary in one table. `--all` includes unrecognized files. `--no-recursive` stays in the top directory. `--hidden` includes dotfiles.

`diff` compares two files by raw bytes and by analysis report. The format is `terminal` or `json`. For compact JSON, use `--format json --no-pretty` with analyze, scan, or diff.

`tui` opens a keyboard UI for one file. `mcp` serves analyze, scan, and diff to an agent over stdio.

```ts
import { analyze, scan, diff } from "hexlens"

const report = await analyze("program.exe")
const summary = await scan("./samples", { recursive: true })
const result = await diff("old.bin", "new.bin")
```

## What's new in v0.7.5

- CLI `--version` and the MCP server's reported version now derive from the package version, preventing stale version numbers.
- Batch scan rejects non-finite concurrency values rather than silently returning an empty report or starting unbounded workers; finite values retain the minimum-one-worker behavior.
- Regression tests cover both version entry points and scan concurrency, including serial and fractional settings.

## What's new in v0.7.4

- More accurate complexity scores, executable-section percentages, and function-size estimates.
- Byte similarity no longer rounds unequal files up to 100%, or partial matches down to 0%.
- Valid YAML for nested reports and multi-file scans; consistent metrics across terminal, HTML, Markdown, CSV, and the TUI.
- CommonJS and ESM TypeScript imports, compact JSON with `--no-pretty`, and automatic package builds.
- 146 automated tests, including 15 new regression tests.

## Features

HexLens reports the following.

- **Format detection.** PE32, PE32+, ELF32, ELF64, Mach-O (including the first slice of a universal binary), WASM, DEX (035, 037–040), and .NET. Experimental DEX 041 containers are not supported. Files that match none of these are reported as unrecognized.
- **Architecture.** x86, x64, ARM, ARM64, MIPS, RISC-V, and PowerPC.
- **Compiler fingerprinting.** MSVC, GCC, Clang, MinGW, Rustc, Go, Zig, Delphi, Swift, Nim, TinyCC, and the Intel compiler.
- **Language detection.** C, C++, Rust, Go, Swift, Zig, Nim, D, Delphi, Crystal, Odin, and assembly, with a confidence score.
- **Libraries.** OpenSSL, SQLite, FFmpeg, Qt, GTK, SDL, GLFW, OpenCV, libcurl, zlib, Electron, Node.js, Python, Lua, JVM, and the .NET runtime.
- **Security.** ASLR, DEP, CFG, NX, PIE, RELRO, stack canaries, SafeSEH, digital signatures, timestamp anomalies, and overlays.
- **Packer detection.** UPX, Themida, VMProtect, MPRESS, ASPack, and a small set of packer section names. Ordinary compiler output, including the letters `MPRESS` inside `COMPRESSION`, is not flagged.
- **Capabilities.** Networking, DNS, HTTP, TLS, encryption, file access, clipboard, registry, process creation, code injection, keylogging, anti-debug, anti-VM, persistence, screen capture, and driver loading.
- **Strings.** ASCII, UTF-16, URLs, domains, IPv4, file paths, registry paths, user-agent strings, and base64.
- **Imports and exports.** Import table, export symbols, and imphash.
- **PE resources.** Version info, icons, manifests, and other embedded resources.
- **Managed and Dalvik metadata.** .NET assembly name, version, and CLR runtime. DEX classes, methods, and string pools.
- **Metrics.** Estimated function count, section entropy, complexity, and optimization level. Complexity and import density are relative heuristics (0–100), not probabilities or security scores. Code section share estimates executable bytes as a percentage of the file. Metrics are unavailable if the header cannot be parsed.
- **Byte similarity.** The percentage of matching bytes across the longer file, usually rounded to two decimal places. Extra precision near 0% or 100% avoids falsely implying no matches or identical files.
- **Graphs.** Import, dependency, and section graphs as Graphviz, Mermaid, or JSON.
- **Batch scan.** One summary table for a folder, with risk flags.
- **YARA.** Match files against a rule file. Matching uses libyara compiled to WebAssembly.
- **Binary diff.** Compare two binaries by raw bytes and by analysis report.
- **MCP.** Analyze, scan, and diff from an agent over stdio.
- **Terminal UI.** Browse one analysis from the keyboard.
- **Plugins.** Add a detector without changing the core.
- **Reporters.** Terminal, JSON, Markdown, HTML, SARIF, YAML, CSV, an IOC list, and a STIX 2.1 bundle.

## License

[MIT License](LICENSE).
