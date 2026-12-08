<img src="assets/logo.png" alt="laclog" width="52" />

# laclog

[![Release](https://img.shields.io/github/v/release/nebhanval/laclog?style=flat-square&color=f97316)](https://github.com/nebhanval/laclog/releases)
[![Binaries](https://img.shields.io/github/actions/workflow/status/nebhanval/laclog/release.yml?style=flat-square&label=binaries)](https://github.com/nebhanval/laclog/actions)
[![Zero Crates](https://img.shields.io/badge/rust-0%20crates-1f2937?style=flat-square&logo=rust&logoColor=f97316)](Cargo.toml)
[![License](https://img.shields.io/badge/license-AGPL--3.0%20%2F%20Commercial-2563eb?style=flat-square)](COMMERCIAL_LICENSE.md)
[![Polar.sh](https://img.shields.io/badge/Pro%20Pack%20%26%20License-Polar.sh-16a34a?style=flat-square)](https://polar.sh/checkout/polar_c_sQUvVtYiUxtf7IQheoGPCPjLJVPabTMBQFTKs1xPE46)

Pure-Rust, zero-dependency lossless compressor and index-less search engine for system logs, NDJSON, CSV, and tabular telemetry.

- **65.53 GB → 488.3 MB (`134.2x` weighted / `101.3x` mean)** across all 16/16 official LogHub corpora (`378.8M` lines, `16/16` SHA-256 verified).
- **15/16 wins over ICSE 2026 `LogFold`** (`-25.7%` fewer total bytes, `-168.6 MB`) and **16/16 sweeps** over `Denum` (2025), `LogShrink` (ICSE 2024), and `LogReducer` (ATC 2021).
- **Native NDJSON:** `25.72x` on real GitHub Archive NDJSON (`+40.7%` over `xz -9e`, `+56.9%` over `zstd -19`).
- **Index-less search:** `laclog count` / `laclog grep` scans pruned archives without full decompression (`6.1 ms` / `12+ GB/s` effective on `73 MB` OpenSSH).
- **Single binary, 0 crates, 0 hardcoded formats/regexes**, streaming bounded-RAM framing (`< 350 MB` RAM on 30 GB files), `--fast`/`--max` presets, and `stdin`/`stdout` pipes.

---

## Build & Usage

```bash
# Build (Rust stdlib only, zero external crates)
RUSTFLAGS="-C target-cpu=native" cargo build --release

# Compress (--max default, or --fast for ~15-22 MB/s)
laclog c server.log server.lacl
laclog --fast c server.log server.lacl

# Unix pipes
cat server.log | laclog --fast c - - > server.lacl
laclog d server.lacl - | head -n 5

# Decompress (built-in SHA-256 verification)
laclog d server.lacl server.restored.log

# Index-less compressed search
laclog count "POSSIBLE BREAK-IN" ssh.lacl
laclog grep  "ERROR" app.lacl

# Round-trip SHA-256 benchmark
laclog bench server.log events.ndjson
```

---

## Benchmarks (17/17 SHA-256 Verified)

### Complete 16/16 Official LogHub Suite (`65.534 GB`, `378.8M` lines) + GitHub Archive NDJSON

Baseline ratios (`gzip`, `LogShrink`, `Denum`, `LogFold`) are cited verbatim from `LogFold` (ICSE 2026, `arXiv:2603.20618`, Table 2). `laclog` measured live (14 sets `<= 3 GB` on 4-core Windows desktop; `Windows` on 2-vCPU Linux Xeon; `Thunderbird` on 8-vCPU Linux Xeon).

| Dataset | Raw | `gzip` | `LogShrink` (ICSE'24) | `Denum` (2025) | `LogFold` (ICSE'26) | **`laclog`** | Comp Size | vs `LogFold` | C / D (MB/s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Android | 192.27 MB | 7.74x | 21.86x | 32.49x | 32.72x | **40.18x** | 4.78 MB | +22.8% | 10.7 / 29.5 |
| Apache | 5.14 MB | 21.31x | 55.94x | 58.52x | 57.81x | **70.39x** | 73.0 KB | +21.8% | 5.1 / 36.7 |
| BGL | 743.19 MB | 12.93x | 42.39x | 41.80x | 51.02x | **54.82x** | 13.56 MB | +7.5% | 9.1 / 34.5 |
| Hadoop | 48.60 MB | 20.49x | 60.09x | 78.55x | 90.97x | **103.27x** | 470.6 KB | +13.5% | 5.8 / 35.7 |
| HDFS | 1,577.98 MB | 10.64x | 27.32x | 25.67x | 25.22x | **29.48x** | 53.52 MB | +16.9% | 12.5 / 80.3 |
| HealthApp | 23.53 MB | 10.96x | 39.07x | 44.47x | 56.56x | **56.82x** | 414.1 KB | +0.5% | 4.9 / 22.4 |
| HPC | 33.55 MB | 11.26x | 35.88x | 45.28x | **46.95x** | 45.50x | 737.5 KB | -3.1% | 4.1 / 27.3 |
| Linux | 2.35 MB | 11.23x | 29.25x | 30.45x | 31.51x | **37.56x** | 62.6 KB | +19.2% | 4.0 / 23.5 |
| Mac | 16.88 MB | 11.73x | 39.86x | 40.79x | 49.40x | **61.91x** | 272.6 KB | +25.3% | 5.0 / 28.1 |
| OpenSSH | 73.42 MB | 16.83x | 103.18x | 101.65x | 96.76x | **125.43x** | 585.3 KB | +29.6% | 10.3 / 59.2 |
| OpenStack | 61.44 MB | 12.16x | 22.16x | 22.24x | 20.39x | **28.05x** | 2.19 MB | +37.6% | 8.5 / 53.4 |
| Proxifier | 2.54 MB | 15.72x | 27.03x | 27.29x | 29.14x | **33.99x** | 74.8 KB | +16.7% | 4.9 / 10.2 |
| Spark | 2,941.22 MB | 17.83x | 59.74x | 59.47x | 59.88x | **62.76x** | 46.86 MB | +4.8% | 8.0 / 42.3 |
| Thunderbird | 31,788.30 MB | 16.46x | 48.43x | 63.82x | 67.69x | **99.85x** | 318.36 MB | +47.5% | 25.2 / 94.5 |
| Windows | 28,012.70 MB | 17.80x | 456.30x | 481.35x | 570.55x | **604.95x** | 46.31 MB | +6.0% | 11.6 / 46.6 |
| Zookeeper | 10.43 MB | 25.98x | 116.98x | 135.25x | 145.74x | **165.39x** | 63.0 KB | +13.5% | 7.0 / 40.6 |
| **16/16 Mean** | **65.53 GB** | 15.07x | 74.09x | 80.57x | 89.52x | **101.27x** | **488.33 MB** | **+13.1% (15/16)** | — |
| **16/16 GeoMean** | — | 14.37x | 49.57x | 54.53x | 58.28x | **68.08x** | — | **+16.8%** | — |
| **16/16 Weighted** | — | 16.72x | 76.41x | 94.02x | 99.76x | **134.20x** | **-168.6 MB** | **-25.7% bytes** | — |
| GHArchive NDJSON | 30.01 MB | 6.86x | — | — | — | **25.72x** | 1.17 MB | +40.7% vs `xz -9e` | 5.1 / 35.6 |

With `--fast`: `OpenSSH` `110.37x @ 14.9 MB/s`, `GHArchive NDJSON` `23.29x @ 21.3 MB/s`.

### Multi-Domain Tests (Same Binary, Zero Format Hardcoding)

Measured on realistic synthetic corpora (`3/3` SHA-256 PASS):

| Corpus | Raw | `gzip -9` | `xz -9e` | `laclog --fast` | **`laclog --max`** | vs `xz -9e` |
|---|---:|---:|---:|---:|---:|---:|
| Financial Ticks CSV (350K rows, 120 symbols) | 24.66 MB | 5.25x | 8.32x (0.4 MB/s) | 16.30x (2.7 MB/s) | **17.87x** (2.0 / 16.6 MB/s) | **+114.9%** (5x faster) |
| Genomics VCF v4.2 (180K variants) | 21.63 MB | 4.15x | 6.36x (0.9 MB/s) | 8.99x (2.5 MB/s) | **9.43x** (2.2 / 14.7 MB/s) | **+48.3%** (2.4x faster) |
| K8s / OTel Audit NDJSON (32K events) | 23.35 MB | 10.56x | 14.38x (1.1 MB/s) | 18.75x (15.4 MB/s) | **19.02x** (12.2 / 31.1 MB/s) | **+32.2%** (11x faster) |

---

## Architecture

1. **Header & Schema Induction:** Block-wide header factorization (`SpacePad` tolerant) + one-shot delimiter-skeleton `OR-Cluster` slot promotion.
2. **MDL Relational Column Codecs:** 20 codecs including `CONST`, byte-split `INT_D16`/`D32`, entity-keyed co-variate deltas (`IP -> port`, `symbol -> price`), column equality copy-with-exceptions (`COL_EQ_PREV`), functional dependency dictionaries (`COL_DICT_KEYED`), binary dictionary packing (hex, IPv4, `Prefix+i64`), digit-skeleton sub-splitting, and fused/epoch-synced fractional clocks (`HH:MM:SS.frac`).
3. **Cross-Schema Shared Entity Pools:** Vocabulary-overlap pooling across templates with bit-packed active-session windowed prediction.
4. **Recursive NDJSON Codec:** Automatic per-block JSON detection with path-scoped schemas, LCP/LCS stripping, and 32-slot record-local entity back-references.
5. **Backend Coder:** Pure-Rust `lc=3` optimal-DP LZMA (`HC4+H3+H2` chains, reverse bit-tree `pos_decoders`/`dist_align`) competing strictly non-negatively with an Order-1/Order-2 arithmetic context mixer.

---

## License & Commercial Use

- **Open Source:** GNU **AGPL-3.0** ([LICENSE](LICENSE)).
- **Pro Pack (\$29) & Commercial Licenses (\$149 Indie / \$499/yr Enterprise):** Pre-built binaries, SHA-256 archival/audit scripts, `logrotate` config, and permissive proprietary licensing → **[Buy on Polar.sh](https://polar.sh/checkout/polar_c_sQUvVtYiUxtf7IQheoGPCPjLJVPabTMBQFTKs1xPE46)** (details in [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).
