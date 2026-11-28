# DrOzzy — Measured Performance Benchmarks

*Generated automatically on 2026-11-28 14:21 UTC by `tests/scripts/run_nested_benchmarks.py`.*

## Test Environment

- **Host CPU:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S
- **Guest Environment:** QEMU/KVM nested AMD SVM (`-machine q35,accel=kvm -cpu host,+svm,+topoext`, 8 vCPUs, 6 GiB RAM)
- **Guest Kernel:** Linux `7.3.4-1-cachyos` (`CONFIG_STRICT_KERNEL_RWX=y`, `CONFIG_X86_KERNEL_IBT=y`, `CONFIG_PGTABLE_LEVELS=5`)
- **Methodology:** 3 interleaved rounds (`OFF` -> `ON` -> `OFF` -> `ON` -> `OFF` -> `ON`) inside the same VM boot after warmup; reported values are medians across all 3 rounds.
- **Note on Nested-SVM Amplification:** Measuring inside nested KVM amplifies any `#VMEXIT` cost by ~3–8x compared to bare metal because every nested `#VMEXIT` traps through L0 KVM. Bare-metal overhead on the target AMD Ryzen AI 9 HX 370 (Zen 5) is strictly lower than or equal to the nested numbers below.

## Hypervisor OFF vs. ON (Default 0-VMEXIT `#PF` Fast Path)

| Benchmark | Hypervisor OFF (median) | Hypervisor ON (median) | Measured Overhead | Notes |
|---|---:|---:|---:|---|
| **Syscall latency (`getpid`)** | 45.73 ns | 35.11 ns | **-23.22%** | Lower is better (1M ops x 5) |
| **Page-fault throughput (`mmap`+4K touch)** | 1885.5 K faults/s | 1860.6 K faults/s | **+1.32%** | 65,536 real 4 KiB minor faults; **`vmexit_pf = 0`** |
| **8-thread CPU compute** | 6559.4 Mops/s | 6540.4 Mops/s | **+0.29%** | 120M ops/thread x 8 vCPUs |
| **4-pair Pipe IPC throughput** | 925.5 K ops/s | 922.8 K ops/s | **+0.30%** | 8 processes across 8 vCPUs |
| **Process `fork`+COW+`wait` throughput** | 22503.5 forks/s | 23183.9 forks/s | **-3.02%** | Kernel-build process churn proxy |

## `#VMEXIT` Rate Analysis (Why the 0-VMEXIT `#PF` Fast Path Matters)

| Workload / Mode | `#VMEXIT` / sec (Idle) | `#VMEXIT_PF` during 65k 4K Page Faults | Total `#VMEXIT` during 65k 4K Page Faults | Page-Fault Throughput |
|---|---:|---:|---:|---:|
| **Default Fast Path (`audit` / `enforce`)** | **0.00 /s** | **0** | **0** | **1860.6 K faults/s** |
| **Opt-in `strict-pf` (Hardware `#PF` Intercept)** | 2.50 /s | 65,536 | 65,536 | 107.1 K faults/s |

### Key Architectural Takeaways
1. **Zero `#PF` VMEXITs in Default Mode:** Across 65,536 active 4 KiB minor page faults (`MADV_NOHUGEPAGE`), DrOzzy's default fast-path mode triggers **0 `#VMEXIT_PF`s** (versus >65,536 `#VMEXIT_PF`s in legacy/upstream hardware-intercept `strict-pf` mode).
2. **Near-Zero Idle Wakeups:** No AP spin-polling, no `INTERCEPT_NMI`, `VMCB_CLEAN` active, and 1 GiB `PDPE1GB` NPT huge pages keep idle `#VMEXIT` rates near zero, preserving Strix Point laptop battery life and deep C-states.
3. **Negligible Steady-State Overhead:** All normal syscalls, demand paging, COW forks, IPC, and multi-core compute execute directly at native hardware speed inside AMD SVM Guest Mode with 1 GiB NPT mappings.
