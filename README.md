# DrOzzy — Production Ring -1 AMD SVM Kernel Surgeon

[![License: GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-blue.svg)](LICENSE)

**DrOzzy (`ring1-kernel-surgeon`)** is a production-ready, negligible-overhead, full-SMP **Ring -1 AMD SVM hypervisor** packaged as a CachyOS/Arch DKMS kernel module + userspace control plane (`surgeonctl`, `surgeond`). It sits transparently underneath Linux on AMD Zen 4/5 laptops (targeted at **Framework Laptop 13 — AMD Ryzen AI 9 HX 370 / Strix Point, 128 GiB DDR5, CachyOS Linux 7.3+**) to detect, triage, and safely live-repair fatal Ring 0 kernel faults on the fly — without rebooting, without stealing CPU cores, and without intercepting hot-path `#PF` demand paging.

Derived from and hardened well beyond the bare-metal PoC at [`alesha-pro/llm.asm/04-ring1-kernel-surgeon`](https://github.com/alesha-pro/llm.asm/tree/main/04-ring1-kernel-surgeon).

## Key Production Capabilities

- **Full-SMP Late-Launch AMD SVM (All 24 Logical CPUs):** Zero core stealing (`nr_cpus=1` eliminated), zero spin-polling idle APs, full support for Strix Point's non-contiguous APIC IDs (`0..7`, `16..31`).
- **Zero-VMEXIT `#PF` Fast Path:** Normal userspace/kernel page faults, COW, and `_ASM_EXTABLE` probes incur **0 `#VMEXIT`s**. Only unhandled fatal Ring 0 `#PF`s escalate via `ftrace` (`page_fault_oops`) -> `VMMCALL` into Ring `-1` with real kernel context (`pt_regs`, `CR2`, `preempt_count`, locks, `kallsyms`, module info, `dmesg` tail).
- **Dynamic Full-Address-Space 4-Level NPT (128+ GiB & >4 GiB MMIO):** 1 GiB `PDPE1GB` huge pages splitting cleanly to 2 MiB and 4 KiB only around Ring `-1` private code, data, VMCB, HSAVE, MSRPM, stacks, NPT tables, and `.r1m` model pages (all marked `Present=0` in NPT).
- **Negligible Steady-State Overhead:** Uses `VMCB_CLEAN`, `NRIP_SAVE`, `DECODEASSISTS`, `V_VMSAVE_VMLOAD`, `VGIF`, `FLUSHBYASID`, and 1 GiB NPT pages.
- **Two-Tier Fault Triage & SMP-Safe Live Patching:**
  - **Tier 0 (<1 ms, always available):** Complete x86-64 decoder (`REX`/`VEX`/`EVEX`/`SIB`/`RIP`-rel) + strict static safety validator + non-overridable Ring `-1` safety policy (protecting `btrfs`, `nvme`, `ext4`, `mm`, `sched`, spinlocks, IRQ/NMI contexts) + CET/RWX-safe alias-PTE SMP-quiesced patching with full **Patch Ledger & Rollback**.
  - **Tier 1 (Optional `.r1m` LLM):** Dynamically loaded NPT-isolated quantized LLM weights with on-demand NMI SMP AVX2/FMA parallel matmul and full Zen 5 AVX-512 `XCR0` `XSAVE`/`XRSTOR` isolation.
- **Laptop-Ready Lifecycle:** Clean `s2idle` / S3 / S4 hibernation (`pm_notifier` + `syscore`), CPU hotplug (`cpuhp`), and one-command KVM coexistence (`surgeonctl pause-for-kvm` / `resume`).
- **Operating Modes:** `audit` (safe default on first install), `enforce`, and `strict-pf` (optional hardware `#PF` diagnostic mode).

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Detailed hypervisor, NPT, fault-escalation, SMP quiescing, and safety policy design.
- [INSTALL_CACHYOS.md](INSTALL_CACHYOS.md) — Exact CachyOS DKMS/`PKGBUILD` install, verification, KVM coexistence, and emergency rollback commands.
- [BENCHMARKS.md](BENCHMARKS.md) — Measured nested-SVM VMEXIT rates and performance overhead (OFF vs ON).

## Quick Build & Test (Safe — Runs Entirely in Userspace & Nested QEMU/KVM)

```bash
# 1. Build host unit tests, userspace tools, and DKMS kernel module
make all

# 2. Run host unit test suite (decoder, validator, policy, NPT, .r1m LLM)
make test-unit

# 3. Run full automated nested-SVM SMP test suite in QEMU/KVM (8 vCPUs, 6 GiB RAM)
make test-nested

# 4. Run full nested-SVM performance benchmark suite (hypervisor OFF vs ON)
make bench-nested
```
