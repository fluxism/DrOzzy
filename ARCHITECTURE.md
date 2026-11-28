# DrOzzy — Production Ring -1 AMD SVM Kernel Surgeon Architecture

## 1. Design Goals & Target Hardware

**DrOzzy (`ring1-kernel-surgeon`)** evolves the bare-metal Ring `-1` AMD SVM PoC (`04-ring1-kernel-surgeon`) into a production-grade, negligible-overhead, full-SMP late-launch AMD SVM hypervisor packaged as a CachyOS/Arch DKMS module + systemd control plane.

### Target Platform Profile
- **Platform:** Framework Laptop 13 (AMD Ryzen AI 300 Series / Strix Point, Zen 5 + Zen 5c, 12C/24T) and AMD Zen 4/5 laptops/workstations.
- **CPU Topology:** Supports arbitrary **non-contiguous APIC IDs** (e.g. `0..7` and `16..31` on Strix Point). Every per-CPU data structure is indexed strictly by Linux logical CPU ID (`0 .. nr_cpu_ids - 1`), never by APIC ID; LAPIC/x2APIC IPI delivery reads each CPU's hardware APIC ID from kernel topology metadata.
- **SVM Hardware Features Used:** `svm`, `npt`, `pdpe1gb`, `nrip_save`, `vmcb_clean`, `flushbyasid`, `decodeassists`, `v_vmsave_vmload`, `vgif`, `vnmi`, `v_spec_ctrl`, `x2apic`, `avx2`/`fma`/`f16c`, full `XSAVE`/`XRSTOR` (including Zen 5 AVX-512 `ZMM` / `XCR0` preservation).
- **Physical Memory:** Dynamic full-address-space 4-level AMD NPT covering 128+ GiB DDR5 RAM and >4 GiB PCIe/Radeon 890M MMIO BARs without any 4 GiB / 8 GiB ceiling.
- **OS & Kernel:** CachyOS rolling Linux `7.3.x-cachyos` (`PREEMPT_DYNAMIC`, `CONFIG_STRICT_KERNEL_RWX=y`, `CONFIG_KPROBES=y`, `CONFIG_FTRACE=y`, `CONFIG_PGTABLE_LEVELS=5`, Limine UEFI bootloader, Btrfs root, `s2idle` + S4 hibernation).

---

## 2. Why Late-Launch DKMS Instead of Replacing Limine

Replacing Limine with a custom Multiboot2 pre-boot hypervisor breaks UEFI Runtime Services, Radeon 890M initialization, NVMe/USB4 ACPI power management, KASLR, CachyOS rolling kernel updates, `s2idle`/S4 sleep, and one-command rollback.

Instead, DrOzzy launches as a **thin late-launch Ring `-1` hypervisor** (`ring1_surgeon.ko`):
1. Linux boots natively through Limine + UEFI with full hardware drivers, KASLR, and all 24 logical CPUs online.
2. `ring1_surgeon.ko` initializes per-CPU Ring `-1` isolated allocations (`VMCB`, `HSAVE`, `host_stack`, `xsave_area`), builds a shared dynamic 1 GiB/2 MiB/4 KiB AMD NPT with all Ring `-1` private pages unmapped (`Present=0`), and virtualizes every online logical CPU in-place via `on_each_cpu()`.
3. Linux continues executing with **all 24 logical CPUs intact**, zero core stealing, zero spin-polling idle APs, and clean on-demand devirtualization (`surgeonctl pause-for-kvm`, `rmmod`, `s2idle`, S4 hibernation, CPU offline).

---

## 3. Core Hypervisor Architecture (Ring `-1`)

```text
+-------------------------------------------------------------------------+
| Userspace (Ring 3): surgeonctl / surgeond / journald / notify-send      |
+-----------------------------------+-------------------------------------+
                                    | /dev/ring1_surgeon (ioctl)
+-----------------------------------v-------------------------------------+
| Linux Kernel (Ring 0, Guest Mode, ALL 24 CPUs):                         |
|  - Normal #PF / COW / mmap / _ASM_EXTABLE -> 0 VMEXITs (native Linux!)  |
|  - Fatal unhandled Ring 0 #PF -> ftrace hook on page_fault_oops()       |
|    gathers pt_regs, CR2, preempt_count, locks, kallsyms, module, dmesg  |
|    -> VMMCALL(R1_HC_ESCALATE_FAULT) into Ring -1                        |
|  - Lifecycle: cpuhp online/offline, PM notifier (s2idle/S4), syscore    |
+-----------------------------------+-------------------------------------+
                                    | Hardware #VMEXIT / VMMCALL
+-----------------------------------v-------------------------------------+
| DrOzzy Ring -1 Hypervisor (Host Mode, GIF=0, NPT-Isolated Private RAM): |
|  - Dynamic 4-level NPT (1 GiB PDPE1GB -> 2 MiB -> 4 KiB split around    |
|    Ring -1 code, data, VMCB, HSAVE, MSRPM, stacks, NPT, .r1m, KV arena) |
|  - Minimal intercepts: VMRUN, VMMCALL, SHUTDOWN, MSR_EFER/SVM MSRs,     |
|    CPUID, rare fatal hardware exceptions (#DE, #UD, #DF), NMI rendezvous|
|  - VMCB_CLEAN + NRIP_SAVE + V_VMSAVE_VMLOAD + VGIF + FLUSHBYASID        |
|  - Tier 0 Fast-Path Surgeon + Complete x86-64 Decoder + Static Verifier |
|  - Hard Safety Policy (non-overridable in Ring -1)                      |
|  - Optional Tier 1 .r1m LLM Engine (on-demand NMI SMP matmul + full     |
|    Zen 5 XCR0/AVX-512 XSAVE/XRSTOR isolation)                           |
|  - CET/RWX-safe alias-PTE SMP-quiesced live patcher + Patch Ledger      |
|  - Lock-free Ring -1 Telemetry Event Ring Buffer                        |
+-------------------------------------------------------------------------+
```

### 3.1 Minimal VMEXIT Fast Path & Zero-VMEXIT `#PF`
| Event | Default Mode (`audit` / `enforce`) | `strict-pf` Diagnostic Mode |
|---|---|---|
| Normal `#PF` (userspace, demand paging, COW, `_ASM_EXTABLE`) | **0 VMEXITs** (hardware `#PF` intercept bit = `0`) | Hardware `#PF` intercept (`bit 14 = 1`); fast re-inject for `CPL=3` / non-NULL / `_ASM_EXTABLE` |
| Unhandled fatal Ring 0 `#PF` | `ftrace` (`IPMODIFY`) at `page_fault_oops()` -> gathers real kernel context -> `VMMCALL` into Ring `-1`; on `PATCHED`, redirects return IP to clean return stub before `oops_begin()` | Handled directly on hardware `#PF` VMEXIT |
| `#DE` (vec 0), `#UD` (vec 6), `#DF` (vec 8) | Hardware VMCB intercept (near-0 Hz steady state); `CPL=3`, `WARN_ON` (`__bug_table`), and `_ASM_EXTABLE` fast-delegated (`PASS_TO_LINUX`) | Same |
| `CPUID` | Hide `SVM` (`0x80000001 ECX[2]=0`), advertise `"Ring1Surgeon"` on leaf `0x40000000` | Same |
| `MSR` (`MSRPM`) | Intercept ONLY `MSR_EFER` (hide `SVME`, preserve `SVME` on write), `MSR_VM_CR`, `MSR_VM_HSAVE_PA` | Same |
| `VMCB_CLEAN` | Keep all clean bits (`0x1FFF`) set; clear only modified bit(s) | Same |

### 3.2 Dynamic Full-Address-Space NPT & Isolation
- Maps full physical address space (`>= 512 GiB` via 1 GiB `PDPE1GB` entries, dynamically extended for any `iomem_resource` / PCIe BAR / `max_pfn` above 512 GiB; fallback to 2 MiB if `PDPE1GB` unavailable).
- Every NPT entry uses WB memory type (`P|W|U`) and preserves guest `MSR_IA32_CR_PAT` in `vmcb->save.g_pat`, so DDR5 WB, Radeon 890M WC VRAM, and MMIO UC attributes remain 100% native.
- Ring `-1` private pages (`VMCB`, `HSAVE`, `MSRPM`, `host_stack`, `xsave_area`, NPT table pages, `.r1.text` isolated code pages, Ring `-1` global state/ledger/ring buffer, and loaded `.r1m` model + KV arena pages) are split down `1 GiB -> 2 MiB -> 4 KiB` and marked **`Present=0`** in NPT.
- Any Ring 0 read/write/execute attempt on a private page triggers hardware `#NPF` (`VMEXIT_NPF = 0x400`), which Ring `-1` logs in its event ring, increments `npf_violations`, preserves page integrity, and injects `#GP(0)` to Ring 0.

### 3.3 4-Level & 5-Level Guest Page-Table Walking (>4 GiB Safe)
- `guest_gva_to_gpa()` checks `vmcb->save.cr4 & CR4_LA57` to support both 4-level and 5-level (`CONFIG_PGTABLE_LEVELS=5`) Linux paging.
- Removes the upstream `< 4 GiB` GPA cap completely by reading guest page table entries via Ring `-1` physical-to-virtual translation (host direct map / temporary writable alias PTE) across the entire 48/52-bit physical address space.

### 3.4 SMP Quiescing & CET/RWX-Safe Live `.text` Patching
On a 24-core SMP machine with `CONFIG_STRICT_KERNEL_RWX=y` and Zen 5 `CET`:
1. Faulting CPU enters Ring `-1` and acquires the global Ring `-1` surgeon lock (concurrent fault storms safely join an active rendezvous instead of deadlocking).
2. Leader initiates a Ring `-1` **NMI rendezvous** via LAPIC/x2APIC ICR (addressing each online CPU by its exact hardware APIC ID, supporting non-contiguous Strix Point APIC IDs). All other CPUs trap `VMEXIT_NMI` into Ring `-1` (even if `IF=0` or holding a spinlock) and wait at a Ring `-1` barrier.
3. Leader patches the faulting instruction bytes (including instructions straddling a 4 KiB page boundary) through a pre-allocated **dedicated Ring `-1` writable alias PTE** (`invlpg` + write + clear PTE + `invlpg`) — never clearing `CR0.WP` (100% Zen 5 `CR4.CET`-safe) and bypassing both guest RO `.text` and direct-map RO aliases.
4. Leader records `(rip_gva, rip_gpa, orig_bytes, patch_bytes, len, symbol, event_id)` in the Ring `-1` **Patch Ledger** (supporting full atomic `rollback`).
5. All quiesced CPUs execute a serializing barrier + ASID TLB flush (`tlb_control = TLB_CONTROL_FLUSH_ASID`) before resuming `VMRUN`.

---

## 4. Two-Tier Fault Triage & Hard Safety Policy

### Hard Safety Policy (Enforced Unconditionally in Ring `-1`)
- **`PASS_TO_LINUX`:** `CPL=3`, `_ASM_EXTABLE` fixup present, `BUGFLAG_WARNING` (`WARN_ON*`), benign early probes.
- **`HALT_FOR_DUMP` (safe handoff to Linux oops/kdump, or freeze if hard-halt policy configured):**
  - `lock_held=1` (`preempt_count` non-zero or `RFLAGS.IF=0` in Ring 0)
  - `irq_ctx=1` or `nmi_ctx=1` (hard IRQ, softirq, or NMI context)
  - `stack_ok=0` (invalid/non-canonical `RSP` or stack guard violation)
  - `obs_complete=0` (incomplete translation/decode)
  - `side_effect=1` or `#DF` or non-warning `BUG()`
  - Fault in critical denylisted subsystem (`btrfs`, `nvme`, `ext4`, `xfs`, `mm`, `sched`, `dm_mod`, `md_mod`, `rcu`, `locking`)
- **`PATCH_BYTES`:** Permitted ONLY in `enforce` mode after passing every safety gate and the strict static x86-64 patch validator.

### Tier 0 — Deterministic Fast-Path Surgeon (<1 ms, always available)
- Complete x86-64 decoder (legacy prefixes, `REX`, `VEX2/3`, `XOP`, `EVEX`, ModRM, SIB, RIP-relative, displacements/immediates, 1/2/3-byte opcodes).
- Strict static validator rejecting control-flow transfers (`JMP`/`Jcc`/`CALL`/`RET`/`IRET`/`SYSCALL`/`INT*`), privileged/system/IO/SVM instructions (`CLI`/`STI`/`HLT`/`WRMSR`/`CR`/`DR`), stack mutations (`PUSH`/`POP`/`RSP` writes), `LOCK` prefixes, and memory writes.
- Deterministic recoveries:
  - `#DE` (`DIV`/`IDIV`): exact-length zero-quotient sequence (`xor eax, eax` / `xor al, al` + NOP pad, `RDX=0`).
  - `#UD` (non-`BUG_ON`/`WARN_ON` `ud2`/`ud1`/`ud0`): exact-length NOP sled.
  - `#PF` NULL/low-address store (`CR2 < 0x10000`): exact-length NOP sled.
  - `#PF` NULL/low-address register load (`CR2 < 0x10000`): exact-length zero-register load (`mov r32, 0` or `xor r32, r32` + NOP pad).

### Tier 1 — Optional Bare-Metal `.r1m` LLM Engine
- Dynamically loaded from `/var/lib/ring1-surgeon/*.r1m` into NPT-isolated (`Present=0`) kernel memory with strict header/offset/bounds verification.
- Uses on-demand NMI rendezvous workers across all online CPUs for parallel AVX2+FMA+F16C Q4_K/Q6_K matmul, surrounded by full Zen 5 `XCR0`-aware `XSAVE`/`XRSTOR` (preserving AVX-512 `ZMM0..31` and `k0..7`).
- Every LLM proposal passes through the identical hard safety policy and static validator; falls back cleanly to Tier 0 when no model is loaded.

---

## 5. Laptop Lifecycle, Telemetry & Control Plane

- **Sleep & Hotplug:** `register_pm_notifier()` devirtualizes all CPUs on `PM_SUSPEND_PREPARE`/`PM_HIBERNATION_PREPARE` (`s2idle`, S3, S4) and re-virtualizes on `PM_POST_SUSPEND`/`PM_POST_HIBERNATION`; `cpuhp` hooks track CPU offline/online; `register_syscore()` guarantees clean devirtualization on S3/S4/shutdown/kexec.
- **KVM Coexistence:** `surgeonctl pause-for-kvm` cleanly devirtualizes all CPUs (releasing `EFER.SVME`) while preserving configuration, ledger, and loaded `.r1m` model; `surgeonctl resume` re-enters Ring `-1`.
- **Display Safety:** Never writes blindly to boot `efifb` when `amdgpu` DRM owns scanout; primary telemetry flows through the lock-free Ring `-1` ring buffer -> `/dev/ring1_surgeon` -> `surgeond` -> `journald` JSON logs + desktop notifications, with optional framebuffer HUD restricted strictly to `efifb`/`simpledrm` or panic halt.
