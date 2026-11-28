# Installing DrOzzy on CachyOS (Framework Laptop 13 — AMD Ryzen AI 9 HX 370)

This guide covers building, installing, verifying, operating, and cleanly uninstalling **DrOzzy** (`ring1_surgeon.ko` + `surgeonctl` + `surgeond`) on CachyOS (`linux-cachyos`, Limine UEFI bootloader, Btrfs root, Radeon 890M `amdgpu`, `s2idle`/S4 sleep).

> **Zero Bootloader Risk:** DrOzzy runs as a late-launch DKMS kernel module — it **never modifies `/boot` or Limine**, preserves UEFI Runtime Services, KASLR, Btrfs, Radeon 890M DRM, USB4, NVMe, and `s2idle`/S4 sleep, and defaults to **non-mutating `audit` mode** on first install.

---

## 1. Prerequisites

Ensure your CachyOS kernel headers, DKMS, and Clang/LLD (matching `linux-cachyos`) are installed:

```bash
sudo pacman -S --needed dkms base-devel linux-cachyos-headers clang lld
```

Verify AMD SVM is enabled in BIOS (BIOS 03.04 on Framework Laptop 13 has SVM enabled by default):

```bash
grep -oE '\b(svm|npt|nrip_save|vmcb_clean|pdpe1gb|vgif)\b' /proc/cpuinfo | sort -u
```

---

## 2. Build & Install the DKMS Package

Clone (or `cd` into) this repository and install with `makepkg`:

```bash
git clone https://github.com/fluxism/DrOzzy.git
cd DrOzzy/packaging/arch
makepkg -si
```

This installs:
- DKMS module sources under `/usr/src/ring1-surgeon-1.0.0/` (automatically rebuilt by `dkms` on every `linux-cachyos` rolling update)
- `/usr/bin/surgeonctl` (CLI control plane) and `/usr/bin/surgeond` (telemetry & policy daemon)
- `/etc/ring1-surgeon.conf` (default: `mode = audit`, denylist protects `btrfs`, `nvme`, `ext4`, `xfs`, `mm`, `sched`, `amdgpu`, etc.)
- `/usr/lib/systemd/system/ring1-surgeon.service`
- `/usr/lib/initcpio/{install,hooks}/ring1-surgeon` (opt-in early-boot mkinitcpio hook)

---

## 3. Start & Verify Across All 24 Threads (Non-Contiguous APIC IDs `0..7` & `16..31`)

Enable and start the service (loads `ring1_surgeon.ko` in `audit` mode and starts `surgeond`):

```bash
sudo systemctl enable --now ring1-surgeon.service
sudo surgeonctl status
```

Expected output highlights:
- `State            : ACTIVE (Ring -1)`
- `Mode             : audit`
- `CPUs Virtualized : 24 / 24 online`
- `NPT              : 512 GiB+ mapped, ... private 4 KiB pages isolated` (covers full 128 GiB DDR5 + >4 GiB PCIe/Radeon 890M MMIO BARs)
- `VMEXITs          : ... pf=0 ... nmi=0` (0-VMEXIT `#PF` fast path active)
- `fb_hud_enabled   : 0` when `amdgpu` owns display scanout (never writes over Radeon 890M DRM)

View live daemon telemetry in `journalctl`:

```bash
journalctl -u ring1-surgeon.service -f
```

---

## 4. Operating Modes & Policy Control

| Command | Effect |
|---|---|
| `sudo surgeonctl mode audit` | Default safe mode: intercept, diagnose, validate, log JSON; **never patches `.text`** |
| `sudo surgeonctl mode enforce` | Active SMP-quiesced live-repair within Ring `-1` hard safety gates & denylist |
| `sudo surgeonctl events` | Inspect Ring `-1` fault event ring buffer (`--json` supported) |
| `sudo surgeonctl patches` | Inspect live patch ledger (original bytes, patched bytes, RIP, symbol) |
| `sudo surgeonctl rollback <id \| --all>` | Atomically restore original `.text` bytes across all cores |
| `sudo surgeonctl policy show` | Inspect active allowlist/denylist and safety flags |
| `sudo systemctl reload ring1-surgeon.service` | Live-reload `/etc/ring1-surgeon.conf` via `SIGHUP` |

---

## 5. KVM / QEMU Coexistence (`pause-for-kvm` / `resume`)

Linux 6.12+ (including CachyOS 7.3+) enables `kvm.enable_virt_at_load=Y` by default, which causes idle `kvm_amd` to hold `EFER.SVME=1` at boot. This package installs `/usr/lib/modprobe.d/ring1-surgeon.conf` with `options kvm enable_virt_at_load=0` (and `ring1-surgeon.service` automatically unloads idle `kvm_amd` if active before reboot).

Because AMD SVM allows one active hypervisor per logical CPU at a time, pause Ring `-1` transparently before starting KVM/QEMU VMs and resume afterward — no reboot required:

```bash
sudo surgeonctl pause-for-kvm
sudo modprobe kvm_amd   # only needed if kvm_amd was unloaded prior to reboot
# ... run QEMU / libvirt / virt-manager normally ...
sudo surgeonctl resume
```

---

## 6. Optional Tier 1 Bare-Metal `.r1m` LLM Weights

By default, DrOzzy operates with **Tier 0 deterministic <1 ms triage** (zero model memory required). To enable the upstream PoC's base model (**OpenBMB `MiniCPM5-2B` `Q4_K_M`**, ~1.67 GiB in NPT-isolated `Present=0` RAM) with one command (zero extra Python dependencies required):

```bash
/usr/share/ring1-surgeon/tools/setup_minicpm5_r1m.sh --install
```

Or pack any custom/fine-tuned Llama/MiniCPM5 `Q4_K_M` GGUF + `tokenizer.json` manually:

```bash
python3 /usr/share/ring1-surgeon/tools/pack_r1model.py \
  --gguf /path/to/model-q4_k_m.gguf \
  --hf-dir /path/to/hf_dir_with_tokenizer_json \
  --out /tmp/model.r1m
sudo install -Dm640 /tmp/model.r1m /var/lib/ring1-surgeon/model.r1m
sudo surgeonctl model load /var/lib/ring1-surgeon/model.r1m
sudo surgeonctl status
```

To persist across reboots, set `model_path = /var/lib/ring1-surgeon/minicpm5-2b.r1m` in `/etc/ring1-surgeon.conf` (`--install` sets this automatically).

---

## 7. Optional Early-Boot `mkinitcpio` Integration & Emergency Bypass

If you want Ring `-1` active during early boot before rootfs mount, add `ring1-surgeon` to `HOOKS` in `/etc/mkinitcpio.conf` and regenerate initramfs (`sudo mkinitcpio -P`).

**Emergency Limine Boot Bypass:** Even with the early-boot hook enabled, pressing `e` in Limine and appending either `ring1_surgeon.disable=1` or `noring1` to the kernel command line completely skips Ring `-1` launch.

---

## 8. Clean Uninstall & Instant Rollback

```bash
# Immediate runtime teardown (devirtualizes all 24 CPUs back to bare-metal Ring 0):
sudo systemctl disable --now ring1-surgeon.service
sudo rmmod ring1_surgeon

# Complete package & DKMS removal:
sudo pacman -Rns ring1-surgeon-dkms
```
