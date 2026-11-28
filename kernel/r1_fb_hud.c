/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_fb_hud.c — Safe, Optional Boot-EFI / Panic-Only Framebuffer HUD.
 *
 * Production safety rule (Requirement #6):
 *   Once amdgpu (or i915/xe/nouveau/nvidia/radeon) takes ownership of display
 *   scanout, direct writes to the boot efifb/simpledrm aperture are invisible
 *   or hazardous. This module:
 *     1. Auto-detects EFI/VESA 32-bit LFB from screen_info at module init.
 *     2. Checks loaded kernel modules (g->mod_snap) at init AND on every live
 *        module load/unload event. The instant amdgpu (or any hardware DRM GPU
 *        driver) is present, fb_hud_enabled is forced to 0.
 *     3. Renders a compact top-edge telemetry banner ONLY while efifb/simpledrm
 *        owns scanout (before amdgpu loads) OR during an explicit panic halt.
 *
 * Compiled with -fno-stack-protector (Host Mode safe).
 */
#include <linux/kernel.h>
#include <linux/io.h>
#include <linux/screen_info.h>
#include <linux/panic_notifier.h>

#include "r1_internal.h"

static bool g_panic_nb_registered;

static notrace bool str_eq_host(const char *a, const char *b)
{
	if (!a || !b)
		return false;
	while (*a && *b) {
		if (*a != *b)
			return false;
		a++;
		b++;
	}
	return (*a == '\0' && *b == '\0');
}

/* Return true if any hardware DRM GPU driver currently owns display scanout */
notrace bool r1_fb_hud_drm_active(const struct r1_global *g)
{
	static const char *const drm_mods[] = {
		"amdgpu", "radeon", "i915", "xe", "nouveau", "nvidia",
		"nvidia_drm", "vmwgfx", "virtio_gpu", "qxl", "bochs",
	};
	const struct r1_mod_snapshot *snap;
	u32 i, j;

	if (!g || !g->mod_snap)
		return false;
	snap = g->mod_snap;
	for (i = 0; i < snap->count && i < R1_MAX_MOD_SNAPSHOT; i++) {
		const char *name = snap->mods[i].name;
		for (j = 0; j < ARRAY_SIZE(drm_mods); j++) {
			if (str_eq_host(name, drm_mods[j]))
				return true;
		}
	}
	return false;
}

notrace void r1_fb_hud_refresh_state(struct r1_global *g)
{
	if (!g)
		return;
	if (!g->fb_va || !g->fb_hud_auto) {
		g->fb_hud_enabled = 0;
		return;
	}
	/* Strictly disable boot efifb writes whenever amdgpu/DRM owns scanout (unless panic halt) */
	if (r1_fb_hud_drm_active(g) && !g->fb_in_panic)
		g->fb_hud_enabled = 0;
	else
		g->fb_hud_enabled = 1;
}

/* Draw a solid top status strip + minimal 5-pixel indicator blocks (bounds-checked, zero alloc) */
notrace void r1_fb_hud_on_event(struct r1_global *g, const struct r1_event_uapi *ev)
{
	u32 color, y, x, bar_h = 8, max_x;

	if (!g || !ev || !g->fb_va || g->fb_bpp != 32)
		return;

	r1_fb_hud_refresh_state(g);
	if (!g->fb_hud_enabled)
		return;

	switch (ev->action) {
	case R1_ACT_PATCH_BYTES:   color = 0x0022C55EU; break; /* Emerald green: healed */
	case R1_ACT_AUDIT_ONLY:    color = 0x00F59E0BU; break; /* Amber: audit */
	case R1_ACT_HALT_FOR_DUMP: color = 0x00EF4444U; break; /* Red: refused/halted */
	case R1_ACT_NPF_VIOLATION: color = 0x00A855F7U; break; /* Purple: NPT trap */
	default:                   return;
	}

	if (bar_h > g->fb_height)
		bar_h = g->fb_height;
	max_x = g->fb_width;
	if (max_x > 4096U)
		max_x = 4096U;

	for (y = 0; y < bar_h; y++) {
		u64 row_off = (u64)y * g->fb_stride;
		u32 *row;

		if (row_off + (u64)max_x * 4ULL > g->fb_size)
			break;
		row = (u32 *)((u8 *)g->fb_va + row_off);
		for (x = 0; x < max_x; x++)
			row[x] = color;
	}
}

static int r1_panic_notify(struct notifier_block *nb, unsigned long event, void *buf)
{
	struct r1_event_uapi ev;
	(void)nb; (void)event; (void)buf;

	/* On panic halt (only when NOT virtualized, or via shadow pointer), tint top bar red */
	if (!g_r0_ctl.active && g_r1 && g_r1->fb_va && g_r1->fb_hud_auto) {
		g_r1->fb_in_panic = 1;
		memset(&ev, 0, sizeof(ev));
		ev.action = R1_ACT_HALT_FOR_DUMP;
		r1_fb_hud_on_event(g_r1, &ev);
	}
	return NOTIFY_DONE;
}

static struct notifier_block g_panic_nb = {
	.notifier_call = r1_panic_notify,
	.priority = 50,
};

void r1_fb_hud_init(struct r1_global *g)
{
	const struct screen_info *si;
	u64 base;
	u32 width, height, stride, bpp;
	u64 size;

	if (!g)
		return;
	g->fb_hud_auto = 1;
	g->fb_hud_enabled = 0;
	g->fb_in_panic = 0;
	g->fb_va = NULL;

	si = (const struct screen_info *)r1_kallsyms_lookup("screen_info");
	if (!si)
		return;

	if (si->orig_video_isVGA != VIDEO_TYPE_EFI &&
	    si->orig_video_isVGA != VIDEO_TYPE_VLFB)
		return;

	base = (u64)si->lfb_base;
#ifdef VIDEO_CAPABILITY_64BIT_BASE
	if (si->capabilities & VIDEO_CAPABILITY_64BIT_BASE)
		base |= ((u64)si->ext_lfb_base << 32);
#endif
	width  = si->lfb_width;
	height = si->lfb_height;
	stride = si->lfb_linelength;
	bpp    = si->lfb_depth;

	if (!base || width < 320 || height < 200 || bpp != 32 || stride < width * 4U)
		return;

	/* Map only the top 64 KiB strip (<=16 rows @ 4K) — never waste vmalloc space */
	size = min_t(u64, (u64)stride * 16ULL, 256ULL * 1024ULL);
	g->fb_va = ioremap_wc(base, size);
	if (!g->fb_va)
		return;

	g->fb_pa     = base;
	g->fb_size   = size;
	g->fb_width  = width;
	g->fb_height = height;
	g->fb_stride = stride;
	g->fb_bpp    = bpp;

	r1_fb_hud_refresh_state(g);
	if (atomic_notifier_chain_register(&panic_notifier_list, &g_panic_nb) == 0)
		g_panic_nb_registered = true;

	pr_info("ring1_surgeon: boot LFB detected (%ux%ux%u @ 0x%llx), fb_hud=%s (auto-disabled under amdgpu/DRM)\n",
		width, height, bpp, (unsigned long long)base,
		g->fb_hud_enabled ? "active(efifb/simpledrm)" : "disabled(DRM-active)");
}

void r1_fb_hud_exit(struct r1_global *g)
{
	if (g_panic_nb_registered) {
		atomic_notifier_chain_unregister(&panic_notifier_list, &g_panic_nb);
		g_panic_nb_registered = false;
	}
	if (g && g->fb_va) {
		iounmap(g->fb_va);
		g->fb_va = NULL;
		g->fb_hud_enabled = 0;
	}
}
