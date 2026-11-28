/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_main.c — Module lifecycle, CPU hotplug (cpuhp), s2idle/S3/S4 sleep
 * (pm_notifier + syscore), and sysfs/chardev control entrypoints.
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/vmalloc.h>
#include <linux/cpuhotplug.h>
#include <linux/suspend.h>
#include <linux/syscore_ops.h>
#include <linux/version.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "r1_internal.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("DrOzzy / Ring -1 Kernel Surgeon");
MODULE_DESCRIPTION("Production full-SMP late-launch AMD SVM Ring -1 Kernel Surgeon hypervisor");
MODULE_VERSION("1.0.0");

static unsigned int start_mode = R1_MODE_AUDIT;
module_param(start_mode, uint, 0444);
MODULE_PARM_DESC(start_mode, "Initial operating mode: 0=audit (default), 1=enforce, 2=strict-pf");

static bool disable;
module_param(disable, bool, 0444);
MODULE_PARM_DESC(disable, "Emergency bypass: set ring1_surgeon.disable=1 on kernel cmdline to skip Ring -1 launch");

struct r1_global *g_r1;
struct r1_ring0_ctl g_r0_ctl;
DEFINE_MUTEX(g_r1_ctrl_lock);

static enum cpuhp_state g_cpuhp_state = CPUHP_INVALID;
static bool g_was_active_before_sleep;
static bool g_syscore_registered;
static bool g_pm_registered;

/* ============================================================================
 * CPU Hotplug Hooks (Online / Offline — supports chcpu & S3/S4 CPU bringup)
 * ============================================================================ */
static int r1_cpuhp_online(unsigned int cpu)
{
	if (!g_r0_ctl.active)
		return 0;
	/* This CPU is newly online (NPT OFF on this CPU until launch_asm!) */
	return r1_virtualize_cpu_local(cpu);
}

static int r1_cpuhp_offline(unsigned int cpu)
{
	r1_devirtualize_cpu_local(cpu);
	return 0;
}

/* ============================================================================
 * Sleep / Hibernate / Shutdown Lifecycle (s2idle, S3, S4, kexec, reboot)
 * ============================================================================ */
static int r1_pm_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	(void)nb;
	(void)data;

	switch (action) {
	case PM_SUSPEND_PREPARE:
	case PM_HIBERNATION_PREPARE:
		mutex_lock(&g_r1_ctrl_lock);
		g_was_active_before_sleep = g_r0_ctl.active;
		if (g_was_active_before_sleep) {
			pr_info("ring1_surgeon: PM prepare -> cleanly devirtualizing all CPUs for sleep/hibernate\n");
			r1_devirtualize_all_cpus();
		}
		mutex_unlock(&g_r1_ctrl_lock);
		break;

	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
		mutex_lock(&g_r1_ctrl_lock);
		if (g_was_active_before_sleep && !g_r0_ctl.active) {
			int rc = r1_virtualize_all_cpus();
			pr_info("ring1_surgeon: PM resume -> re-virtualized all CPUs (rc=%d)\n", rc);
		}
		g_was_active_before_sleep = false;
		mutex_unlock(&g_r1_ctrl_lock);
		break;
	default:
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block g_pm_nb = {
	.notifier_call = r1_pm_notify,
	.priority = 100,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
static int r1_syscore_suspend(void *data)
{
	(void)data;
	if (g_r0_ctl.active) {
		g_was_active_before_sleep = true;
		r1_devirtualize_cpu_local(smp_processor_id());
		g_r0_ctl.active = false;
	}
	return 0;
}

static void r1_syscore_resume(void *data)
{
	(void)data;
	if (g_was_active_before_sleep && !g_r0_ctl.active) {
		if (r1_virtualize_cpu_local(smp_processor_id()) == 0)
			g_r0_ctl.active = true;
	}
}

static void r1_syscore_shutdown(void *data)
{
	(void)data;
	if (g_r0_ctl.active) {
		/* syscore runs on BSP with IRQs disabled; devirtualize local CPU directly */
		r1_devirtualize_cpu_local(smp_processor_id());
		g_r0_ctl.active = false;
	}
}

static const struct syscore_ops g_syscore_ops = {
	.suspend  = r1_syscore_suspend,
	.resume   = r1_syscore_resume,
	.shutdown = r1_syscore_shutdown,
};

static struct syscore g_syscore = {
	.ops = &g_syscore_ops,
};
#else
static int r1_syscore_suspend(void)
{
	if (g_r0_ctl.active) {
		g_was_active_before_sleep = true;
		r1_devirtualize_cpu_local(smp_processor_id());
		g_r0_ctl.active = false;
	}
	return 0;
}

static void r1_syscore_resume(void)
{
	if (g_was_active_before_sleep && !g_r0_ctl.active) {
		if (r1_virtualize_cpu_local(smp_processor_id()) == 0)
			g_r0_ctl.active = true;
	}
}

static void r1_syscore_shutdown(void)
{
	if (g_r0_ctl.active) {
		r1_devirtualize_cpu_local(smp_processor_id());
		g_r0_ctl.active = false;
	}
}

static struct syscore_ops g_syscore_ops = {
	.suspend  = r1_syscore_suspend,
	.resume   = r1_syscore_resume,
	.shutdown = r1_syscore_shutdown,
};
#endif

/* ============================================================================
 * Minimal M2 /dev/ring1_surgeon + /proc/ring1_surgeon (expanded in M3/M5)
 * ============================================================================ */
static long r1_dev_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	int rc = 0;
	(void)filp;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	mutex_lock(&g_r1_ctrl_lock);
	switch (cmd) {
	case R1_IOC_GET_STATUS: {
		struct r1_status_uapi st;
		memset(&st, 0, sizeof(st));
		if (g_r0_ctl.active)
			r1_vmmcall_4(R1_HC_GET_STATS, (u64)&st, 0, 0, NULL, NULL, NULL);
		else
			r1_fill_status_uapi(&st);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			rc = -EFAULT;
		break;
	}
	case R1_IOC_SET_MODE: {
		u32 mode = 0;
		if (copy_from_user(&mode, (void __user *)arg, sizeof(mode))) {
			rc = -EFAULT;
			break;
		}
		if (mode > R1_MODE_STRICT_PF) {
			rc = -EINVAL;
			break;
		}
		if (g_r0_ctl.active) {
			rc = (int)r1_vmmcall_4(R1_HC_SET_MODE, mode, 0, 0, NULL, NULL, NULL);
			if (rc == 0)
				g_r0_ctl.mode = mode;
		} else {
			g_r1->policy.mode = mode;
			g_r0_ctl.mode = mode;
		}
		break;
	}
	case R1_IOC_PAUSE:
		if (g_r0_ctl.active)
			r1_devirtualize_all_cpus();
		break;
	case R1_IOC_RESUME:
		if (!g_r0_ctl.active)
			rc = r1_virtualize_all_cpus();
		break;
	case R1_IOC_GET_EVENTS: {
		struct r1_events_req req;
		struct r1_event_uapi *kbuf;
		u32 n, copied;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
			rc = -EFAULT;
			break;
		}
		n = min_t(u32, req.max_events, R1_EVENT_RING_CAP);
		if (n == 0) {
			req.out_count = 0;
			if (copy_to_user((void __user *)arg, &req, sizeof(req)))
				rc = -EFAULT;
			break;
		}
		kbuf = kvcalloc(n, sizeof(*kbuf), GFP_KERNEL);
		if (!kbuf) {
			rc = -ENOMEM;
			break;
		}
		if (g_r0_ctl.active)
			copied = (u32)r1_vmmcall_4(R1_HC_READ_EVENTS, req.after_seq,
						   (u64)kbuf, n, NULL, NULL, NULL);
		else
			copied = r1_surgeon_read_events(g_r1, req.after_seq, kbuf, n);
		req.out_count = copied;
		if (copied > 0 && copy_to_user((void __user *)(unsigned long)req.user_buf,
					       kbuf, copied * sizeof(*kbuf)))
			rc = -EFAULT;
		else if (copy_to_user((void __user *)arg, &req, sizeof(req)))
			rc = -EFAULT;
		kvfree(kbuf);
		break;
	}
	case R1_IOC_GET_PATCHES: {
		struct r1_patches_req req;
		struct r1_patch_entry_uapi *kbuf;
		u32 n, copied;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
			rc = -EFAULT;
			break;
		}
		n = min_t(u32, req.max_patches, R1_MAX_PATCH_LEDGER);
		if (n == 0) {
			req.out_count = 0;
			if (copy_to_user((void __user *)arg, &req, sizeof(req)))
				rc = -EFAULT;
			break;
		}
		kbuf = kvcalloc(n, sizeof(*kbuf), GFP_KERNEL);
		if (!kbuf) {
			rc = -ENOMEM;
			break;
		}
		if (g_r0_ctl.active)
			copied = (u32)r1_vmmcall_4(R1_HC_READ_PATCHES, (u64)kbuf, n, 0,
						   NULL, NULL, NULL);
		else
			copied = r1_surgeon_read_patches(g_r1, kbuf, n);
		req.out_count = copied;
		if (copied > 0 && copy_to_user((void __user *)(unsigned long)req.user_buf,
					       kbuf, copied * sizeof(*kbuf)))
			rc = -EFAULT;
		else if (copy_to_user((void __user *)arg, &req, sizeof(req)))
			rc = -EFAULT;
		kvfree(kbuf);
		break;
	}
	case R1_IOC_ROLLBACK_PATCH: {
		struct r1_rollback_req req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
			rc = -EFAULT;
			break;
		}
		if (g_r0_ctl.active)
			req.rolled_back_count = (u32)r1_vmmcall_4(R1_HC_ROLLBACK_PATCH,
								  req.patch_id, 0, 0,
								  NULL, NULL, NULL);
		else
			req.rolled_back_count = r1_surgeon_rollback_patch(g_r1, NULL, req.patch_id);
		if (copy_to_user((void __user *)arg, &req, sizeof(req)))
			rc = -EFAULT;
		break;
	}
	case R1_IOC_SET_POLICY: {
		struct r1_policy_uapi *pol = kvzalloc(sizeof(*pol), GFP_KERNEL);
		if (!pol) {
			rc = -ENOMEM;
			break;
		}
		if (copy_from_user(pol, (void __user *)arg, sizeof(*pol))) {
			rc = -EFAULT;
		} else if (g_r0_ctl.active) {
			r1_vmmcall_4(R1_HC_SET_POLICY, (u64)pol, 0, 0, NULL, NULL, NULL);
			g_r0_ctl.mode = pol->mode;
		} else {
			r1_surgeon_set_policy(g_r1, pol);
			g_r0_ctl.mode = pol->mode;
		}
		kvfree(pol);
		break;
	}
	case R1_IOC_GET_POLICY: {
		struct r1_policy_uapi *pol = kvzalloc(sizeof(*pol), GFP_KERNEL);
		if (!pol) {
			rc = -ENOMEM;
			break;
		}
		if (g_r0_ctl.active)
			r1_vmmcall_4(R1_HC_SET_POLICY, (u64)pol, 1, 0, NULL, NULL, NULL);
		else
			r1_surgeon_get_policy(g_r1, pol);
		if (copy_to_user((void __user *)arg, pol, sizeof(*pol)))
			rc = -EFAULT;
		kvfree(pol);
		break;
	}
	case R1_IOC_LOAD_MODEL: {
		struct r1_model_req req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
			rc = -EFAULT;
			break;
		}
		req.path[sizeof(req.path) - 1] = '\0';
		rc = r1_llm_load_file(req.path);
		break;
	}
	case R1_IOC_UNLOAD_MODEL:
		r1_llm_unload_model(true);
		break;
	default:
		rc = -ENOTTY;
		break;
	}
	mutex_unlock(&g_r1_ctrl_lock);
	return rc;
}

static const struct file_operations g_r1_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = r1_dev_ioctl,
};

static struct miscdevice g_r1_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = R1_DEVICE_NAME,
	.fops  = &g_r1_fops,
	.mode  = 0600,
};

/* /proc/ring1_surgeon quick status reader (uses VMMCALL when active!) */
static struct proc_dir_entry *g_proc_ent;

static int r1_proc_show(struct seq_file *m, void *v)
{
	u64 sig = 0, heals = 0, cpu_id = 0, apic_id = 0;
	u64 canary_gpa = 0, canary_val = 0, npf_cnt = 0;
	bool hv_present = r1_cpuid_hypervisor_present();
	(void)v;

	if (hv_present) {
		sig = r1_vmmcall_4(R1_HC_PING, 0, 0, 0, &heals, &cpu_id, &apic_id);
		canary_gpa = r1_vmmcall_4(R1_HC_GET_CANARY_GPA, 0, 0, 0, &canary_val, &npf_cnt, NULL);
	}
	seq_printf(m, "hv_present=%d active_vmmcall_sig=0x%llx cpu=%llu apic=%llu heals=%llu npf_violations=%llu canary_gpa=0x%llx canary_val=0x%llx\n",
		   hv_present ? 1 : 0,
		   (unsigned long long)sig,
		   (unsigned long long)cpu_id,
		   (unsigned long long)apic_id,
		   (unsigned long long)heals,
		   (unsigned long long)npf_cnt,
		   (unsigned long long)canary_gpa,
		   (unsigned long long)canary_val);
	return 0;
}

static int r1_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, r1_proc_show, NULL);
}

static const struct proc_ops g_proc_ops = {
	.proc_open    = r1_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ============================================================================
 * Module Init & Clean Unload
 * ============================================================================ */
static int __init ring1_surgeon_init(void)
{
	int rc;

	if (disable) {
		pr_notice("ring1_surgeon: disabled via ring1_surgeon.disable=1 cmdline parameter.\n");
		return -ENODEV;
	}

	if (start_mode > R1_MODE_STRICT_PF)
		start_mode = R1_MODE_AUDIT;

	/* Allocate g_r1 via vmalloc so its pages are 100% exclusive for NPT isolation */
	g_r1 = vzalloc(PAGE_ALIGN(sizeof(*g_r1)));
	if (!g_r1)
		return -ENOMEM;

	r1_policy_init_defaults(&g_r1->policy);
	g_r1->policy.mode = start_mode;

	rc = r1_svm_check_hardware(g_r1);
	if (rc)
		goto err_free_g;

	rc = r1_patch_alias_init(g_r1);
	if (rc)
		goto err_free_g;

	rc = r1_svm_alloc_cpus(g_r1);
	if (rc)
		goto err_alias;

	rc = r1_fault_hook_init();
	if (rc)
		goto err_cpus;

	r1_fb_hud_init(g_r1);

	rc = r1_npt_linux_init(g_r1);
	if (rc)
		goto err_hook;

	rc = r1_npt_isolate_priv_pages(g_r1);
	if (rc)
		goto err_npt;

	rc = misc_register(&g_r1_misc);
	if (rc)
		goto err_npt;

	g_proc_ent = proc_create("ring1_surgeon", 0444, NULL, &g_proc_ops);

	/* Register PM notifier & syscore BEFORE virtualizing CPUs */
	rc = register_pm_notifier(&g_pm_nb);
	if (rc == 0)
		g_pm_registered = true;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	register_syscore(&g_syscore);
#else
	register_syscore_ops(&g_syscore_ops);
#endif
	g_syscore_registered = true;

	/* Register CPU hotplug state BEFORE virtualizing online CPUs */
	rc = cpuhp_setup_state_nocalls(CPUHP_AP_ONLINE_DYN, "virt/ring1_surgeon:online",
				       r1_cpuhp_online, r1_cpuhp_offline);
	if (rc < 0)
		goto err_pm;
	g_cpuhp_state = (enum cpuhp_state)rc;

	/* Virtualize every online logical CPU transparently! */
	mutex_lock(&g_r1_ctrl_lock);
	rc = r1_virtualize_all_cpus();
	mutex_unlock(&g_r1_ctrl_lock);
	if (rc) {
		pr_err("ring1_surgeon: failed to virtualize all CPUs (rc=%d)\n", rc);
		goto err_cpuhp;
	}

	pr_info("ring1_surgeon: ACTIVE in Ring -1 across %u online CPUs (mode=%u, 0-VMEXIT #PF fast path)\n",
		num_online_cpus(), start_mode);
	return 0;

err_cpuhp:
	cpuhp_remove_state_nocalls(g_cpuhp_state);
	g_cpuhp_state = CPUHP_INVALID;
err_pm:
	if (g_syscore_registered) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		unregister_syscore(&g_syscore);
#else
		unregister_syscore_ops(&g_syscore_ops);
#endif
		g_syscore_registered = false;
	}
	if (g_pm_registered) {
		unregister_pm_notifier(&g_pm_nb);
		g_pm_registered = false;
	}
	if (g_proc_ent) {
		proc_remove(g_proc_ent);
		g_proc_ent = NULL;
	}
	misc_deregister(&g_r1_misc);
err_npt:
	r1_npt_linux_destroy(g_r1);
	r1_fb_hud_exit(g_r1);
err_hook:
	r1_fault_hook_exit();
err_cpus:
	r1_svm_free_cpus(g_r1);
err_alias:
	r1_patch_alias_destroy(g_r1);
err_free_g:
	vfree(g_r1);
	g_r1 = NULL;
	return rc;
}

static void __exit ring1_surgeon_exit(void)
{
	mutex_lock(&g_r1_ctrl_lock);
	if (g_r0_ctl.active)
		r1_devirtualize_all_cpus();
	mutex_unlock(&g_r1_ctrl_lock);

	if (g_cpuhp_state != CPUHP_INVALID) {
		cpuhp_remove_state_nocalls(g_cpuhp_state);
		g_cpuhp_state = CPUHP_INVALID;
	}
	if (g_syscore_registered) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		unregister_syscore(&g_syscore);
#else
		unregister_syscore_ops(&g_syscore_ops);
#endif
		g_syscore_registered = false;
	}
	if (g_pm_registered) {
		unregister_pm_notifier(&g_pm_nb);
		g_pm_registered = false;
	}
	if (g_proc_ent) {
		proc_remove(g_proc_ent);
		g_proc_ent = NULL;
	}
	misc_deregister(&g_r1_misc);

	if (g_r1) {
		r1_llm_unload_model(false);
		r1_fb_hud_exit(g_r1);
		r1_npt_linux_destroy(g_r1);
		r1_fault_hook_exit();
		r1_svm_free_cpus(g_r1);
		r1_patch_alias_destroy(g_r1);
		vfree(g_r1);
		g_r1 = NULL;
	}
	pr_info("ring1_surgeon: cleanly devirtualized and unloaded.\n");
}

module_init(ring1_surgeon_init);
module_exit(ring1_surgeon_exit);
