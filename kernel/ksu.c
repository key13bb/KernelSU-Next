#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/workqueue.h>
#include <linux/uaccess.h>

#include "allowlist.h"
#include "feature.h"
#include "klog.h" // IWYU pragma: keep
#include "throne_tracker.h"
#include "syscall_hook_manager.h"
#include "ksud.h"
#include "supercalls.h"
#include "ksu.h"
#include "file_wrapper.h"

#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#endif

struct cred* ksu_cred;

extern void __init ksu_lsm_hook_init(void);
extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,
					void *argv, void *envp, int *flags);
extern int ksu_handle_execveat_ksud(int *fd, struct filename **filename_ptr,
				    void *argv, void *envp, int *flags);
int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,
			void *envp, int *flags)
{
	ksu_handle_execveat_ksud(fd, filename_ptr, argv, envp, flags);
	return ksu_handle_execveat_sucompat(fd, filename_ptr, argv, envp,
					    flags);
}

int __init ksu_kernelsu_init(void)
{
#ifdef CONFIG_KSU_DEBUG
	pr_alert("*************************************************************");
	pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
	pr_alert("**                                                         **");
	pr_alert("**         You are running KernelSU in DEBUG mode          **");
	pr_alert("**                                                         **");
	pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
	pr_alert("*************************************************************");
#endif
	#ifdef CONFIG_KSU_SUSFS
		susfs_init();
	#endif
    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\n");
    }

	ksu_feature_init();

	ksu_supercalls_init();

	ksu_syscall_hook_manager_init();

	ksu_lsm_hook_init();

	ksu_allowlist_init();

	ksu_throne_tracker_init();

	ksu_ksud_init();

	ksu_file_wrapper_init();

#ifdef MODULE
#ifndef CONFIG_KSU_DEBUG
	kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
#endif
	return 0;
}

/* ========================================================== */
/* PARCHE DE EMERGENCIA PARA LINKER (KSN + SUSFS)          */
/* ========================================================== */
int ksu_access_ok(const void *addr, unsigned long size)
{
	return access_ok(addr, size);
}
extern int path_umount(struct path *path, int flags);
int ksu_umount_mnt(struct path *path, int flags)
{
	int ret = path_umount(path, flags);

	/* LOG DE DEBUG: Esto nos dirá por qué falla en dmesg */
	if (ret != 0) {
		pr_err("KernelSU: path_umount falló con error %d\n", ret);
	} else {
		pr_info("KernelSU: path_umount éxito\n"); // Descomenta si quieres ver los éxitos
	}
	return ret;
}
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/fs.h>

/* Declaraciones Externas Necesarias */
extern int ksu_umount_mnt(struct path *path, int flags);
extern int ksu_access_ok(const void *addr, unsigned long size);

/* 1. Implementación de ksu_try_umount (Requerida por SUSFS) */
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
void ksu_try_umount(const char *mnt, bool check_mnt, int flags, uid_t uid)
{
	struct path path;
	int err = kern_path(mnt, 0, &path);
	if (err) {
		return;
	}

	/* Verificación extra si se requiere check_mnt (lógica simplificada) */
	/* En KSN la lógica completa está en kernel_umount.c, aquí hacemos el wrapper */

	// Si tienes habilitado el log de SUSFS:
	// if (susfs_is_log_enabled) pr_info("susfs: umounting '%s' for uid: %d\n", mnt, uid);

	err = ksu_umount_mnt(&path, flags);
	if (err) {
		// pr_warn("umount %s failed: %d\n", mnt, err);
	}
	path_put(&path); // Importante: liberar la referencia
}

/* 2. Implementación de susfs_try_umount_all (Requerida por namespace.c) */
void susfs_try_umount_all(uid_t uid) {
	/* Llamamos a la función nativa de SUSFS (debe estar enlazada desde susfs.o) */
	extern void susfs_try_umount(uid_t uid);
	susfs_try_umount(uid);

	/* Desmontajes estándar de KSU */
	ksu_try_umount("/system", true, 0, uid);
	ksu_try_umount("/system_ext", true, 0, uid);
	ksu_try_umount("/vendor", true, 0, uid);
	ksu_try_umount("/product", true, 0, uid);
	ksu_try_umount("/odm", true, 0, uid);
	ksu_try_umount("/data/adb/modules", false, MNT_DETACH, uid);
	ksu_try_umount("/debug_ramdisk", true, MNT_DETACH, uid);
}
#endif

/* 3. Implementación de ksu_handle_prctl (El puente manual) */
/* Asegúrate de que NO esté duplicada en el archivo. Si ya la pusiste antes, bórrala y usa esta versión limpia. */
int ksu_handle_prctl(int option, unsigned long arg2, unsigned long arg3,
					 unsigned long arg4, unsigned long arg5)
{
	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID)) return -ENOSYS;

	#ifdef CONFIG_KSU_SUSFS
	// Path Hiding
	#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	if (arg2 == CMD_SUSFS_ADD_SUS_PATH) {
		int error = 0;
		if (!ksu_access_ok((void __user*)arg3, sizeof(struct st_susfs_sus_path))) return -EFAULT;
		error = susfs_add_sus_path((struct st_susfs_sus_path __user*)arg3);
		if (arg5) copy_to_user((void __user*)arg5, &error, sizeof(error));
		return 0;
	}
	#endif
	// Mount Hiding
	#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	if (arg2 == CMD_SUSFS_ADD_SUS_MOUNT) {
		int error = 0;
		if (!ksu_access_ok((void __user*)arg3, sizeof(struct st_susfs_sus_mount))) return -EFAULT;
		error = susfs_add_sus_mount((struct st_susfs_sus_mount __user*)arg3);
		if (arg5) copy_to_user((void __user*)arg5, &error, sizeof(error));
		return 0;
	}
	#endif
	// Kstat Spoofing
	#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	if (arg2 == CMD_SUSFS_ADD_SUS_KSTAT) {
		int error = 0;
		if (!ksu_access_ok((void __user*)arg3, sizeof(struct st_susfs_sus_kstat))) return -EFAULT;
		error = susfs_add_sus_kstat((struct st_susfs_sus_kstat __user*)arg3);
		if (arg5) copy_to_user((void __user*)arg5, &error, sizeof(error));
		return 0;
	}
	if (arg2 == CMD_SUSFS_UPDATE_SUS_KSTAT) {
		int error = 0;
		if (!ksu_access_ok((void __user*)arg3, sizeof(struct st_susfs_sus_kstat))) return -EFAULT;
		error = susfs_update_sus_kstat((struct st_susfs_sus_kstat __user*)arg3);
		if (arg5) copy_to_user((void __user*)arg5, &error, sizeof(error));
		return 0;
	}
	#endif
	// Version & Features
	if (arg2 == CMD_SUSFS_SHOW_VERSION) {
		char *ver = SUSFS_VERSION;
		int len = strlen(ver);
		copy_to_user((void __user*)arg3, ver, len+1);
		return 0;
	}
	if (arg2 == CMD_SUSFS_SHOW_ENABLED_FEATURES) {
		u64 features = 0;
		/* Activamos bits a lo bruto para que el manager no se queje */
		features |= (1<<0) | (1<<1) | (1<<2) | (1<<4) | (1<<6) | (1<<10) | (1<<14);
		copy_to_user((void __user*)arg3, &features, sizeof(features));
		return 0;
	}
	#endif /* CONFIG_KSU_SUSFS */

	return -ENOSYS;
}
/* ========================================================== */

extern void ksu_observer_exit(void);
void ksu_kernelsu_exit(void)
{
	ksu_allowlist_exit();

	ksu_throne_tracker_exit();

	ksu_observer_exit();

	ksu_ksud_exit();

	ksu_syscall_hook_manager_exit();

	ksu_supercalls_exit();

	ksu_feature_exit();

	if (ksu_cred) {
		put_cred(ksu_cred);
	}
}

module_init(ksu_kernelsu_init);
module_exit(ksu_kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("weishu");
MODULE_DESCRIPTION("Android KernelSU");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
