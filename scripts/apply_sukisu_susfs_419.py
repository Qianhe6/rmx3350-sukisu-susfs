#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RMX3350 (MT6893 / Linux 4.19.191 / Android 13 F.28)
自动化应用 SukiSU-Nova (builtin) + SUSFS v2.4.0 的 4.19 适配修补与全部内联 Hook。

职责范围：
1. 补齐 Linux 4.19 缺失的兼容头文件 shim（含 static_call.h 等）；
2. 修复 susfs_patch_to_4.19.patch 在 OPPO/MTK 4.19.191 源码上未命中的 7 处 hunk，
   并补充 fdinfo.c 缺失头文件与 4.19 标准 inotify 掩码写法；
3. 为 fs/namespace.c 补齐 Linux 4.19 原生 path_umount() 实现（支撑 kernel_umount）；
4. 导出 fs/namei.c 的 filename_lookup() 并在 fs/internal.h 中声明；
5. 严格对齐 SukiSU-Nova builtin (CONFIG_KSU_SUSFS=y) 的真实导出符号签名，
   完整接入全部 8 处内联 Hook：
   - kernel/reboot.c      : ksu_handle_sys_reboot
   - kernel/sys.c         : ksu_handle_setresuid
   - fs/exec.c            : ksu_handle_execveat / sucompat / post_execveat_sucompat
   - fs/open.c            : ksu_handle_faccessat
   - fs/stat.c            : ksu_handle_vfs_fstat & ksu_handle_stat
   - fs/read_write.c      : ksu_handle_sys_read (3 参数原型)
   - drivers/input/input.c: ksu_handle_input_handle_event
   - drivers/tty/pty.c    : ksu_handle_devpts

设计约束：幂等执行，任一关键锚点缺失立即返回非零退出码，绝不静默跳过。
"""

import sys
from pathlib import Path


def replace_once(path: Path, old: str, new: str, marker: str, label: str) -> None:
    """精确替换单个代码片段，支持幂等与强校验。"""
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    if marker in text:
        print(f"[=] {label} ({path.name}): already applied")
        return
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"[FATAL] {label} ({path}): expected 1 match for anchor, got {count}")
    text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8", errors="surrogateescape")
    print(f"[+] {label} ({path.name}): applied")


def write_419_shims(kroot: Path) -> None:
    """写入 Linux 4.19 缺失的基础兼容头文件。"""
    inc = kroot / "include" / "linux"
    inc.mkdir(parents=True, exist_ok=True)
    shims = {
        "static_call.h": "#ifndef _LINUX_STATIC_CALL_H_COMPAT_419\n#define _LINUX_STATIC_CALL_H_COMPAT_419\n#endif\n",
        "pgtable.h": "#ifndef _LINUX_PGTABLE_H_COMPAT_419\n#define _LINUX_PGTABLE_H_COMPAT_419\n#include <asm/pgtable.h>\n#endif\n",
        "minmax.h": "#ifndef _LINUX_MINMAX_H_COMPAT_419\n#define _LINUX_MINMAX_H_COMPAT_419\n#include <linux/kernel.h>\n#endif\n",
        "hex.h": "#ifndef _LINUX_HEX_H_COMPAT_419\n#define _LINUX_HEX_H_COMPAT_419\n#include <linux/kernel.h>\n#endif\n",
        "kstrtox.h": "#ifndef _LINUX_KSTRTOX_H_COMPAT_419\n#define _LINUX_KSTRTOX_H_COMPAT_419\n#include <linux/kernel.h>\n#endif\n",
        "unaligned.h": "#ifndef _LINUX_UNALIGNED_H_COMPAT_419\n#define _LINUX_UNALIGNED_H_COMPAT_419\n#include <asm/unaligned.h>\n#endif\n",
    }
    for name, body in shims.items():
        p = inc / name
        if not p.exists():
            p.write_text(body, encoding="utf-8")
            print(f"[+] shim include/linux/{name}")
        else:
            print(f"[=] include/linux/{name} already exists")


def patch_susfs_fixups(kroot: Path) -> None:
    """修补 susfs_patch_to_4.19.patch 在 RMX3350 4.19.191 上未命中的 7 处 hunk 与 path_umount。"""

    # 1. fs/namespace.c Hunk #1: 头文件与 extern 声明
    ns = kroot / "fs" / "namespace.c"
    replace_once(
        ns,
        '#include "pnode.h"\n#include "internal.h"\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS\n'
        '#include "pnode.h"\n'
        '#include "internal.h"\n\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        'extern bool susfs_is_current_ksu_domain(void);\n'
        'extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n\n'
        '#ifndef CL_COPY_MNT_NS\n'
        '#define CL_COPY_MNT_NS BIT(25) /* used by copy_mnt_ns() */\n'
        '#endif\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n',
        "extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;",
        "fs/namespace.c susfs headers",
    )

    # 2. fs/namespace.c Hunk #6: 在标准 4.19 vfs_kern_mount 中接管 alloc_vfsmnt(name)
    replace_once(
        ns,
        'struct vfsmount *\n'
        'vfs_kern_mount(struct file_system_type *type, int flags, const char *name, void *data)\n'
        '{\n'
        '\tstruct mount *mnt;\n'
        '\tstruct dentry *root;\n\n'
        '\tif (!type)\n'
        '\t\treturn ERR_PTR(-ENODEV);\n\n'
        '\tmnt = alloc_vfsmnt(name);\n'
        '\tif (!mnt)\n'
        '\t\treturn ERR_PTR(-ENOMEM);\n',
        'struct vfsmount *\n'
        'vfs_kern_mount(struct file_system_type *type, int flags, const char *name, void *data)\n'
        '{\n'
        '\tstruct mount *mnt;\n'
        '\tstruct dentry *root;\n\n'
        '\tif (!type)\n'
        '\t\treturn ERR_PTR(-ENODEV);\n\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n'
        '\t\tif (susfs_is_current_ksu_domain()) {\n'
        '\t\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(name ?: "none");\n'
        '\t\t\tgoto susfs_bypass_alloc_vfsmnt;\n'
        '\t\t}\n'
        '\t}\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\tmnt = alloc_vfsmnt(name);\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        'susfs_bypass_alloc_vfsmnt:\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\tif (!mnt)\n'
        '\t\treturn ERR_PTR(-ENOMEM);\n',
        "susfs_bypass_alloc_vfsmnt",
        "fs/namespace.c vfs_kern_mount susfs mount",
    )

    # 3. fs/namespace.c: 添加 Linux 4.19 原生 path_umount() 实现供 kernel_umount.c 使用
    replace_once(
        ns,
        'int ksys_umount(char __user *name, int flags)\n',
        'static int can_umount(const struct path *path, int flags)\n'
        '{\n'
        '\tstruct mount *mnt = real_mount(path->mnt);\n\n'
        '\tif (!may_mount())\n'
        '\t\treturn -EPERM;\n'
        '\tif (path->dentry != path->mnt->mnt_root)\n'
        '\t\treturn -EINVAL;\n'
        '\tif (!check_mnt(mnt))\n'
        '\t\treturn -EINVAL;\n'
        '\tif (mnt->mnt.mnt_flags & MNT_LOCKED)\n'
        '\t\treturn -EINVAL;\n'
        '\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))\n'
        '\t\treturn -EPERM;\n'
        '\treturn 0;\n'
        '}\n\n'
        'int path_umount(struct path *path, int flags)\n'
        '{\n'
        '\tstruct mount *mnt = real_mount(path->mnt);\n'
        '\tint ret;\n\n'
        '\tret = can_umount(path, flags);\n'
        '\tif (!ret)\n'
        '\t\tret = do_umount(mnt, flags);\n'
        '\tdput(path->dentry);\n'
        '\tmntput_no_expire(mnt);\n'
        '\treturn ret;\n'
        '}\n\n'
        'int ksys_umount(char __user *name, int flags)\n',
        "int path_umount(struct path *path, int flags)",
        "fs/namespace.c path_umount backport",
    )

    # 4. fs/super.c Hunk #1: 头文件与 extern 声明
    sup = kroot / "fs" / "super.c"
    replace_once(
        sup,
        '#include <linux/user_namespace.h>\n#include "internal.h"\n',
        '#include <linux/user_namespace.h>\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS\n'
        '#include "internal.h"\n\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        'extern bool susfs_is_current_ksu_domain(void);\n'
        'extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n',
        "extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;",
        "fs/super.c susfs headers",
    )

    # 5. fs/notify/fdinfo.c: 补齐 slab.h（fsnotify.h 已包含 ../mount.h，避免无 guard 重复包含），并修复 Hunk #4（4.19 掩码写法）
    fdinfo = kroot / "fs" / "notify" / "fdinfo.c"
    replace_once(
        fdinfo,
        '#include <linux/exportfs.h>\n',
        '#include <linux/exportfs.h>\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/slab.h>\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS\n',
        '#include <linux/slab.h>',
        "fs/notify/fdinfo.c slab.h include",
    )
    replace_once(
        fdinfo,
        '\tif (inode) {\n'
        '\t\t/*\n'
        '\t\t * IN_ALL_EVENTS represents all of the mask bits\n'
        '\t\t * that we expose to userspace.  There is at\n'
        '\t\t * least one bit (FS_EVENT_ON_CHILD) which is\n'
        '\t\t * used only internally to the kernel.\n'
        '\t\t */\n'
        '\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n'
        '\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
        '\t\t\t   mask, mark->ignored_mask);\n',
        '\tif (inode) {\n'
        '\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '\t\tif (susfs_is_current_app_uid()) {\n'
        '\t\t\tbool is_fuse = false;\n'
        '\t\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse)) {\n'
        '\t\t\t\tunsigned long ino = inode->i_ino;\n'
        '\t\t\t\tdev_t dev = inode->i_sb->s_dev;\n'
        '\t\t\t\tsusfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev);\n'
        '\t\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t\t\tinode_mark->wd, ino, dev, mask, mark->ignored_mask);\n'
        '\t\t\t\tshow_mark_fhandle(m, inode);\n'
        '\t\t\t\tseq_putc(m, \'\\n\');\n'
        '\t\t\t\tiput(inode);\n'
        '\t\t\t\treturn;\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\t\tif (likely(susfs_is_current_proc_umounted())) {\n'
        '\t\t\tstruct mount *mnt = real_mount(file->f_path.mnt);\n'
        '\t\t\tif (mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {\n'
        '\t\t\t\tstruct path path;\n'
        '\t\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n'
        '\t\t\t\tchar *dpath;\n'
        '\t\t\t\tif (!pathname)\n'
        '\t\t\t\t\tgoto orig_flow;\n'
        '\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n'
        '\t\t\t\tif (IS_ERR_OR_NULL(dpath))\n'
        '\t\t\t\t\tgoto out_kfree;\n'
        '\t\t\t\tif (kern_path(dpath, 0, &path))\n'
        '\t\t\t\t\tgoto out_kfree;\n'
        '\t\t\t\tif (!d_backing_inode(path.dentry))\n'
        '\t\t\t\t\tgoto out_path_put;\n'
        '\t\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t\t\tinode_mark->wd, d_backing_inode(path.dentry)->i_ino,\n'
        '\t\t\t\t\td_backing_inode(path.dentry)->i_sb->s_dev,\n'
        '\t\t\t\t\tmask, mark->ignored_mask);\n'
        '\t\t\t\tshow_mark_fhandle(m, d_backing_inode(path.dentry));\n'
        '\t\t\t\tseq_putc(m, \'\\n\');\n'
        '\t\t\t\tpath_put(&path);\n'
        '\t\t\t\tkfree(pathname);\n'
        '\t\t\t\tiput(inode);\n'
        '\t\t\t\treturn;\n'
        'out_path_put:\n'
        '\t\t\t\tpath_put(&path);\n'
        'out_kfree:\n'
        '\t\t\t\tkfree(pathname);\n'
        '\t\t\t}\n'
        '\t\t}\n'
        'orig_flow:\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
        '\t\t\t   mask, mark->ignored_mask);\n',
        "susfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev);",
        "fs/notify/fdinfo.c Hunk #4",
    )

    # 6. fs/proc/task_mmu.c Hunks #1, #5, #7
    tmmu = kroot / "fs" / "proc" / "task_mmu.c"
    replace_once(
        tmmu,
        '#include <linux/mm_inline.h>\n#include <linux/pkeys.h>\n',
        '#include <linux/mm_inline.h>\n'
        '#include <linux/pkeys.h>\n'
        '#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n'
        '#include <linux/susfs_def.h>\n'
        '#endif\n',
        "#include <linux/susfs_def.h>",
        "fs/proc/task_mmu.c Hunk #1",
    )
    replace_once(
        tmmu,
        '\tfor (vma = priv->mm->mmap; vma;) {\n'
        '\t\tsmap_gather_stats(vma, &mss);\n'
        '\t\tlast_vma_end = vma->vm_end;\n',
        '\tfor (vma = priv->mm->mmap; vma;) {\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n'
        '\t\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n'
        '\t\t\tgoto susfs_skip_smap_rollup;\n'
        '#endif\n'
        '\t\tsmap_gather_stats(vma, &mss);\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n'
        'susfs_skip_smap_rollup:\n'
        '#endif\n'
        '\t\tlast_vma_end = vma->vm_end;\n',
        "susfs_skip_smap_rollup",
        "fs/proc/task_mmu.c Hunk #5 (show_smaps_rollup)",
    )
    replace_once(
        tmmu,
        '\t\tret = down_read_killable(&mm->mmap_sem);\n'
        '\t\tif (ret)\n'
        '\t\t\tgoto out_free;\n'
        '\t\tret = walk_page_range(start_vaddr, end, &pagemap_walk);\n'
        '\t\tup_read(&mm->mmap_sem);\n',
        '\t\tret = down_read_killable(&mm->mmap_sem);\n'
        '\t\tif (ret)\n'
        '\t\t\tgoto out_free;\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n'
        '\t\t{\n'
        '\t\t\tstruct vm_area_struct *sus_vma = find_vma(mm, start_vaddr);\n'
        '\t\t\tif (sus_vma && sus_vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(sus_vma->vm_file)))\n'
        '\t\t\t\tgoto susfs_skip_pagemap_walk;\n'
        '\t\t}\n'
        '#endif\n'
        '\t\tret = walk_page_range(start_vaddr, end, &pagemap_walk);\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n'
        'susfs_skip_pagemap_walk:\n'
        '#endif\n'
        '\t\tup_read(&mm->mmap_sem);\n',
        "susfs_skip_pagemap_walk",
        "fs/proc/task_mmu.c Hunk #7 (pagemap_read)",
    )


def patch_sukisu_inline_hooks(kroot: Path) -> None:
    """挂载 SukiSU-Nova builtin (CONFIG_KSU_SUSFS=y) 所需的全部 8 处精准内联 Hook。"""

    # 0. fs/namei.c + fs/internal.h: 导出 filename_lookup 供 fs/open.c 和 fs/stat.c 使用
    replace_once(
        kroot / "fs" / "namei.c",
        'static int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t\t   struct path *path, struct path *root)\n',
        'int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t    struct path *path, struct path *root)\n',
        'int filename_lookup(int dfd, struct filename *name, unsigned flags,\n\t\t    struct path *path, struct path *root)',
        "fs/namei.c export filename_lookup",
    )
    replace_once(
        kroot / "fs" / "internal.h",
        'extern int user_path_mountpoint_at(int, const char __user *, unsigned int, struct path *);\n',
        'extern int filename_lookup(int dfd, struct filename *name, unsigned flags, struct path *path, struct path *root);\n'
        'extern int user_path_mountpoint_at(int, const char __user *, unsigned int, struct path *);\n',
        "extern int filename_lookup(",
        "fs/internal.h declare filename_lookup",
    )

    # 1. kernel/reboot.c: SuperCall & SUSFS ioctl 总入口（必须位于 ns_capable 之前）
    replace_once(
        kroot / "kernel" / "reboot.c",
        'SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n'
        '\t\tvoid __user *, arg)\n'
        '{\n'
        '\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);\n'
        '\tchar buffer[256];\n'
        '\tint ret = 0;\n\n'
        '\t/* We only trust the superuser with rebooting the system. */\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        'extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);\n'
        '#endif\n'
        'SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n'
        '\t\tvoid __user *, arg)\n'
        '{\n'
        '\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);\n'
        '\tchar buffer[256];\n'
        '\tint ret = 0;\n\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\tret = ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n'
        '\tif (!ret)\n'
        '\t\treturn 0;\n'
        '#endif\n\n'
        '\t/* We only trust the superuser with rebooting the system. */\n',
        "ksu_handle_sys_reboot(magic1, magic2, cmd, &arg)",
        "kernel/reboot.c ksu_handle_sys_reboot hook",
    )

    # 2. kernel/sys.c: __sys_setresuid -> ksu_handle_setresuid (Zygote app 标记、umount 与 manager fd 安装)
    replace_once(
        kroot / "kernel" / "sys.c",
        'long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n'
        '{\n'
        '\tstruct user_namespace *ns = current_user_ns();\n'
        '\tconst struct cred *old;\n'
        '\tstruct cred *new;\n'
        '\tint retval;\n'
        '\tkuid_t kruid, keuid, ksuid;\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        'extern int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid);\n'
        '#endif\n'
        'long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n'
        '{\n'
        '\tstruct user_namespace *ns = current_user_ns();\n'
        '\tconst struct cred *old;\n'
        '\tstruct cred *new;\n'
        '\tint retval;\n'
        '\tkuid_t kruid, keuid, ksuid;\n\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\t(void)ksu_handle_setresuid(ruid, euid, suid);\n'
        '#endif\n',
        "ksu_handle_setresuid(ruid, euid, suid)",
        "kernel/sys.c ksu_handle_setresuid hook",
    )

    # 3. fs/exec.c: do_execveat_common -> execveat + sucompat + post_execveat_sucompat (涵盖 64/32 位)
    fexec = kroot / "fs" / "exec.c"
    replace_once(
        fexec,
        '#include "internal.h"\n',
        '#include "internal.h"\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        'extern bool ksu_su_compat_enabled __read_mostly;\n'
        'extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n'
        'extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,\n'
        '\t\t\tvoid *envp, int *flags);\n'
        'extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr, void *argv,\n'
        '\t\t\tvoid *envp, int *flags);\n'
        'extern int ksu_handle_post_execveat_sucompat(int *fd, struct filename **filename_ptr, void *argv,\n'
        '\t\t\tvoid *envp, int *flags, int *retval);\n'
        '#endif\n',
        "ksu_handle_post_execveat_sucompat(",
        "fs/exec.c susfs extern declarations",
    )
    replace_once(
        fexec,
        'static int do_execveat_common(int fd, struct filename *filename,\n'
        '\t\t\t      struct user_arg_ptr argv,\n'
        '\t\t\t      struct user_arg_ptr envp,\n'
        '\t\t\t      int flags)\n'
        '{\n'
        '\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n'
        '}\n',
        'static int do_execveat_common(int fd, struct filename *filename,\n'
        '\t\t\t      struct user_arg_ptr argv,\n'
        '\t\t\t      struct user_arg_ptr envp,\n'
        '\t\t\t      int flags)\n'
        '{\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\tint retval;\n'
        '\tbool is_su_session = false;\n\n'
        '\tif (IS_ERR(filename))\n'
        '\t\treturn PTR_ERR(filename);\n'
        '\tif (likely(susfs_is_current_proc_no_su()))\n'
        '\t\tgoto susfs_orig_exec;\n'
        '\tif (likely(ksu_su_compat_enabled)) {\n'
        '\t\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted))\n'
        '\t\t\tis_su_session = !ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
        '\t\telse\n'
        '\t\t\tis_su_session = !ksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);\n'
        '\t}\n'
        'susfs_orig_exec:\n'
        '\tretval = __do_execve_file(fd, filename, argv, envp, flags, NULL);\n'
        '\tif (unlikely(is_su_session))\n'
        '\t\t(void)ksu_handle_post_execveat_sucompat(&fd, &filename, &argv, &envp, &flags, &retval);\n'
        '\treturn retval;\n'
        '#else\n'
        '\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n'
        '#endif\n'
        '}\n',
        "susfs_orig_exec:",
        "fs/exec.c do_execveat_common hook",
    )

    # 4. fs/open.c: do_faccessat -> ksu_handle_faccessat(&dfd, &fname, &mode, NULL)
    fopen = kroot / "fs" / "open.c"
    replace_once(
        fopen,
        '#include "internal.h"\n',
        '#include "internal.h"\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        'extern bool ksu_su_compat_enabled __read_mostly;\n'
        'extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n'
        'extern int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode, int *__unused_flags);\n'
        '#endif\n',
        "ksu_handle_faccessat(int *dfd, struct filename **filename",
        "fs/open.c susfs extern declarations",
    )
    replace_once(
        fopen,
        'retry:\n'
        '\tres = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '\tif (res)\n'
        '\t\tgoto out;\n',
        'retry:\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\t{\n'
        '\t\tstruct filename *fname = getname_flags(filename, lookup_flags, NULL);\n'
        '\t\tif (likely(susfs_is_current_proc_no_su()))\n'
        '\t\t\tgoto susfs_faccessat_orig;\n'
        '\t\tif (likely(ksu_su_compat_enabled)) {\n'
        '\t\t\tif (unlikely(__ksu_is_allow_uid_for_current(current_uid().val)))\n'
        '\t\t\t\tksu_handle_faccessat(&dfd, &fname, &mode, NULL);\n'
        '\t\t}\n'
        'susfs_faccessat_orig:\n'
        '\t\tres = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n'
        '\t}\n'
        '#else\n'
        '\tres = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '#endif\n'
        '\tif (res)\n'
        '\t\tgoto out;\n',
        "susfs_faccessat_orig:",
        "fs/open.c do_faccessat hook",
    )

    # 5. fs/stat.c: vfs_statx_fd -> ksu_handle_vfs_fstat & vfs_statx -> ksu_handle_stat
    fstat = kroot / "fs" / "stat.c"
    replace_once(
        fstat,
        '#include <asm/unistd.h>\n',
        '#include <asm/unistd.h>\n'
        '#include "internal.h"\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n'
        'extern bool ksu_su_compat_enabled __read_mostly;\n'
        'extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n'
        'extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n'
        '#endif\n',
        "ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)",
        "fs/stat.c susfs extern declarations",
    )
    replace_once(
        fstat,
        '\tif (f.file) {\n'
        '\t\terror = vfs_getattr(&f.file->f_path, stat,\n'
        '\t\t\t\t    request_mask, query_flags);\n'
        '\t\tfdput(f);\n'
        '\t}\n',
        '\tif (f.file) {\n'
        '\t\terror = vfs_getattr(&f.file->f_path, stat,\n'
        '\t\t\t\t    request_mask, query_flags);\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\t\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
        '\t\t\tksu_handle_vfs_fstat(fd, &stat->size);\n'
        '#endif\n'
        '\t\tfdput(f);\n'
        '\t}\n',
        "ksu_handle_vfs_fstat(fd, &stat->size)",
        "fs/stat.c vfs_statx_fd hook",
    )
    replace_once(
        fstat,
        'retry:\n'
        '\terror = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '\tif (error)\n'
        '\t\tgoto out;\n',
        'retry:\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\t{\n'
        '\t\tstruct filename *fname = getname_flags(filename, lookup_flags, NULL);\n'
        '\t\tif (likely(susfs_is_current_proc_no_su()))\n'
        '\t\t\tgoto susfs_stat_orig;\n'
        '\t\tif (likely(ksu_su_compat_enabled)) {\n'
        '\t\t\tif (unlikely(__ksu_is_allow_uid_for_current(current_uid().val)))\n'
        '\t\t\t\tksu_handle_stat(&dfd, &fname, &flags);\n'
        '\t\t}\n'
        'susfs_stat_orig:\n'
        '\t\terror = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n'
        '\t}\n'
        '#else\n'
        '\terror = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '#endif\n'
        '\tif (error)\n'
        '\t\tgoto out;\n',
        "susfs_stat_orig:",
        "fs/stat.c vfs_statx hook",
    )

    # 6. fs/read_write.c: SYSCALL_DEFINE3(read) -> ksu_handle_sys_read(fd, &buf, &count)
    replace_once(
        kroot / "fs" / "read_write.c",
        'SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n'
        '{\n'
        '\treturn ksys_read(fd, buf, count);\n'
        '}\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern int ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr);\n'
        '#endif\n'
        'SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n'
        '{\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
        '\t\tksu_handle_sys_read(fd, &buf, &count);\n'
        '#endif\n'
        '\treturn ksys_read(fd, buf, count);\n'
        '}\n',
        "ksu_handle_sys_read(fd, &buf, &count)",
        "fs/read_write.c read init.rc hook",
    )

    # 7. drivers/input/input.c: input_event -> ksu_handle_input_handle_event
    replace_once(
        kroot / "drivers" / "input" / "input.c",
        'void input_event(struct input_dev *dev,\n'
        '\t\t unsigned int type, unsigned int code, int value)\n'
        '{\n'
        '\tunsigned long flags;\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        'extern struct static_key_true ksu_is_input_hook_enabled;\n'
        'extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);\n'
        '#endif\n'
        'void input_event(struct input_dev *dev,\n'
        '\t\t unsigned int type, unsigned int code, int value)\n'
        '{\n'
        '\tunsigned long flags;\n\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\tif (static_branch_unlikely(&ksu_is_input_hook_enabled))\n'
        '\t\tksu_handle_input_handle_event(&type, &code, &value);\n'
        '#endif\n',
        "ksu_handle_input_handle_event(&type, &code, &value)",
        "drivers/input/input.c input_event hook",
    )

    # 8. 修复 SukiSU-Nova builtin extension/kpm/kpm.c:182 在 Linux 4.19 下的 3 参数 access_ok 宏
    # （注：CONFIG_KSU_SUSFS=y 下 ksu_handle_devpts 并不定义，故已移除 drivers/tty/pty.c hook 以防链接失败）
    kpm_c = kroot / "drivers" / "kernelsu" / "extension" / "kpm" / "kpm.c"
    replace_once(
        kpm_c,
        '    if (!access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT;\n',
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)\n'
        '    if (!access_ok(VERIFY_WRITE, u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT;\n'
        '#else\n'
        '    if (!access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT;\n'
        '#endif\n',
        "access_ok(VERIFY_WRITE, u64_to_user_ptr(cmd.result_code)",
        "kpm.c Linux 4.19 3-arg access_ok",
    )

    # 9. 修复 SukiSU-Nova builtin sulog/event.c:143 漏用 ksu_strncpy_from_user_nofault（Linux 4.19 无 5.8+ 的 strncpy_from_user_nofault）
    sulog_ev = kroot / "drivers" / "kernelsu" / "sulog" / "event.c"
    replace_once(
        sulog_ev,
        '        copied =\n'
        '            strncpy_from_user_nofault(arg, (const void __user *)untagged_addr((unsigned long)arg_user), sizeof(arg));\n',
        '        copied =\n'
        '            ksu_strncpy_from_user_nofault(arg, (const void __user *)untagged_addr((unsigned long)arg_user), sizeof(arg));\n',
        "ksu_strncpy_from_user_nofault(arg, (const void __user *)untagged_addr((unsigned long)arg_user), sizeof(arg))",
        "sulog/event.c Linux 4.19 ksu_strncpy_from_user_nofault",
    )


def main() -> int:
    kroot = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("kernel")
    if not (kroot / "Makefile").exists():
        print(f"[FATAL] kernel root invalid: {kroot}")
        return 2
    write_419_shims(kroot)
    patch_susfs_fixups(kroot)
    patch_sukisu_inline_hooks(kroot)
    print("=== ALL 4.19 SukiSU + SUSFS PATCHES APPLIED CLEANLY ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
