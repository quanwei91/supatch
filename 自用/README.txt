suzhi_loader_menu - 交互式 KPM 加载器菜单工具 (arm64)
======================================================

用途
----
在临时 root 的 Android 设备上，以菜单形式加载/卸载 5.10 补丁(agent .ko)
与任意 KPM(.kpm，含闭源)。每次进入菜单都会先打印当前已加载的 KPM 状态。

文件
----
  suzhi_loader_menu     交叉编译好的 arm64 可执行程序（推送到设备运行）
  suzhi_loader_menu.c   源码（改造自 helper/suzhi_loader.c）
  build_menu.bat        Windows 侧交叉编译脚本（需要 NDK r25c）

硬性要求（工具启动时会自动自检，不满足会逐项提示 FAIL）
--------------------------------------------------------
  0. 环境自检：菜单选 0 可随时重跑。
  1. root + CAP_SYS_MODULE
       必须 su 运行。finit_module / delete_module / open(/dev/suzhi_loader)
       都要求 root。如果自检显示非 root，先:
         su
  2. kernel.kptr_restrict=0（改配置命令）
       必须为 0，否则 /proc/kallsyms 所有符号地址显示为 0，锚无法解析。
       PGZ110 默认是 2，且每次重启会重置回 2。
       工具启动时会自动处理（等价于手动执行）：
         sysctl -w kernel.kptr_restrict=0
       自检会显示 "kptr_restrict=0（已自动处理）" 是否成功。
  3. /proc/kallsyms 可读且含 kallsyms_lookup_name
       GKI 5.10 内核 + KALLSYMS 开启时满足；配合第 2 条地址才可见。
  4. 架构 arm64 (aarch64)
       工具的模块装载系统调用号是 arm64 专属（__NR_finit_module=280）。
  5. 5.10 补丁(agent) 文件在位
       kpm_host-gki-5.10.ko
       （来自 build/build_510.sh 产物 build/kpm_host-gki-5.10.ko）
       默认路径 /data/local/tmp/kpm_host-gki-5.10.ko，可放入或菜单1输入其它路径。
  6. 你要加载的 .kpm 文件（自己本机的，或别人闭源的都行，≤16MB）
       菜单2 每次输入完整路径。

部署步骤
--------
  1. 把下面三个文件 push 到设备 /data/local/tmp/ ：
       adb push suzhi_loader_menu       /data/local/tmp/
       adb push kpm_host-gki-5.10.ko    /data/local/tmp/
       你的xxx.kpm                       /data/local/tmp/
     （补丁默认路径为 /data/local/tmp/kpm_host-gki-5.10.ko，菜单1可直接回车）

  2. 提权运行：
       adb shell
       su
       cd /data/local/tmp
       chmod 755 suzhi_loader_menu
       ./suzhi_loader_menu

菜单操作
--------
  0. 环境自检    重跑硬性要求全项检查（root/kptr_restrict/锚/arch/补丁在位）。
  1. 加载5.10补丁  提示输入 agent ko 路径，默认 /data/local/tmp/kpm_host-gki-5.10.ko；
                 回车用默认。自动确保 kptr_restrict=0 → 读 /proc/kallsyms 拿
                 kallsyms_lookup_name 锚 → finit_module 装入 agent(/dev/suzhi_loader)。
  2. 加载KPM (输入路径)  输入 .kpm 完整路径（如 /data/local/tmp/xxx.kpm），
                     ioctl LOAD 一整包交给内核。闭源 KPM 同样适用。
  3. 卸载KPM和补丁  ioctl UNLOAD 卸掉 KPM，再 rmmod agent。
                     只卸载、不会去恢复 KPM 已做的内存修改。
  4. 退出

每次回到菜单都会显示：
  [状态] agent: 已加载 | 内存中 KPM: <名称> (base=0x.. size=..)
判断完全基于 /dev/suzhi_loader 的 STATUS ioctl，不依赖 /dev/suzhi_NQ，
所以别人闭源 KPM 的名字也能正常读出来。

重编工具
--------
  Windows 上（需 NDK r25c）：
      build_menu.bat
  或指定 NDK 路径：
      build_menu.bat D:\android-ndk-r25c