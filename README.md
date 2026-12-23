# supatch-oss

基于临时 root 的常驻 KPM 加载器（GKI 5.10 / 5.15 / 6.1 / 6.6 … 通用方案）。

在 `su` 环境下，通过 `finit_module` 装入一个常驻加载器 agent（标准 LKM），
用户态用 `kallsyms_lookup_name` 地址作唯一锚点（`kpm_syms` 模块参数），agent
运行时解析全部内核符号，再通过 `/dev/suzhi_loader` 的 ioctl 把 `.kpm` 整包
作为内存缓冲装载进内核。kprobe-free，不依赖 KernelSU / APatch API。

## 核心认知：为什么需要云编译，而不是"一份通用 .ko"

标准 LKM 的 `.gnu.linkonce.this_module` 段就是编译期的 `struct module` 布局，
内核 `load_module` 直接把它当自己的 `struct module` 用，并按**内核编译期**的
字段偏移解释。因此 agent 的 `struct module` 布局必须与目标内核逐字节一致，
否则 `finit_module` 会在 `mod_sysfs_setup` 解引用野指针直接崩溃（实机已复现：
6.1.176 编译的 ko 装到 6.1.138，`this_module` 1024B vs 1088B、`exit` 偏移
968 vs 984，崩溃于 `mod_sysfs_setup+0x208`）。

vermagic 的版本串在 `CONFIG_MODVERSIONS` 下会被 `same_magic()` 忽略，但
**结构布局是编译期 ABI，绕不过去**。所以本方案不追求"一份 agent 通吃"，而是
提供一条确定性流水线：**精确内核提交 + 目标机 `/proc/config.gz` → 自动编译
出对应 agent → 用目标机 BTF 静态校验布局 → 产出可部署的 `.ko`**。同一套流程
对 6.1 / 6.6 / 6.12 等任意 GKI 分支都成立。

## 目录结构

```
.
├── src/                    agent 内核源码
│   ├── kpm_host_core.c     活表解析 + 内存装载 + CFI/KCFI 中和
│   ├── kpm_host_re.c       aarch64 RELA 重定位
│   ├── kpm_ctl.c           /dev/suzhi_loader + ioctl(LOAD/UNLOAD/STATUS)
│   └── kpm_insn.h / kpm_host.h / Makefile
├── helper/suzhi_loader.c   用户态驱动（需先确保 kernel.kptr_restrict=0）
├── scripts/
│   ├── build_agent.sh      通用编译脚本（喂 KDIR + CONFIG + CLANG_BIN）
│   └── check_layout.py     布局门槛：BTF struct module vs ko this_module
├── configs/                示例目标机物料（6.1.138 ruyi）
│   ├── device_6.1.138.config.gz
│   └── vmlinux_6.1.138.btf
├── build/                  5.10 / 5.15 构建脚本与各版本预编译 agent（含 6.1.138 GKI）
├── test/                   设备端冒烟测试
├── 自用/                   自用交互式加载菜单工具
└── .github/workflows/build-agent.yml   云编译工作流
```

## 云编译（GitHub Actions）

Fork 本仓库后，在 Actions 里手动触发 `Build KPM Loader Agent`，填：

| 输入 | 含义 | 6.1.138 示例 |
|---|---|---|
| `kernel_repo` | GKI 内核仓库 | `https://android.googlesource.com/kernel/common` |
| `kernel_ref` | 精确 commit/tag | `0c3d559bcd85c64dae9c9c9687abbe5347fff3ad`（tag `android14-6.1-2025-06_r15`） |
| `config_file` | 目标机 `/proc/config.gz` | `configs/device_6.1.138.config.gz` |
| `btf_file` | 目标机 `/sys/kernel/btf/vmlinux` | `configs/vmlinux_6.1.138.btf` |
| `clang_version` | LLVM 主版本 | `17`（6.1 用 17；6.6 用 17+） |

工作流会克隆精确内核树、灌入配置、编译 agent，最后跑 `check_layout.py` 静态
校验 `this_module` 大小与 `init`/`exit` 重定位偏移，通过后才上传产物。校验不
通过不会产出 `.ko`，避免把会崩内核的件交出去。

换 6.6 等分支：只需把 `kernel_ref` 换成目标机对应的精确 commit，并提供该机
的 `config.gz` 与 `btf`，其余不变。

## 本地编译

```bash
KDIR=<精确内核树> \
CONFIG=<目标机 /proc/config.gz> \
CLANG_BIN=/usr/lib/llvm-17/bin \
bash scripts/build_agent.sh

python3 scripts/check_layout.py --btf <目标机 vmlinux.btf> --ko kpm_host.ko
```

## 目标机部署

```bash
sysctl -w kernel.kptr_restrict=0      # 让 /proc/kallsyms 暴露锚点地址
# 先把 kpm_host.ko 与 suzhi_loader 推到 /data/local/tmp/
su -c './suzhi_loader load kpm_host.ko your.kpm'
```

装载成功后可通过 `/dev/suzhi_loader` ioctl，以及 KPM 注册的 `/dev/<name>` 设备
与内核态功能交互（如硬件断点、内存读写等，此处不提供个人所用模块）。

## CFI 后端

- 5.10 / 5.15（classic CFI）：注册 no-op cfi_check shadow + 中和 `__cfi_slowpath`。
- 6.1+（KCFI）：`report_cfi_failure()` 前 8 字节改为 `mov w0,#1; ret`（返回
  `BUG_TRAP_TYPE_WARN`），让 `cfi_handler` 跳过 BRK 放行；卸载时恢复。
- 按 `LINUX_VERSION_CODE` 严格隔离，5.10 行为不变。

## 硬性要求（自检清单）

| 项 | 要求 |
|---|---|
| 权限 | root + CAP_SYS_MODULE |
| 内核参数 | `kernel.kptr_restrict=0`（工具自动处理） |
| 符号表 | `/proc/kallsyms` 可读，锚 `kallsyms_lookup_name` 可见 |
| 架构 | aarch64 |
| 内核版本 | GKI 5.10 / 5.15 / 6.1 / 6.6（agent 需对应版本编译，vermagic 须匹配） |

## 说明

KPM（`.kpm`）本身由项目内其它工具链编译，不在本仓库内。基于 GKI 5.10 设计，
思路文档见 `suzhi.md`。仅供研究参考。

于 2026/12/24 构建 GKI 6.1 在 小米mixflip（Apatch）环境下通过冒烟测试，模块加载正常解析完整
5.10 系参考设备为 "一加Ace竞速版"（Sukisu）环境。
