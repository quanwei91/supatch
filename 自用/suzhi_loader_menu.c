// SPDX-License-Identifier: GPL-2.0
/*
 * suzhi_loader_menu.c - interactive menu front-end for the resident loader
 * agent (/dev/suzhi_loader). Device-side root tool (arm64).
 *
 * Menu:
 *   1. 加载5.10补丁    finit_module the resident agent .ko (kpm_host-gki-5.10.ko)
 *   2. 加载KPM         ioctl(LOAD) an arbitrary .kpm (closed-source KPM ok:
 *                      whole image is copied in as one memory buffer)
 *   3. 卸载KPM和补丁   ioctl(UNLOAD) the .kpm, then rmmod the agent
 *   4. 退出
 *
 * Every loop iteration first prints STATUS from /dev/suzhi_loader so the
 * currently-resident KPM is always visible. No dependency on /dev/suzhi_NQ:
 * the loaded-image name comes from the KPM's own modinfo via STATUS->name,
 * which works for third-party/closed-source .kpm images too.
 *
 * The ioctl layout below MUST stay byte-identical to src/kpm_ctl.c.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifndef __NR_finit_module
#define __NR_finit_module 280 /* arm64 */
#endif
#ifndef __NR_delete_module
#define __NR_delete_module 106 /* arm64 */
#endif

#define DEV_NODE "/dev/suzhi_loader"
#define DEFAULT_AGENT_KO "/data/local/tmp/kpm_host-gki-5.10.ko"

#define KPM_CTL_ARGS_MAX 256

struct kpm_ctl_load {
	const char *data;
	unsigned long len;
	char args[KPM_CTL_ARGS_MAX];
};

struct kpm_ctl_status {
	unsigned long base;
	unsigned long size;
	unsigned long text_size;
	char name[64];
	int loaded;
	int version;
};

#define KPM_CTL_IOCTL_BASE 'S'
#define SUZHI_LOADER_LOAD   _IOW(KPM_CTL_IOCTL_BASE, 1, struct kpm_ctl_load)
#define SUZHI_LOADER_UNLOAD _IO(KPM_CTL_IOCTL_BASE, 2)
#define SUZHI_LOADER_STATUS _IOR(KPM_CTL_IOCTL_BASE, 3, struct kpm_ctl_status)

static void dmesg_tail(void)
{
	FILE *f = popen("dmesg 2>/dev/null | tail -20", "r");
	char buf[256];

	if (!f)
		return;
	while (fgets(buf, sizeof(buf), f))
		fputs(buf, stderr);
	pclose(f);
}

static void read_line(char *buf, size_t size)
{
	if (!fgets(buf, (int)size, stdin))
		buf[0] = '\0';
	buf[size - 1] = '\0';
	{
		size_t n = strlen(buf);
		while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
			buf[--n] = '\0';
	}
}

/* --- kptr_restrict: auto-set to 0 (hard requirement) -------------- */

static int ensure_kptr_restrict0(void)
{
	static const char *path = "/proc/sys/kernel/kptr_restrict";
	char cur[8] = {0};
	int fd, rc = -1;

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror(path);
		return -1;
	}
	if (read(fd, cur, sizeof(cur) - 1) > 0 && strcmp(cur, "0") == 0) {
		close(fd);
		return 0; /* already 0, nothing to do */
	}
	lseek(fd, 0, SEEK_SET);
	if (write(fd, "0", 1) == 1)
		rc = 0;
	else {
		perror(path);
		rc = -1;
	}
	close(fd);

	/* fallback: try the sysctl tool if direct write failed */
	if (rc) {
		int s = system("sysctl -w kernel.kptr_restrict=0 2>/dev/null >/dev/null");
		if (s == 0)
			rc = 0;
	}
	return rc;
}

/* --- /proc/kallsyms anchor lookup -------------------------------- */

static unsigned long ksym_lookup(const char *want)
{
	FILE *f = fopen("/proc/kallsyms", "r");
	char line[512];
	unsigned long addr = 0;

	if (!f) {
		perror("fopen /proc/kallsyms");
		return 0;
	}
	while (fgets(line, sizeof(line), f)) {
		char name[256];
		char type;
		unsigned long a;

		if (sscanf(line, "%lx %c %255s", &a, &type, name) != 3)
			continue;
		if (strcmp(name, want) == 0) {
			addr = a;
			break;
		}
	}
	fclose(f);
	return addr;
}

/* --- agent control node ------------------------------------------ */

static int dev_open(void)
{
	int fd, tries;

	for (tries = 0; tries < 25; tries++) {
		fd = open(DEV_NODE, O_RDWR);
		if (fd >= 0)
			return fd;
		if (errno != ENOENT)
			break;
		usleep(100 * 1000);
	}
	perror("open " DEV_NODE);
	return -1;
}

static int dev_exists(void)
{
	return access(DEV_NODE, F_OK) == 0;
}

/* --- STATUS -------------------------------------------------------- */

static int do_status(struct kpm_ctl_status *out)
{
	struct kpm_ctl_status st;
	int fd;

	memset(&st, 0, sizeof(st));
	fd = dev_open();
	if (fd < 0)
		return -1;
	if (ioctl(fd, SUZHI_LOADER_STATUS, &st)) {
		perror("ioctl STATUS");
		close(fd);
		return -1;
	}
	close(fd);
	if (out)
		*out = st;
	return 0;
}

static int agent_loaded(void)
{
	if (!dev_exists())
		return 0;
	if (access(DEV_NODE, R_OK | W_OK) != 0)
		return 0;
	return 1;
}

/* --- 0. 环境自检 (hard requirements) ----------------------------- */

static void print_check(const char *name, int ok, const char *hint)
{
	printf("  [%s] %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok && hint)
		printf("       -> %s\n", hint);
}

static void check_env(void)
{
	int ok;

	printf("\n=== 环境自检 ===\n");

	/* 1. root + CAP_SYS_MODULE */
	ok = (geteuid() == 0);
	print_check("root（需 su 运行）", ok,
		    ok ? NULL : "请以 root 运行：su 后执行 ./suzhi_loader_menu");

	/* 2. kernel.kptr_restrict=0（自动改配置） */
	ok = (ensure_kptr_restrict0() == 0);
	print_check("kptr_restrict=0（已自动处理）", ok,
		    ok ? NULL : "写入失败，请手动执行：sysctl -w kernel.kptr_restrict=0");

	/* 3. /proc/kallsyms 锚可见 */
	ok = (ksym_lookup("kallsyms_lookup_name") != 0);
	print_check("锚 kallsyms_lookup_name 可解析", ok,
		    ok ? NULL : "kallsyms 地址全 0，检查上面 kptr_restrict 项");

	/* 4. arch */
#ifdef __aarch64__
	ok = 1;
	print_check("架构 aarch64", 1, NULL);
#else
	ok = 0;
	print_check("架构 aarch64", 0, "本工具只支持 arm64 设备");
#endif

	/* 5. 补丁文件在位 */
	ok = (access(DEFAULT_AGENT_KO, R_OK) == 0);
	print_check("补丁文件在位 " DEFAULT_AGENT_KO, ok,
		    ok ? NULL : "请将 kpm_host-gki-5.10.ko 放到该路径，或菜单1输入实际路径");

	/* 6. agent 是否已加载 */
	ok = agent_loaded();
	print_check("agent 已加载(/dev/suzhi_loader)", ok,
		    ok ? NULL : "选择菜单1 加载补丁");

	printf("=== 自检完成 ===\n");
}

/* --- 1. 加载5.10补丁 (agent .ko) -------------------------------- */

static int do_insmod_agent(const char *ko_path, const char *anchor)
{
	unsigned long anchor_addr;
	char syms[2048];
	int ko, rc;

	/* hard requirement: kptr_restrict must be 0 (re-check every time) */
	if (ensure_kptr_restrict0() != 0) {
		fprintf(stderr, "[!] kernel.kptr_restrict still not 0, anchor may be hidden\n");
		return 1;
	}

	anchor_addr = ksym_lookup(anchor);
	if (!anchor_addr) {
		fprintf(stderr, "[!] anchor symbol %s not found in /proc/kallsyms\n",
			anchor);
		return 1;
	}
	printf("[*] anchor %s = 0x%lx\n", anchor, anchor_addr);

	snprintf(syms, sizeof(syms), "kpm_syms=%s:0x%lx", anchor, anchor_addr);
	printf("[*] agent params: %s\n", syms);

	if (dev_exists()) {
		printf("[*] agent already loaded, skipping insmod\n");
		return 0;
	}

	ko = open(ko_path, O_RDONLY);
	if (ko < 0) {
		fprintf(stderr, "[!] 补丁文件不存在或不可读: %s\n", ko_path);
		return 1;
	}
	rc = syscall(__NR_finit_module, ko, syms, 0);
	if (rc) {
		fprintf(stderr, "[!] finit_module: %s (rc=%d)\n", strerror(errno), rc);
		close(ko);
		dmesg_tail();
		return 1;
	}
	close(ko);
	printf("[*] agent up\n");
	usleep(200 * 1000);
	return 0;
}

/* --- 2. 加载KPM (任意路径, 含闭源) ------------------------------ */

static int do_load_kpm(const char *kpm_path)
{
	struct kpm_ctl_load cl;
	struct stat st;
	char *payload;
	int fd, rc;

	if (!agent_loaded()) {
		fprintf(stderr, "[!] agent not loaded, select 1 first\n");
		return 1;
	}
	if (stat(kpm_path, &st) || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) {
		fprintf(stderr, "[!] bad .kpm file %s\n", kpm_path);
		return 1;
	}
	payload = malloc(st.st_size);
	if (!payload) {
		perror("malloc");
		return 1;
	}
	{
		FILE *f = fopen(kpm_path, "rb");
		if (!f || fread(payload, 1, st.st_size, f) != (size_t)st.st_size) {
			fprintf(stderr, "[!] read %s failed\n", kpm_path);
			if (f)
				fclose(f);
			free(payload);
			return 1;
		}
		fclose(f);
	}

	memset(&cl, 0, sizeof(cl));
	cl.data = payload;
	cl.len = (unsigned long)st.st_size;

	fd = dev_open();
	if (fd < 0) {
		free(payload);
		return 1;
	}
	printf("[*] ioctl LOAD (%lu bytes)\n", cl.len);
	rc = ioctl(fd, SUZHI_LOADER_LOAD, &cl);
	if (rc) {
		fprintf(stderr, "[!] ioctl LOAD: %s (rc=%d)\n", strerror(errno), rc);
		free(payload);
		close(fd);
		dmesg_tail();
		return 1;
	}
	free(payload);
	close(fd);
	printf("[*] .kpm loaded ok\n");
	return 0;
}

/* --- 3. 卸载KPM + 补丁 ------------------------------------------- */

static int do_unload_kpm(void)
{
	int fd = dev_open();

	if (fd < 0)
		return 1;
	if (ioctl(fd, SUZHI_LOADER_UNLOAD)) {
		fprintf(stderr, "[!] ioctl UNLOAD: %s\n", strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);
	printf("[*] .kpm unloaded ok\n");
	return 0;
}

static void do_rmmod_agent(void)
{
	int rc;

	rc = syscall(__NR_delete_module, "kpm_host", 0);
	if (rc)
		fprintf(stderr, "[!] delete_module(kpm_host): %s (rc=%d)\n",
			strerror(errno), rc);
	else
		printf("[*] agent removed\n");
}

static int do_unload_all(void)
{
	int rc = 0;

	if (agent_loaded()) {
		struct kpm_ctl_status st;

		if (do_status(&st) == 0 && st.loaded)
			rc |= do_unload_kpm();
		do_rmmod_agent();
		usleep(200 * 1000); /* let the node get removed before next banner */
	} else {
		printf("[*] agent not loaded\n");
	}
	return rc;
}

/* --- banner -------------------------------------------------------- */

static void print_banner(void)
{
	struct kpm_ctl_status st;

	printf("\n=== KPM 加载器菜单 ===\n");

	if (!agent_loaded()) {
		printf("[状态] agent: 未加载 | 内存中 KPM: 无\n");
		return;
	}
	if (do_status(&st) == 0) {
		if (st.loaded)
			printf("[状态] agent: 已加载 | 内存中 KPM: %s (base=0x%lx size=%lu)\n",
			       st.name[0] ? st.name : "?", st.base, st.size);
		else
			printf("[状态] agent: 已加载 | 内存中 KPM: 无\n");
	} else {
		printf("[状态] agent: 已加载 (状态查询失败)\n");
	}
}

static void print_menu(void)
{
	printf("\n"
	       "0. 环境自检\n"
	       "1. 加载5.10补丁\n"
	       "2. 加载KPM (输入路径)\n"
	       "3. 卸载KPM和补丁\n"
	       "4. 退出\n"
	       "请输入:");
}

/* --- main ---------------------------------------------------------- */

int main(int argc, char **argv)
{
	const char *anchor = "kallsyms_lookup_name";
	char buf[2048];
	int again;

	(void)argc;
	(void)argv;

	printf("=== suzhi loader menu ===\n");
	check_env();
	if (!dev_exists())
		printf("[*] agent not loaded yet (select 1 to load the 5.10 patch)\n");

	for (again = 1; again;) {
		print_banner();
		print_menu();

		read_line(buf, sizeof(buf));
		if (!strcmp(buf, "0")) {
			check_env();
		} else if (!strcmp(buf, "1")) {
			char ko[512] = DEFAULT_AGENT_KO;
			printf("[*] agent ko path [%s]: ", DEFAULT_AGENT_KO);
			fflush(stdout);
			read_line(ko, sizeof(ko));
			if (!ko[0])
				strncpy(ko, DEFAULT_AGENT_KO, sizeof(ko) - 1);
			ko[sizeof(ko) - 1] = '\0';
			do_insmod_agent(ko, anchor);
		} else if (!strcmp(buf, "2")) {
			char kpm[1024];
			printf("[*] .kpm path: ");
			fflush(stdout);
			read_line(kpm, sizeof(kpm));
			if (!kpm[0]) {
				fprintf(stderr, "[!] empty path\n");
			} else {
				do_load_kpm(kpm);
			}
		} else if (!strcmp(buf, "3")) {
			do_unload_all();
		} else if (!strcmp(buf, "4")) {
			again = 0;
		} else {
			printf("[!] unknown choice\n");
		}
	}
	printf("bye\n");
	return 0;
}