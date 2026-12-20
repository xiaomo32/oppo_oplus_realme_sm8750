import re
import sys
from pathlib import Path

TARGET = Path("common/arch/arm64/kernel/cpuinfo.c")
MARKER = "kirin9020_c_show_spoof"

HEADERS = [
    "#include <linux/sched.h>",
    "#include <linux/string.h>",
    "#include <linux/seq_file.h>",
]

HELPER_CODE = r'''
static bool kirin9020_match_comm(const char *comm)
{
    if (!comm || !comm[0])
        return false;
    if (strcmp(comm, "MainThread-UE4") == 0)
        return true;
    if (strncmp(comm, "com.garena.game", 15) == 0)
        return true;
    if (strncmp(comm, "RenderThread", 12) == 0)
        return true;
    return false;
}

static bool kirin9020_is_target(void)
{
    struct task_struct *t = current;
    struct task_struct *leader = (t && t->group_leader) ? t->group_leader : NULL;

    if (leader && kirin9020_match_comm(leader->comm))
        return true;
    if (t && kirin9020_match_comm(t->comm))
        return true;
    return false;
}

static int kirin9020_c_show_spoof(struct seq_file *m)
{
    int cpu;
    unsigned int part;

    seq_puts(m, "Processor\t: AArch64 Processor rev 0 (aarch64)\n");

    for_each_possible_cpu(cpu) {
        if (cpu <= 3)
            part = 0xd24;
        else if (cpu <= 6)
            part = 0xd47;
        else
            part = 0xd06;

        seq_printf(m, "processor\t: %d\n", cpu);
        seq_puts(m, "BogoMIPS\t: 2000.00\n");
        seq_puts(m, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti\n");
        seq_puts(m, "CPU implementer\t: 0x48\n");
        seq_puts(m, "CPU architecture: 8\n");
        seq_puts(m, "CPU variant\t: 0x2\n");
        seq_printf(m, "CPU part\t: 0x%x\n", part);
        seq_puts(m, "CPU revision\t: 0\n");
        seq_printf(m, "CPU physical\t: %d\n\n", cpu);
    }

    seq_puts(m, "Hardware\t: HUAWEI Kirin 9020\n\n");
    return 0;
}
'''


def inject_headers(src: str) -> str:
    missing = [h for h in HEADERS if h not in src]
    if not missing:
        return src
    matches = list(re.finditer(r"^#include\s+<[^>]+>\s*$", src, flags=re.M))
    if matches:
        idx = matches[-1].end()
        return src[:idx] + "\n" + "\n".join(missing) + src[idx:]
    return "\n".join(missing) + "\n" + src


def main() -> int:
    if not TARGET.exists():
        print(f"[ERR] 未找到 {TARGET}")
        return 1

    src = TARGET.read_text(encoding="utf-8")
    if MARKER in src:
        print("[SKIP] 已包含麒麟9020补丁，跳过")
        return 0

    src = inject_headers(src)

    match = re.search(
        r"^(static\s+int\s+c_show\s*\(\s*struct\s+seq_file\s*\*\s*m\s*,\s*void\s*\*\s*v\s*\)\s*\{)",
        src,
        flags=re.M,
    )
    if not match:
        print("[ERR] 未匹配到 c_show(struct seq_file *m, void *v)")
        return 1

    hook = (
        "\n\tif (kirin9020_is_target())\n"
        "\t\treturn kirin9020_c_show_spoof(m);\n"
    )

    new_src = (
        src[: match.start()]
        + HELPER_CODE.lstrip("\n")
        + "\n"
        + match.group(1)
        + hook
        + src[match.end() :]
    )

    TARGET.write_text(new_src, encoding="utf-8")

    verify = TARGET.read_text(encoding="utf-8")
    if MARKER not in verify:
        print("[ERR] 写入后校验失败")
        return 1

    print("[OK] cpuinfo.c 麒麟9020补丁注入完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
