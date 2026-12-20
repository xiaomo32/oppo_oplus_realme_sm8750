from pathlib import Path
import re, sys

p = Path("common/arch/arm64/kernel/cpuinfo.c")
if not p.exists():
    print("未找到 cpuinfo.c")
    sys.exit(1)

s = p.read_text()
if "kirin_is_target_process" in s:
    print("已有麒麟补丁，跳过")
    sys.exit(0)

if "#include <linux/uaccess.h>" not in s:
    s = "#include <linux/uaccess.h>\n#include <linux/sched/mm.h>\n" + s

funcs = r'''
static bool kirin_is_target_process(void)
{
    struct task_struct *leader = current->group_leader;

    if (leader && strcmp(leader->comm, "MainThread-UE4") == 0)
        return true;

    if (current->comm && strcmp(current->comm, "MainThread-UE4") == 0)
        return true;

    return false;
}

static int kirin_show_spoof(struct seq_file *m, void *v)
{
    int cpu = (int)((unsigned long)v - 1);
    unsigned int part;

    if (cpu < 0)
        return 0;

    if (cpu == 0)
        seq_puts(m, "Processor\t: AArch64 Processor rev 0 (aarch64)\n");

    seq_printf(m, "processor\t: %d\n", cpu);
    seq_puts(m, "BogoMIPS\t: 2000.00\n");
    seq_puts(m, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti\n");
    seq_puts(m, "CPU implementer\t: 0x48\n");
    seq_puts(m, "CPU architecture: 8\n");
    seq_puts(m, "CPU variant\t: 0x2\n");

    if (cpu <= 3)
        part = 0xd24;
    else if (cpu <= 6)
        part = 0xd47;
    else
        part = 0xd06;

    seq_printf(m, "CPU part\t: 0x%x\n", part);
    seq_puts(m, "CPU revision\t: 0\n");
    seq_printf(m, "CPU physical\t: %d\n\n", cpu);

    if (cpu == 7)
        seq_puts(m, "Hardware\t: HUAWEI Kirin 9020\n\n");

    return 0;
}
'''

idx = s.find("static int c_show(")
if idx == -1:
    print("未找到 c_show")
    sys.exit(1)

s = s[:idx] + funcs + "\n" + s[idx:]
m = re.search(r'static\s+int\s+c_show\s*\([^)]*\)\s*\{', s)
if not m:
    print("未匹配到 c_show 函数体")
    sys.exit(1)

s = s[:m.end()] + "\n\tif (kirin_is_target_process())\n\t\treturn kirin_show_spoof(m, v);\n" + s[m.end():]
p.write_text(s)
print("Patched cpuinfo.c for Kirin 9020 OK")
