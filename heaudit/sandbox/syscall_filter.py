import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import platform


class SyscallFilter:
    """L2: 系统调用拦截 — 白名单制，仅允许规则声明的能力等级对应的系统操作"""

    _READ_ONLY_ALLOWED = {
        "open", "read", "readlink", "stat", "fstat", "lstat",
        "access", "getcwd", "getdents", "mmap", "brk",
    }
    _LIMITED_IO_EXTRA = {"write", "close", "mkdir", "rename", "chmod"}
    _AUDIT_MODE_EXTRA = {"connect", "sendto", "recvfrom", "socket"}

    def __init__(self):
        self.platform = platform.system()

    def allowed_syscalls(self, capability) -> set:
        allowed = set(self._READ_ONLY_ALLOWED)
        if capability.value >= 1:
            allowed.update(self._LIMITED_IO_EXTRA)
        if capability.value >= 2:
            allowed.update(self._AUDIT_MODE_EXTRA)
        if capability.value >= 3:
            return None
        return allowed

    def is_sandbox_supported(self) -> bool:
        if self.platform == "Linux":
            try:
                import os
                return os.path.exists("/proc/sys/kernel/seccomp")
            except Exception:
                return False
        return False

    def sandbox_hint(self) -> str:
        if self.platform == "Linux":
            return "seccomp-bpf whitelist (Linux native)"
        elif self.platform == "Windows":
            return "Win32 API hook (Windows — process isolation layer used instead)"
        else:
            return f"{self.platform} — process isolation only (L1)"
