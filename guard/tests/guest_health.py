"""Synthetic guest process used by the Sony-kernel health tests."""
from pathlib import Path
import subprocess
import sys


def build_mock_im_elf(tmp_path: Path) -> bytes:
    src = tmp_path / "mock_im.c"
    out = tmp_path / "im.elf"
    src.write_text(
        "#include <fcntl.h>\n"
        "#include <sys/mman.h>\n"
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "    int fd = open(\"/usr/lib/appFw.so\", O_RDONLY);\n"
        "    if (fd >= 0) {\n"
        "        void *p = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);\n"
        "        if (p != MAP_FAILED) pause();\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-musl", "-Os", "-static", str(src), "-o", str(out)],
        check=True,
    )
    return out.read_bytes()
