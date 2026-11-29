"""LibFuzzer harness generation, sanitizer builds, crash reproduction & minimization.

Discipline (per the research brief):
  * A generated harness is a DRAFT. It identifies the function's dependencies and the
    initialization it likely needs; it does NOT assume an arbitrary function is safe to
    run outside its original environment.
  * Auto build+run is only attempted for SELF-CONTAINED targets (no unresolved deps),
    e.g. local vulnerable fixtures or operator-prepared parsers.
  * A crash is DYNAMIC reproduction evidence of a memory-safety bug — NOT, by itself,
    proof of exploitability (see engine.confirm()).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

_PTR_RE = re.compile(r"(char|uint8_t|int8_t|unsigned char|void|u_?int8|byte)\s*\*")
_LEN_RE = re.compile(r"(size_t|unsigned|uint\d+_t|int|u?int)\b")
_LEN_NAME = re.compile(r"(len|size|count|n|bytes|length)", re.I)

# Functions we treat as "provided by the C runtime" (not unresolved deps).
_STDLIB = {"memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strlen",
           "sprintf", "snprintf", "malloc", "free", "calloc", "realloc", "printf",
           "__builtin_memcpy", "helper"}  # 'helper' only for the self-contained demo fixture


@dataclass
class FuzzCandidate:
    func: str
    buffer_param: tuple[str, str]       # (type, name)
    len_param: tuple[str, str] | None
    line: int
    dependencies: list[str] = field(default_factory=list)   # non-stdlib callees
    self_contained: bool = False


def identify_candidates(analysis) -> list[FuzzCandidate]:
    """Heuristic: a parser takes a pointer (buffer) + (ideally) an integer length."""
    out = []
    for fn in analysis.functions:
        if not fn.params:
            continue
        buf = next(((t, n) for (t, n) in fn.params if _PTR_RE.search(t)), None)
        if not buf:
            continue
        length = next(((t, n) for (t, n) in fn.params
                       if _LEN_RE.search(t) and _LEN_NAME.search(n or "")), None)
        deps = [c for c in analysis.callgraph.get(fn.name, []) if c not in _STDLIB]
        out.append(FuzzCandidate(func=fn.name, buffer_param=buf, len_param=length,
                                 line=fn.line, dependencies=deps,
                                 self_contained=(len(deps) == 0)))
    return out


def generate_harness(candidate: FuzzCandidate, target_header: str | None = None) -> str:
    bt, bn = candidate.buffer_param
    cast = "(char *)" if "char" in bt else f"({bt})"
    # Map the fuzzer's (buf,size) onto the target signature; `size` is the input length.
    call = (f"{candidate.func}({cast}buf, (unsigned)size);"
            if candidate.len_param else f"{candidate.func}({cast}buf);")
    deps = ", ".join(candidate.dependencies) or "none detected"
    inc = f'#include "{target_header}"\n' if target_header else ""
    decl = "" if target_header else f"/* declare or #include the real prototype of {candidate.func} */\n"
    return f"""// AUTO-GENERATED LibFuzzer harness (DRAFT) for `{candidate.func}` @ line {candidate.line}
// REQUIRED REVIEW:
//   * Dependencies (must be linked/defined): {deps}
//   * Required initialization: {"NONE detected (self-contained)" if candidate.self_contained
                                  else "UNVERIFIED — the function calls the deps above; it may need"
                                       " peripheral/state init before it is safe to call in isolation."}
//   * Do NOT run until dependencies/init are satisfied in the build.
#include <stdint.h>
#include <stddef.h>
{inc}{decl}
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t size) {{
    {call}
    return 0;
}}
"""


def build_harness(harness_src: str, target_sources: list[str], out_bin: str,
                  extra_flags: list[str] | None = None, timeout: int = 180) -> dict:
    """Compile harness + target sources with libFuzzer + ASan + UBSan.

    C targets are compiled with `clang` (C linkage) to objects, then linked with the
    C++ harness — so `extern "C"` prototypes resolve correctly.
    """
    if not shutil.which("clang++") or not shutil.which("clang"):
        return {"status": "unavailable", "detail": "clang/clang++ not found"}
    san_lib = ["-g", "-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    objs = []
    for src in target_sources:
        obj = f"{out_bin}_{os.path.basename(src)}.o"
        comp = "clang" if src.endswith(".c") else "clang++"
        p = subprocess.run([comp, *san_lib, *(extra_flags or []), "-c", src, "-o", obj],
                           capture_output=True, text=True, timeout=timeout)
        if not os.path.exists(obj):
            return {"status": "build-failed", "stage": f"compile {src}", "stderr": p.stderr[-2000:]}
        objs.append(obj)
    hpath = out_bin + "_harness.cc"
    open(hpath, "w").write(harness_src)
    link = ["clang++", *san_lib, "-fsanitize=fuzzer", hpath, *objs, "-o", out_bin]
    p = subprocess.run(link, capture_output=True, text=True, timeout=timeout)
    ok = os.path.exists(out_bin)
    return {"status": "built" if ok else "build-failed", "cmd": " ".join(link),
            "stderr": p.stderr[-2000:] if not ok else ""}


def run_fuzzer(binary: str, workdir: str, max_total_time: int = 10) -> dict:
    """Run briefly. Returns crash path + sanitizer summary if a crash is found."""
    corpus = os.path.join(workdir, "corpus"); os.makedirs(corpus, exist_ok=True)
    p = subprocess.run([binary, corpus, f"-max_total_time={max_total_time}",
                        "-print_final_stats=1", f"-artifact_prefix={workdir}/"],
                       capture_output=True, text=True, timeout=max_total_time + 60)
    out = p.stdout + p.stderr
    crash = next((os.path.join(workdir, f) for f in os.listdir(workdir)
                  if f.startswith(("crash-", "oom-", "timeout-"))), None)
    return {"crashed": crash is not None, "crash": crash,
            "summary": _triage(out), "raw_tail": out[-1500:]}


def minimize(binary: str, crash: str, workdir: str, timeout: int = 60) -> str | None:
    if not crash:
        return None
    out = os.path.join(workdir, "min-crash")
    try:
        subprocess.run([binary, "-minimize_crash=1", f"-exact_artifact_path={out}",
                        "-runs=2000", crash], capture_output=True, text=True, timeout=timeout)
        return out if os.path.exists(out) else crash
    except Exception:  # noqa: BLE001
        return crash


def _triage(output: str) -> str:
    for key in ("ERROR: AddressSanitizer:", "runtime error:", "SUMMARY:"):
        for line in output.splitlines():
            if key in line:
                return line.strip()
    return "no sanitizer error parsed"
