# Research Session — OpenBLT static source analysis

- **Target:** OpenBLT bootloader (github.com/feaser/openblt), commit `64beeee`
- **Scope:** `Target/Source/` (first 400 C/H files)
- **Engine:** Aegis embedded module — Clang AST (precise) with regex fallback
- **Status:** static only. **No vulnerability claimed.** All items are POTENTIAL signals
  that require human verification of reachability and attacker-controlled input.

## Results (reproducible)
```
files scanned: 400     functions: 2075     signals (deduped): 132
CWE histogram: { CWE-369 (division): 75, CWE-120 (unbounded/length memcpy): 57 }
```
Representative signals (POTENTIAL — not findings):
- `third_party/uip/uip/uip_arp.c:198,241` — `memcpy` (uIP ARP handling): verify length is
  bounded and not attacker-controlled from the network frame.
- `third_party/uip/unix/tapdev.c:112`, `clock-arch.c:53` — division: ensure divisor non-zero.

## Honest assessment
- Most memcpy signals are in the bundled **uIP** TCP/IP stack (third_party), not OpenBLT's own
  bootloader core — relevant only if that stack is built in and fed attacker-controlled frames.
- No signal has been traced input→sink or reproduced; none is CONFIRMED.
- **Next justified step** (not yet done): pick one network-reachable `memcpy` in uIP, trace
  whether the length derives from an attacker-controlled header field, and — only if a
  self-contained parser can be isolated — generate a libFuzzer harness (dependencies/init
  documented) and attempt reproduction under ASan. A crash would be DYNAMIC evidence, still
  not CONFIRMED until security impact is separately demonstrated.

## Limitations
- OpenBLT firmware headers do not compile standalone (HAL/board deps) → many files fall back to
  the regex engine; AST precision applies to host-buildable files (e.g. uIP unix glue).
- No STM32 hardware → no hardware-in-the-loop validation.
