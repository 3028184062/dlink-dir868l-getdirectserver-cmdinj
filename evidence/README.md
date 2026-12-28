# Evidence

Evidence set for the GetDirectServer uid-cookie command-injection finding,
in the order it should be archived:

1. Three full run logs of `python3 poc.py` (the complete terminal output
   including the verdict line and exit code 0).
2. The latency evidence: each log shows the clean control-request baseline
   and the injected request delayed by approximately the injected
   `sleep 8` duration.
3. Cleanup statement: the default payload is `sleep 8` only; it writes no
   file and changes no configuration, so there is nothing to clean up.

Redaction rules:

- Remove real passwords, HMAC token values, uid cookies, and any session
  material. The default PoC never prints them; do not add them.
- Remove internal host paths and real intranet addresses.
- Do not fabricate logs or screenshots. Asserted-but-unobserved output is
  not evidence.

Actual sanitized run logs:

Three consecutive end-to-end runs of the current `poc.py` on 2026-12-28
against the FirmAE full-system QEMU emulation of firmware 2.05WWB02. Each
log is the verbatim terminal output; each run exited with code 0 and
reported `[VULNERABLE]`. The logs contain live latency measurements, so
they differ in their numeric values; the verdict and exit-code lines are
identical. The default PoC never prints session material, so nothing was
redacted — nothing sensitive was printed.

- `poc_run1.log`: baseline 6.3s, injected 14.3s (+8.0s).
- `poc_run2.log`: baseline 6.3s, injected 14.4s (+8.1s).
- `poc_run3.log`: baseline 6.3s, injected 14.8s (+8.6s).
