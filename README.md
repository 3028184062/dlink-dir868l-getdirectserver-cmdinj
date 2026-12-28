# D-Link DIR-868L B1 2.05WWB02 — GetDirectServer uid cookie command injection

## Summary

| Field | Value |
|---|---|
| Vendor | D-Link |
| Product | DIR-868L Wireless AC1750 Dual-Band Gigabit Router |
| Hardware revision | B1 |
| Tested firmware | 2.05WWB02 (buildver 2.05, buildno gbbf, buildrev b02, hwver B1, fw_sign wrgac02_dlink.2013gui_dir868lb) |
| CWE | CWE-78 OS command injection |
| Entry point | `GET /dws/api/GetDirectServer` (SharePort Web Access, port 8181) |
| Sink | `/htdocs/fileaccess.cgi` — `system("xmldbc ... -V S_ID=<cookie> &")` (FUN_0001a36c) and `system("upnpc ... -c <cookie> ...")` (FUN_0000d624) |
| Auth required | Yes — a valid SharePort (fileaccess) session |
| Impact | Arbitrary command execution as the web server user (root on this firmware) |

## Relationship to other disclosures

**CVE-2026-147590** covers the same GetDirectServer handler of
`fileaccess.cgi` on D-Link **DIR-816L** (through 2.06b09_beta); it is a
different product and does not document DIR-868L B1. **CVE-2025-55583** is
filed against `fileaccess.cgi` of this product as an unauthenticated
command injection naming `/dws/api/UploadFile` and the parameter
`pre_api_arg`; this probe exercises GetDirectServer with the uid cookie,
and no identity claim between the two reports is made. **CVE-2026-149220**
(GetFile, DIR-865L) is a different product and component. **CVE-2018-19988**
(SetClientInfoDemo) and **CVE-2016-6563** (HNAP1) are different components
of the same firmware.

## Threat model and prerequisites

- The SharePort Web Access port (8181 by default) is reachable from the
  attacker's position (LAN side in the tested environment).
- A valid fileaccess session is required. The session is established with
  `GET /dws/api/Login` followed by `POST` with the credential digest; on
  this firmware the SharePort credentials are the router administrator
  credentials. The empty administrator password on the tested image is a
  laboratory state of the FirmAE QEMU emulation, not a prerequisite of the
  vulnerability.
- The command execution is guarded by a WAN-IP check: the handler validates
  the record's wanip field (populated from `/runtime/webaccess/wanip`) with
  `inet_pton` before building the commands. On a device with SharePort
  Web Access enabled (default configuration) and a live WAN connection, the
  WEBACCESS service start script populates wanip automatically, so the guard
  is satisfied through normal operation. The FirmAE emulation has no WAN
  interface, which is a laboratory state; the wanip node was provisioned
  there through the device's own service script.

## Mechanism

1. The GetDirectServer handler builds a per-request client record and
   copies the entire Cookie value after the `uid=` prefix into it:

   ```c
   pcVar1 = getenv("HTTP_COOKIE");
   strcpy((char *)(piVar4 + 1), pcVar1 + 4);   /* everything after "uid=" */
   ```

   No character filtering and no length limit are applied.
2. Two code paths format that string into shell command lines and call
   `system()`:

   - `xmldbc -P /etc/scripts/wfa_igd_handle.php -V MODE=DS_IPT ... -V S_ID=<cookie> &`
   - `upnpc -z wfa -c <cookie> -m <wanip> ...`

   Neither call quotes or escapes the interpolated value.
3. The two authentication checks read the cookie with inconsistent
   truncation rules, which lets a valid session and an injected command
   coexist in one request:

   - Session gate: extracts the uid and stops at the first `;`, space or
     `&`. A cookie of the form `uid=<valid>; <command>` passes.
   - Token check: uses the FULL cookie value after `uid=` as the HMAC-MD5
     key of the request URI. The token must therefore be computed with the
     complete payload string as the key.
4. The `clientip` request parameter is not an injection vector: the
   parameter parser enforces `inet_pton` on it and rejects non-IPv4 values
   before any command is built.

## Environment and dependencies

- An owned or explicitly authorized DIR-868L B1 running 2.05WWB02, or its
  isolated FirmAE full-system QEMU instance. All dynamic results in this
  repository were obtained on the FirmAE full-system QEMU emulation; no
  physical device was available.
- Python 3 and the `requests` package.

## Repository layout

- `poc.py`: the only entry point; login, clean control requests, injected
  request, latency-based verdict.
- `evidence/`: three consecutive run logs and the evidence rules.
- `experiments/`: optional hardened-verification notes. No weaponized
  payload is shipped.

## Reproduction steps

1. Start the authorized device or isolated emulator and confirm the SharePort
   Web Access port answers. The WAN-IP guard must be satisfied: on a real
   device this holds whenever SharePort is enabled and the WAN interface has
   an address; in an emulator without a WAN interface, provision
   `/runtime/webaccess/wanip` with a valid IPv4 address first (for example
   with the device's own service script, `xmldbc -P /etc/scripts/wfa_igd_handle.php -V MODE=WAN_IP`,
   after a WAN runtime record exists, or `xmldbc -s /runtime/webaccess/wanip <ipv4>`).
2. Run the probe with the device address:

   ```bash
   FA_HOST=<router-ip> python3 poc.py
   ```

   Set `FA_PASSWORD` only if the administrator password is not the default
   empty value; set `FA_PORT` if the web-access port is not 8181.
3. Read the verdict and the exit code.

## Expected output

Verbatim output of `evidence/poc_run1.log`:

```text
[+] fileaccess login ok (session material not displayed)
[*] control request latency: 6.3s, 6.8s (baseline 6.3s)
[*] injected request: HTTP 200, latency 14.3s, status=ok
[VULNERABLE] the cookie payload after the session uid was executed by a shell on the device (request delayed by 8.0s)
exit code: 0
```

The exact latency numbers vary between runs and devices. The device answers a
clean request after a fixed pipeline of about 6 seconds; the injected `sleep`
adds its duration on top, so the total response time is approximately
`baseline + sleep N`. The verdict compares the increment over the clean
baseline (it must exceed 3 seconds), not the absolute value.

## Three-state verdicts

| Verdict | Meaning | Exit code |
|---|---|---|
| `[VULNERABLE]` | The injected request was delayed by the shell command relative to the clean baseline | 0 |
| `[NOT VULNERABLE]` | The injected request returned without the expected delay | 1 |
| `[INCONCLUSIVE]` | Login, transport or response parsing failed; manual review needed | 2 |

An environment failure is never reported as patched.

## Boundaries

- The entry point requires a valid fileaccess session; this is not claimed
  as a pre-auth vulnerability.
- Only firmware 2.05WWB02 was tested; the earliest affected version is
  unknown.
- The command executes once per GetDirectServer request. The default probe
  writes no file and changes no configuration; `sleep` leaves no state
  behind.
- Exploitation from outside the LAN was not demonstrated.
- The default payload is `sleep 8` only; no shell listener, uploaded file,
  credential change or destructive action is used.

## Payload policy

The default injected command is `sleep 8`. It delays the response, which is
the observable evidence; it has no side effect on the device. The cookie
payload is `<session-uid>; sleep 8` and the request token is computed with
that full string as the HMAC-MD5 key (see the token-check mechanism above).

## Evidence

`evidence/` holds three consecutive run logs from 2026-12-28 against the
FirmAE full-system QEMU emulation, each ending with `[VULNERABLE]` and exit
code 0. The logs contain live latency measurements, so they are not
byte-identical; each log's verdict line and exit code are the evidence. See
`evidence/README.md` for rules.

## Disclosure

The product is end-of-life and no longer supported by D-Link (EOL
announcement: https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10397).
This issue is submitted directly to VulDB for coordinated disclosure and
CVE assignment.

CVE: Pending

## Disclaimer

Use only against devices you own or are explicitly authorized to test.
