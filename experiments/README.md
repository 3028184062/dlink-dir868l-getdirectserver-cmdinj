# Optional hardened verification

These notes are for reviewers who want to confirm the defect beyond the
default benign probe. They are not part of the default code path.

## 1. Marker-file confirmation

The latency verdict is self-contained but indirect. A direct confirmation
is a marker file: inject `echo MARKER > /tmp/marker_06` as the cookie
payload (token computed with the full payload as the HMAC key), then read
`/tmp/marker_06` on the device console or through an authenticated device
channel. In the original lab sessions the marker channel was
`echo M15_PWNED > /tmp/cov` with a read-back template; this repository
does not ship the read-back template, so the latency channel is the default.

## 2. Field-overwrite observation

The unbounded `strcpy` into the client record overwrites adjacent fields.
A long cookie payload corrupts the record's port field, and the JSON
response echoes a corrupted value (1868771184 in one lab run). This is
field corruption within the same allocation, not a separate vulnerability,
and is mentioned only as independent evidence that the copy is unfiltered.

## 3. Risk notes

- A weaponized payload (for example a shell listener) is not shipped here.
  If one is used in an isolated, authorized environment, kill the process
  afterwards and reboot the device to clear any runtime state.
- Commands that write to `/runtime/webaccess/wanip` race with the
  device's own background script invocations (the handler schedules
  `wfa_igd_handle.php` in the background on the same request); values can
  be overwritten asynchronously. The default probe deliberately avoids
  writing configuration nodes.
- Run only against owned devices or an isolated emulator. Do not expose
  the management interface to untrusted networks.
