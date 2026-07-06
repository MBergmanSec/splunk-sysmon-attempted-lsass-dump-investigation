# Investigation Notes

## Initial Observation

Microsoft Defender generated an alert indicating suspicious activity consistent with an attempted LSASS credential dumping attack.

Rather than assuming the attack was successful, the investigation focused on validating each stage of the attack chain using available endpoint telemetry.

---

## Process Investigation

Sysmon Event ID 1 confirmed that PowerShell spawned `rundll32.exe`.

The command line showed `rundll32.exe` executing the `MiniDump` function within `comsvcs.dll` with the intended output file `lsass.dmp`.

This combination of `rundll32.exe`, `comsvcs.dll`, and `MiniDump` is a well-known LOLBin technique used to dump LSASS memory.

---

## Validation

The next investigative question was whether the dump file had actually been created.

Sysmon Event ID 11 was searched for `lsass.dmp`. No results were returned.

The search was then broadened to all `.dmp` files to account for the possibility that the output filename differed from the expected value. No relevant dump files were identified.

This increased confidence that the credential dumping attempt did not complete successfully.

---

## Additional Investigation

Further investigation searched for:

- Network connections following the attempted dump.
- Compression or archive creation that could indicate preparation for exfiltration.

No supporting evidence of follow-on attacker activity was identified.

---

## Final Assessment

The available telemetry supports an attempted LSASS credential dumping attack that was detected and prevented before successful credential dumping occurred.

This lab reinforced the importance of validating alerts through multiple data sources rather than relying on a single detection. Each stage of the investigation was used to answer a specific investigative question and either increase or decrease confidence in the initial hypothesis.