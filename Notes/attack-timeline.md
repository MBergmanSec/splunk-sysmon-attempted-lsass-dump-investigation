# Attack Timeline

## Initial Alert

Microsoft Defender detected activity consistent with an attempted LSASS credential dumping attack. The alert initiated the investigation.

---

## Process Creation

Sysmon Event ID 1 showed that PowerShell launched `rundll32.exe`, which executed the `MiniDump` function within `comsvcs.dll`.

Command executed:

```text
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 888 C:\Lab3\lsass.dmp full
```

This behaviour is commonly associated with credential dumping by abusing a legitimate Windows LOLBin.

---

## File Creation Investigation

The investigation pivoted to Sysmon Event ID 11 to determine whether the expected output file (`lsass.dmp`) had been created.

No matching file creation events were identified.

A broader search for all `.dmp` files was also performed to determine whether the dump had been written using a different filename. No relevant dump files were found.

---

## Follow-on Activity

Additional investigation searched for:

- Outbound network connections
- Archive creation
- Compression utilities

No evidence of follow-on activity related to the attempted credential dump was identified.

---

## Conclusion

Available telemetry indicates an attempted LSASS credential dumping attack was detected before a successful memory dump was created.

No evidence was found that credentials were successfully dumped or prepared for exfiltration.