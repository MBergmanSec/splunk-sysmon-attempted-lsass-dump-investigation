# Splunk Sysmon – Attempted LSASS Credential Dump Investigation

## Overview

This lab simulates an attempted LSASS credential dumping attack using a common LOLBin technique. PowerShell was used to launch `rundll32.exe`, which executed the `MiniDump` function within `comsvcs.dll` in an attempt to create an LSASS memory dump.

The objective of the investigation was not just to detect the process execution, but to determine whether the credential dump was successful by following the attack chain through multiple stages of the investigation.

Microsoft Defender detected and blocked the activity before the dump could be completed. The investigation continued by searching for supporting evidence, including file creation events, additional memory dump files, follow-on network activity, and signs of archive creation or data preparation for exfiltration.

---

## Objectives

- Investigate a potential LSASS credential dumping alert.
- Correlate Sysmon process creation events in Splunk.
- Understand the relationship between PowerShell, `rundll32.exe`, and `comsvcs.dll`.
- Determine whether an LSASS memory dump was successfully created.
- Investigate for signs of follow-on attacker activity such as compression or outbound network connections.
- Practice documenting investigative reasoning rather than relying on a single alert.

---

## MITRE ATT&CK

**Credential Access**
- T1003.001 – OS Credential Dumping: LSASS Memory

**Defense Evasion**
- T1218.011 – System Binary Proxy Execution: Rundll32

---

## Investigation Summary

The investigation began after Microsoft Defender detected suspicious activity consistent with an LSASS credential dumping attempt.

Sysmon Event ID 1 confirmed that PowerShell spawned `rundll32.exe`, which executed the `MiniDump` function within `comsvcs.dll` targeting the LSASS process.

The investigation then pivoted to determine whether the attack was successful by searching for Sysmon Event ID 11 file creation events. No evidence was found that `lsass.dmp` or any other relevant memory dump file had been created.

Additional investigation found no evidence of archive creation or follow-on outbound network activity related to the attempted dump.

Based on the available telemetry, the activity appears to have been detected and blocked before a successful credential dump could be completed.

---

## Skills Demonstrated

- Splunk SPL
- Sysmon endpoint telemetry
- Process creation analysis (Event ID 1)
- File creation investigation (Event ID 11)
- Network connection investigation (Event ID 3)
- Parent-child process analysis
- LOLBin detection
- MITRE ATT&CK mapping
- Hypothesis-driven investigation
- Incident documentation

---

## Repository Structure

```
README.md
Notes/
    findings-summary.md
    investigation-notes.md

Queries/
    SPL-Queries.md

Screenshots/
    01-defender-detection.png
    02-rundll32-minidump-process-creation.png
    03-lsass-dump-file-search.png
    04-broad-memory-dump-search.png
    05-network-follow-up-investigation.png
    06-compression-follow-up-investigation.png
```