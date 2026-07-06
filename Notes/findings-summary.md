# Findings Summary

## Investigation Outcome

The investigation confirmed that PowerShell launched `rundll32.exe`, which attempted to execute the `MiniDump` function within `comsvcs.dll` against the LSASS process.

This behaviour maps to:

- T1003.001 – OS Credential Dumping: LSASS Memory
- T1218.011 – System Binary Proxy Execution: Rundll32

Microsoft Defender detected and blocked the activity.

Subsequent investigation found no evidence that an `lsass.dmp` file was successfully created. A broader search for memory dump files also returned no relevant results.

Additional investigation found no evidence of archive creation or outbound network activity associated with the attempted credential dump.

Based on the available telemetry, the activity appears to have been prevented before successful credential dumping could occur.