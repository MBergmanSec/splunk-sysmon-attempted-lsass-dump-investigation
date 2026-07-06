# SPL Queries

## 1. Investigate Process Creation

**Purpose:** Confirm that `rundll32.exe` was launched and identify the parent process and command line used during the attempted credential dump.

```spl
index=* host=DESKTOP-RG4FP6M
(CommandLine="*MiniDump*" OR CommandLine="*comsvcs.dll*" OR Image="*rundll32.exe")
| table _time User ParentImage Image CommandLine
```

---

## 2. Search for Expected LSASS Dump File

**Purpose:** Determine whether the expected `lsass.dmp` file was successfully created.

```spl
index=* host=DESKTOP-RG4FP6M EventCode=11 TargetFilename="*lsass.dmp*"
| table _time User Image TargetFilename
```

---

## 3. Search for Any Memory Dump Files

**Purpose:** Broaden the investigation by searching for any `.dmp` files in case the dump was written using a different filename.

```spl
index=* host=DESKTOP-RG4FP6M EventCode=11 TargetFilename="*.dmp"
| table _time User Image TargetFilename
```

---

## 4. Investigate Network Activity

**Purpose:** Look for outbound network connections that may indicate follow-on attacker activity or data exfiltration.

```spl
index=* host=DESKTOP-RG4FP6M EventCode=3
(Image="*rundll32.exe" OR Image="*powershell.exe")
| table _time Image DestinationIp DestinationPort Protocol
```

---

## 5. Investigate Compression Activity

**Purpose:** Search for archive creation or compression tools that may have been used to prepare stolen data for exfiltration.

```spl
index=* host=DESKTOP-RG4FP6M EventCode=1
(Image="*7z.exe" OR Image="*rar.exe" OR Image="*zip.exe" OR CommandLine="*Compress-Archive*")
| table _time User ParentImage Image CommandLine
```

---

## Investigation Workflow

1. Confirm the initial process execution.
2. Determine whether the LSASS dump file was created.
3. Broaden the search for any memory dump files.
4. Investigate for follow-on network activity.
5. Investigate for compression or archive creation.
6. Correlate all findings before reaching a conclusion.