---

title: "HTB Sherlock: FortySeven-2 | Malware Analysis of AsyncShell"
description: "Static malware analysis of the FortySeven-2 Sherlock sample associated with Mysterious Elephant (APT-K-47), covering PE metadata, .NET identification, strings, process execution, command handling, and C2 indicators."
tags:

- Hack The Box
- Sherlocks
- Malware Analysis
- Mysterious Elephant
- APT-K-47
- AsyncShell
- .NET
- PE Analysis
- FLOSS
- SOC
- Blue Team
  status: "Draft — two task values still require sample-level verification"

---

# HTB Sherlock — FortySeven-2

\<p align="center">   \<img src="[https://img.shields.io/badge/Hack%20The%20Box-Sherlock-9FEF00?style=for-the-badge&logo=hackthebox&logoColor=black](https://img.shields.io/badge/Hack%20The%20Box-Sherlock-9FEF00?style=for-the-badge\&logo=hackthebox\&logoColor=black)" alt="Hack The Box Sherlock" />   \<img src="[https://img.shields.io/badge/Difficulty-Very%20Easy-success?style=for-the-badge](https://img.shields.io/badge/Difficulty-Very%20Easy-success?style=for-the-badge)" alt="Very Easy" />   \<img src="[https://img.shields.io/badge/Category-Malware%20Analysis-blue?style=for-the-badge](https://img.shields.io/badge/Category-Malware%20Analysis-blue?style=for-the-badge)" alt="Malware Analysis" />   \<img src="[https://img.shields.io/badge/Status-In%20Progress-orange?style=for-the-badge](https://img.shields.io/badge/Status-In%20Progress-orange?style=for-the-badge)" alt="Write-up verification in progress" /> \</p>

\<p align="center">   \<b>Static analysis of a .NET command-shell implant associated with Mysterious Elephant (APT-K-47).\</b>   \<br />   PE metadata · .NET inspection · FLOSS strings · Process execution · C2 indicators \</p>

---

## 1. Sherlock Information

| Field             | Details                                        |
| ----------------- | ---------------------------------------------- |
| Platform          | Hack The Box                                   |
| Lab type          | Sherlock                                       |
| Name              | FortySeven-2                                   |
| Difficulty        | Very Easy                                      |
| Category          | Malware Analysis                               |
| XP reward         | 273                                            |
| Release date      | 10 December 2026                               |
| Threat actor      | Mysterious Elephant / APT-K-47                 |
| Malware family    | AsyncShell (name used in the Sherlock context) |
| Sample            | `FortySeven-2.zip`                             |
| Analysis approach | Static analysis; sample not executed           |

## 2. Scenario

The Sherlock asks the analyst to examine a malware sample associated with the cyber-espionage group Mysterious Elephant. The objective is to identify the executable's metadata and framework, inspect process-execution indicators, recover its hardcoded command-and-control (C2) information, and understand how the remote command session is controlled.

The Knownsec 404 team is credited for providing the artifacts. Its reporting on APT-K-47 describes the group's use of AsyncShell and related command-shell functionality.

## 3. Safety and Analysis Scope

The sample should be treated as untrusted. This write-up documents static inspection only. The executable was not launched, and no connection was made to the IP address found in the sample.

Recommended analysis environment:

- An isolated Windows analysis VM or a disposable malware-analysis environment.
- Networking disabled or restricted to a controlled simulation.
- A snapshot taken before handling the sample.
- Hashes recorded before and after analysis.
- No personal credentials, shared folders, or host-mounted sensitive data exposed to the VM.

Do not test the extracted C2 address from a normal workstation.

## 4. Investigation Workflow

### 4.1 Preserve and identify the evidence

Start by recording the archive name, file size, and cryptographic hash. Extract the archive only with the password supplied by the HTB Sherlock interface. Keep the original archive unchanged and perform analysis on a working copy.

Useful commands for a password-protected archive and extracted files include:

```bash
sha256sum FortySeven-2.zip
file FortySeven-2.zip
7z l FortySeven-2.zip
```

After extraction, calculate the executable hash and record it with the investigation notes:

```bash
sha256sum <extracted-executable>
file <extracted-executable>
```

The public analysis artifact identifies the executable by SHA-256:

```text
5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4
```

Verify that this hash matches the local extracted sample before treating the public analysis as sample-specific evidence.

### 4.2 Identify the executable format and framework

The Detect It Easy screenshot in the public analysis identifies the binary as a PE32 executable and reports C# with .NET runtime metadata. The FLOSS output identifies the language as `dotnet`.

The extracted strings also include:

```text
.NETFramework,Version=v4.7.2
FrameworkDisplayName
.NET Framework 4.7.2
```

This supports identifying the executable as a .NET Framework 4.7.2 application.

### 4.3 Inspect PE metadata

The public PEStudio screenshot shows the following notable metadata:

| Field                               | Observed value             |
| ----------------------------------- | -------------------------- |
| File name / internal name           | `04122023.exe`             |
| File description                    | `04122023`                 |
| File version                        | `1.0.0.0`                  |
| Product version                     | `1.0.0.0`                  |
| Framework                           | .NET Framework 4.7.2       |
| PEStudio compiler timestamp display | `Fri May 12 10:09:17 2084` |
| Manifest execution level            | `asInvoker`                |

The timestamp is unusual because it lies in the future. In a forensic report, describe it as the timestamp reported by the PE metadata tool, not as proof of the file's actual creation time on disk. PE timestamps can be manipulated or misleading.

### 4.4 Extract strings without executing the sample

FLOSS can recover useful strings from .NET binaries. The public FLOSS output contains the following items:

```text
04122023.exe
OriginalFilename
185.243.113.187
Connected to server.
Connection lost. Reconnecting...
Error connecting to the server:
Error executing command:
Exiting the application.
exit
Server disconnected.
powershell
Command:
Output:
```

These strings provide leads for the C2 address, session termination behaviour, and alternate command interpreter. They should be correlated with the decompiled methods rather than treated as sufficient proof on their own.

### 4.5 Review the decompiled program flow

The public decompilation screenshots show these methods:

| Method                          | Observed purpose                                                |
| ------------------------------- | --------------------------------------------------------------- |
| `Main()`                        | Controls execution and reconnection attempts.                   |
| `ConnectAndExecuteAsync()`      | Creates a TCP client and starts the connection workflow.        |
| `SendIdentificationDataAsync()` | Sends the username and machine name.                            |
| `ProcessCommandsAsync()`        | Receives commands and checks for the session-ending keyword.    |
| `ReceiveCommandAsync()`         | Reads data from the network stream.                             |
| `ExecuteCommandAsync()`         | Starts command execution and returns output through the stream. |

The screenshots show that the program retries after connection errors and reports reconnection status. The identification routine constructs a string from the current username and machine name before writing it to the network stream.

### 4.6 Understand command execution

The executable uses .NET process-start functionality. The FLOSS output contains these process-related members:

```text
ProcessStartInfo
set_FileName
set_Arguments
set_UseShellExecute
set_RedirectStandardInput
set_RedirectStandardOutput
set_RedirectStandardError
set_CreateNoWindow
Start
```

This is consistent with code that configures a child process, redirects standard input/output/error, and starts it without creating a normal visible window. The Sherlock asks a separate comparison question about the two suspicious process-execution imports; that exact comparison is intentionally left unresolved below until confirmed against the local PEStudio import view.

The FLOSS output also contains the string `powershell`. The task asks for the prefix that selects the alternate interpreter instead of the normal `cmd.exe` path.

## 5. Findings and Indicators

| Type                         | Finding                                                            | Evidence / note                                                              |
| ---------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------- |
| Original filename            | `04122023.exe`                                                     | PE version strings / FLOSS output                                            |
| Framework                    | .NET Framework 4.7.2                                               | Detect It Easy and FLOSS metadata                                            |
| SHA-256                      | `5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4` | Public analysis artifact; compare with local hash                            |
| C2 IPv4                      | `185.243.113.187`                                                  | FLOSS static string and decompiled connection screenshot                     |
| Session termination          | `exit`                                                             | FLOSS string and decompiled command loop                                     |
| Alternate interpreter prefix | `powershell`                                                       | FLOSS static string                                                          |
| Process execution            | .NET `ProcessStartInfo` members                                    | FLOSS strings                                                                |
| Reconnection behaviour       | Retry loop visible in decompiled `Main()`                          | Public decompilation screenshot                                              |
| Identification data          | Username and machine name                                          | Decompiled `SendIdentificationDataAsync()`                                   |
| C2 port                      | **Pending verification**                                           | The public screenshot is not sufficient to establish the accepted task value |
| Longer suspicious import     | **Pending verification**                                           | Previous candidate values were rejected by HTB                               |

## 6. HTB Task Answers — Verification Status

The table below separates answers accepted by the user's HTB session from the two unresolved questions. Do not replace the pending values with guesses.

| Task | Question                                               | Current answer                               | Status                            |
| ---: | ------------------------------------------------------ | -------------------------------------------- | --------------------------------- |
|    1 | Original executable filename                           | `04122023.exe`                               | ✅ Accepted                        |
|    2 | Listed creation time                                   | `2084-05-12 10:09:17`                        | ✅ Accepted / entered successfully |
|    3 | Name used by Knownsec 404                              | `AsyncShell`                                 | ✅ Accepted / entered successfully |
|    4 | Framework                                              | `.NET`                                       | ✅ Accepted / entered successfully |
|    5 | Longer of the two suspicious process-execution imports | **Pending local PEStudio verification**      | ❌ Previous submissions rejected   |
|    6 | Hardcoded C2 IP address                                | `185.243.113.187`                            | ✅ Accepted / entered successfully |
|    7 | C2 port                                                | **Pending local decompilation verification** | ❌ `3` was rejected                |
|    8 | Session termination keyword                            | `exit`                                       | ✅ Accepted / entered successfully |
|    9 | Prefix for the alternate interpreter                   | `powershell`                                 | ✅ Accepted / entered successfully |

### Why Tasks 5 and 7 remain open

The publicly available decompilation screenshot is not sufficient to confidently transcribe the port argument, and the value `3` was rejected in the HTB interface. For Task 5, both `ShellExecuteExW` and `set_UseShellExecute` were rejected. These candidates must not be presented as final answers.

To close these two questions, inspect the actual extracted executable in PEStudio and a .NET decompiler:

1. Open the local sample in PEStudio and expand the flagged imports. Record both exact names, including their prefixes and suffixes, then compare their character lengths.
2. Open the matching sample in ILSpy or dnSpy and inspect the complete `ConnectAndExecuteAsync()` call. Record the full integer passed as the TCP port argument to `TcpClient.ConnectAsync()`.
3. Confirm the local executable SHA-256 matches the hash recorded above before relying on the public analysis as corroboration.

## 7. SOC and Blue-Team Relevance

This sample provides several useful defensive investigation points:

- **Process creation monitoring:** Alert on unusual Office/script hosts or user applications spawning `cmd.exe` or `powershell.exe`, especially with redirected standard streams or hidden-window options.
- **Network monitoring:** Hunt for outbound TCP connections to `185.243.113.187` in historical telemetry. Do not connect to the address as part of validation.
- **Command-and-control behaviour:** Correlate long-lived or repeated outbound connections with child-process creation and command output activity.
- **Host identification:** The malware sends a username and machine name to its remote endpoint. Monitor suspicious processes that collect and transmit host-identifying information.
- **Reconnection patterns:** Repeated connection attempts after failures can create a recognisable sequence in proxy, firewall, EDR, and network-flow telemetry.
- **Containment:** If this indicator appears in a real environment, preserve logs and the binary, isolate the affected endpoint according to incident-response procedure, and block the indicator through approved controls after validating scope.

## 8. MITRE ATT&CK Mapping — Behaviour-Based, Not Confirmed Attribution

The following are potential behaviour mappings for detections and reporting. Validate them against the full program and execution telemetry before assigning them to a confirmed incident:

| Observed behaviour                    | Potential ATT&CK technique         | Notes                                                                                                                                  |
| ------------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| Command interpreter execution         | T1059.003 — Windows Command Shell  | The task describes normal `cmd.exe` execution.                                                                                         |
| PowerShell interpreter execution      | T1059.001 — PowerShell             | The string `powershell` is present in the sample.                                                                                      |
| Application-layer command and control | T1071 — Application Layer Protocol | Use only if protocol details support this mapping; current evidence confirms a TCP connection but not a specific application protocol. |
| Ingress tool transfer / exfiltration  | Not mapped from current evidence   | No transfer of a separate tool or exfiltration of files has been established in the evidence reviewed.                                 |

## 9. Defensive Recommendations

1. Apply application control to restrict unapproved executables and scripting engines.
2. Enable EDR process telemetry for parent/child process relationships and command-line logging.
3. Monitor PowerShell execution with appropriate script-block and module logging, subject to organisational policy.
4. Restrict unnecessary outbound connections and alert on traffic to known malicious infrastructure.
5. Use network segmentation and egress filtering to reduce direct command-and-control paths.
6. Preserve PE metadata, hashes, memory, endpoint events, and network records during incident response.
7. Validate detections in an isolated lab and avoid executing unknown samples on production endpoints.

## 10. References

- [Hack The Box — FortySeven-2](https://app.hackthebox.com/sherlocks/FortySeven-2)
- [Knownsec 404 — Unveiling the Past and Present of APT-K-47 Weapon: Asyncshell](https://medium.com/@knownsec404team/unveiling-the-past-and-present-of-apt-k-47-weapon-asyncshell-5a98f75c2d68)
- [Public static-analysis notes and screenshots](https://github.com/tbhal/CTFs/tree/main/malware_analysis/47-2)
- [FLOSS output used for string correlation](https://github.com/tbhal/CTFs/blob/main/malware_analysis/47-2/floss_output.txt)
- [Mysterious Elephant threat group profile](https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Mysterious+Elephant)

## 11. Conclusion

FortySeven-2 is a useful introductory malware-analysis exercise covering PE metadata, .NET identification, static string extraction, command execution, and C2 investigation. The analysis identifies the executable as `04122023.exe`, associates it with the AsyncShell name used in the Sherlock context, and recovers the C2 IP `185.243.113.187` along with the `exit` and `powershell` command strings.

The write-up is deliberately marked as a draft because the HTB session rejected the earlier answers for Tasks 5 and 7. Those two values must be confirmed from the actual local sample before this document is labelled fully solved or published as a completed answer key.

---

\<p align="center">   \<b>Investigate safely · Preserve evidence · Verify every indicator\</b>   \<br />   HTB Sherlock — FortySeven-2 \</p>
