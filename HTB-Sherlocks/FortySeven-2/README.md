---

title: "HTB Sherlock: FortySeven-2 | Malware Analysis of AsyncShell"
description: "Complete Hack The Box FortySeven-2 Sherlock walkthrough covering static malware analysis, PE metadata, .NET identification, FLOSS strings, process execution, command handling, and C2 indicators."
permalink: /HTB-Sherlocks/FortySeven-2/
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

\<p align="center">   \<img src="[https://img.shields.io/badge/Hack%20The%20Box-Sherlock-9FEF00?style=for-the-badge&logo=hackthebox&logoColor=black](https://img.shields.io/badge/Hack%20The%20Box-Sherlock-9FEF00?style=for-the-badge\&logo=hackthebox\&logoColor=black)" alt="Hack The Box Sherlock" />   \<img src="[https://img.shields.io/badge/Difficulty-Very%20Easy-success?style=for-the-badge](https://img.shields.io/badge/Difficulty-Very%20Easy-success?style=for-the-badge)" alt="Very Easy" />   \<img src="[https://img.shields.io/badge/Category-Malware%20Analysis-blue?style=for-the-badge](https://img.shields.io/badge/Category-Malware%20Analysis-blue?style=for-the-badge)" alt="Malware Analysis" />   \<img src="[https://img.shields.io/badge/Status-Draft-orange?style=for-the-badge](https://img.shields.io/badge/Status-Draft-orange?style=for-the-badge)" alt="Draft — verification in progress" /> \</p>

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

The Sherlock asks the analyst to examine a malware sample associated with the cyber-espionage group Mysterious Elephant.

The objective is to identify the executable's metadata and framework, inspect process-execution indicators, recover its hardcoded command-and-control (C2) information, and understand how the remote command session is controlled.

The Knownsec 404 team is credited for providing the artifacts. Its reporting on APT-K-47 describes the group's use of AsyncShell and related command-shell functionality.

### Investigation objectives

- Identify the original executable filename.
- Extract the executable's listed creation time.
- Identify the name used by the Knownsec 404 team.
- Determine the framework used to build the executable.
- Inspect suspicious process-execution imports.
- Identify the hardcoded C2 IP address and port.
- Understand how the malware terminates a session.
- Investigate how it selects an alternate command interpreter.

## 3. Safety and Analysis Scope

The sample should be treated as untrusted.

This write-up documents static inspection and analysis of public artifacts. The executable was not launched, and no connection was made to the IP address found in the sample.

Recommended analysis environment:

- An isolated Windows analysis VM or disposable malware-analysis environment.
- Networking disabled or restricted to a controlled simulation.
- A snapshot taken before handling the sample.
- Hashes recorded before and after analysis.
- No personal credentials, shared folders, or host-mounted sensitive data exposed to the VM.

Do not test the extracted C2 address from a normal workstation.

---

# 4. Investigation Workflow

## 4.1 Preserve and Identify the Evidence

Start by recording the archive name, file size, and cryptographic hash.

Extract the archive only with the password supplied by the HTB Sherlock interface. Keep the original archive unchanged and perform analysis on a working copy.

Useful commands for a password-protected archive:

```bash
sha256sum FortySeven-2.zip
file FortySeven-2.zip
7z l FortySeven-2.zip
```

After extraction, calculate the executable hash:

```bash
sha256sum <extracted-executable>
file <extracted-executable>
```

The public analysis artifact identifies the executable using this SHA-256:

```text
5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4
```

Verify that the local executable has this same hash before treating the public analysis as sample-specific evidence.

## 4.2 Identify the Executable Format and Framework

The Detect It Easy screenshot in the public analysis identifies the binary as a PE32 executable and reports C# with .NET runtime metadata.

The FLOSS output identifies the language as:

```text
dotnet
```

The extracted strings also include:

```text
.NETFramework,Version=v4.7.2
FrameworkDisplayName
.NET Framework 4.7.2
```

This supports identifying the executable as a .NET Framework 4.7.2 application.

## 4.3 Inspect PE Metadata

The public PEStudio screenshot shows the following notable metadata:

| Field                     | Observed value             |
| ------------------------- | -------------------------- |
| File name / Internal name | `04122023.exe`             |
| File description          | `04122023`                 |
| File version              | `1.0.0.0`                  |
| Product version           | `1.0.0.0`                  |
| Framework                 | .NET Framework 4.7.2       |
| PE timestamp display      | `Fri May 12 10:09:17 2084` |
| Manifest execution level  | `asInvoker`                |

The timestamp is unusual because it lies in the future.

In a forensic report, describe it as the timestamp reported by the PE metadata tool, not as proof of the file's actual creation time on disk. PE timestamps can be manipulated or misleading.

## 4.4 Extract Strings Without Executing the Sample

FLOSS can recover useful strings from .NET binaries.

The public FLOSS output contains the following items:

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

These strings provide leads for:

- The C2 address.
- Session termination behaviour.
- Alternate command interpreter selection.
- Connection and reconnection behaviour.
- Command execution and output handling.

They should be correlated with the decompiled methods rather than treated as sufficient proof on their own.

## 4.5 Review the Decompiled Program Flow

The public decompilation screenshots show these methods:

| Method                          | Observed purpose                                                |
| ------------------------------- | --------------------------------------------------------------- |
| `Main()`                        | Controls execution and reconnection attempts.                   |
| `ConnectAndExecuteAsync()`      | Creates a TCP client and starts the connection workflow.        |
| `SendIdentificationDataAsync()` | Sends the username and machine name.                            |
| `ProcessCommandsAsync()`        | Receives commands and checks for the session-ending keyword.    |
| `ReceiveCommandAsync()`         | Reads data from the network stream.                             |
| `ExecuteCommandAsync()`         | Starts command execution and returns output through the stream. |

The screenshots show that the program retries after connection errors and reports reconnection status.

The identification routine constructs a string from the current username and machine name before writing it to the network stream.

## 4.6 Understand Command Execution

The executable uses .NET process-start functionality.

The FLOSS output contains these process-related members:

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

This is consistent with code that configures a child process, redirects standard input/output/error, and starts it without creating a normal visible window.

The Sherlock asks a separate comparison question about two suspicious process-execution imports. The exact comparison remains unresolved until confirmed against the local PEStudio import view.

The FLOSS output also contains the string:

```text
powershell
```

The task asks for the prefix that selects the alternate interpreter instead of the normal `cmd.exe` path.

---

# 5. Findings and Indicators

| Type                         | Finding                                                            | Evidence / Note                                                   |
| ---------------------------- | ------------------------------------------------------------------ | ----------------------------------------------------------------- |
| Original filename            | `04122023.exe`                                                     | PE version strings / FLOSS output                                 |
| Framework                    | .NET Framework 4.7.2                                               | Detect It Easy and FLOSS metadata                                 |
| SHA-256                      | `5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4` | Public analysis artifact; compare with local hash                 |
| C2 IPv4                      | `185.243.113.187`                                                  | FLOSS static string and decompiled connection screenshot          |
| Session termination          | `exit`                                                             | FLOSS string and decompiled command loop                          |
| Alternate interpreter prefix | `powershell`                                                       | FLOSS static string                                               |
| Process execution            | .NET `ProcessStartInfo` members                                    | FLOSS strings                                                     |
| Reconnection behaviour       | Retry loop in decompiled `Main()`                                  | Public decompilation screenshot                                   |
| Identification data          | Username and machine name                                          | Decompiled `SendIdentificationDataAsync()`                        |
| C2 port                      | Pending verification                                               | Public screenshot is insufficient to establish the accepted value |
| Longer suspicious import     | Pending verification                                               | Previous candidate submissions were rejected by HTB               |

## 5.1 Important Network Indicator

**Warning: Suspicious infrastructure — do not connect.**

```text
185.243.113.187
```

This address was recovered as a static string from the malware sample.

For defensive investigation, search historical firewall, DNS, proxy, and network-flow telemetry for this indicator.

Do not attempt to establish a connection to the address for verification.

---

# 6. HTB Task Answers — Verification Status

The table below separates the answers entered successfully from the two unresolved questions.

| Task | Question                                   | Current answer                           | Status                        |
| ---: | ------------------------------------------ | ---------------------------------------- | ----------------------------- |
|    1 | Original executable filename               | `04122023.exe`                           | Entered successfully          |
|    2 | Listed creation time                       | `2084-05-12 10:09:17`                    | Entered successfully          |
|    3 | Name used by Knownsec 404                  | `AsyncShell`                             | Entered successfully          |
|    4 | Framework                                  | `.NET`                                   | Entered successfully          |
|    5 | Longer suspicious process-execution import | Pending local PEStudio verification      | Previous submissions rejected |
|    6 | Hardcoded C2 IP address                    | `185.243.113.187`                        | Entered successfully          |
|    7 | C2 port                                    | Pending local decompilation verification | `3` was rejected              |
|    8 | Session termination keyword                | `exit`                                   | Entered successfully          |
|    9 | Prefix for the alternate interpreter       | `powershell`                             | Entered successfully          |

## 6.1 Why Tasks 5 and 7 Remain Open

The publicly available decompilation screenshot is not sufficient to confidently transcribe the port argument, and the value `3` was rejected in the HTB interface.

For Task 5, these previous candidates were rejected:

```text
ShellExecuteExW
set_UseShellExecute
```

These candidates must not be presented as final answers.

## 6.2 Verification Procedure for Task 5

Open the local sample in PEStudio.

Expand the flagged imports related to process execution and record both exact names, including their prefixes and suffixes.

Compare the character lengths of the two names and submit the longer one.

Do not substitute a .NET property name for an imported Windows API name without checking what PEStudio actually displays.

## 6.3 Verification Procedure for Task 7

Open the matching executable in ILSpy or dnSpy and inspect the complete method:

```text
ConnectAndExecuteAsync()
```

Locate the TCP connection call and inspect the full integer passed to:

```text
TcpClient.ConnectAsync()
```

Record the complete port value.

Confirm the local executable's SHA-256 matches the public analysis artifact before relying on that analysis as corroboration.

---

# 7. SOC and Blue-Team Relevance

This sample provides several useful defensive investigation points.

### 7.1 Process Creation Monitoring

Monitor suspicious processes spawning:

```text
cmd.exe
powershell.exe
```

Pay attention to unusual parent-child process relationships, redirected standard streams, hidden-window options, and unexpected execution from user-writable directories.

### 7.2 Network Monitoring

Search historical telemetry for outbound TCP connections involving:

```text
185.243.113.187
```

Relevant evidence sources include:

- Firewall logs.
- Proxy logs.
- DNS logs.
- EDR network telemetry.
- NetFlow records.
- SIEM correlation rules.

### 7.3 Command-and-Control Behaviour

Correlate long-lived or repeated outbound connections with child-process creation and command output activity.

Repeated connections after failures can provide a recognisable pattern in firewall, proxy, EDR, and network-flow telemetry.

### 7.4 Host Identification

The malware sends a username and machine name to its remote endpoint.

Monitor suspicious processes that collect and transmit host-identifying information.

### 7.5 Reconnection Patterns

The malware contains messages such as:

```text
Connection lost. Reconnecting...
Attempting to reconnect in {0} seconds...
Max reconnection attempts reached. Exiting the application.
```

These strings support investigating repeated connection attempts and retry behaviour.

### 7.6 Incident Response

If the indicator appears in a real environment:

1. Preserve the original binary and compute its hash.
2. Collect process execution and network connection telemetry.
3. Isolate the affected endpoint according to incident-response policy.
4. Review relevant firewall and proxy records.
5. Search for related indicators across the environment.
6. Block confirmed malicious infrastructure using approved controls.
7. Document the investigation timeline and scope.

---

# 8. MITRE ATT&CK Mapping

The following are potential behaviour mappings for detections and reporting. Validate them against the full program and execution telemetry before assigning them to a confirmed incident.

| Observed behaviour                    | Potential ATT&CK technique         | Notes                                                                                                                                       |
| ------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Command interpreter execution         | T1059.003 — Windows Command Shell  | The task describes normal `cmd.exe` execution.                                                                                              |
| PowerShell interpreter execution      | T1059.001 — PowerShell             | The string `powershell` is present in the sample.                                                                                           |
| Application-layer command and control | T1071 — Application Layer Protocol | Use only if the protocol details support this mapping. Current evidence confirms TCP communication but not a specific application protocol. |
| Ingress tool transfer / exfiltration  | Not mapped from current evidence   | No separate tool transfer or file exfiltration has been established in the evidence reviewed.                                               |

---

# 9. Defensive Recommendations

1. Apply application control to restrict unapproved executables and scripting engines.
2. Enable EDR process telemetry for parent/child process relationships and command-line logging.
3. Monitor PowerShell execution with appropriate script-block and module logging, subject to organisational policy.
4. Restrict unnecessary outbound connections and alert on traffic to known malicious infrastructure.
5. Use network segmentation and egress filtering to reduce direct command-and-control paths.
6. Preserve PE metadata, hashes, memory, endpoint events, and network records during incident response.
7. Validate detections in an isolated lab and avoid executing unknown samples on production endpoints.

---

# 10. Tools and Techniques

| Tool / Technique       | Purpose                                        |
| ---------------------- | ---------------------------------------------- |
| Detect It Easy         | Executable format and framework identification |
| PEStudio               | PE metadata and import inspection              |
| FLOSS                  | Static and decoded string extraction           |
| ILSpy / dnSpy          | .NET decompilation                             |
| SHA-256                | Sample integrity verification                  |
| `file`                 | File type identification                       |
| `strings`              | Printable string extraction                    |
| Hexadecimal inspection | Binary metadata investigation                  |
| Static analysis        | Investigate malware without executing it       |

---

# 11. References

- [Hack The Box — FortySeven-2 Sherlock](https://app.hackthebox.com/sherlocks/FortySeven-2)
- [Knownsec 404 — Unveiling the Past and Present of APT-K-47 Weapon: Asyncshell](https://medium.com/@knownsec404team/unveiling-the-past-and-present-of-apt-k-47-weapon-asyncshell-5a98f75c2d68)
- [Public Static-Analysis Notes and Screenshots](https://github.com/tbhal/CTFs/tree/main/malware_analysis/47-2)
- [FLOSS Output Used for String Correlation](https://github.com/tbhal/CTFs/blob/main/malware_analysis/47-2/floss_output.txt)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [PEStudio](https://www.winitor.com/)
- [Detect It Easy](https://github.com/horsicq/Detect-It-Easy)
- [FLOSS — FLARE Obfuscated String Solver](https://github.com/mandiant/flare-floss)
- [ILSpy .NET Decompiler](https://github.com/icsharpcode/ILSpy)

---

# 12. Conclusion

FortySeven-2 is a useful introductory malware-analysis exercise covering PE metadata, .NET identification, static string extraction, command execution, and C2 investigation.

The investigation identifies the executable as:

```text
04122023.exe
```

The available analysis associates the sample with AsyncShell and reveals the hardcoded C2 IP:

```text
185.243.113.187
```

It also identifies the session termination keyword:

```text
exit
```

And the alternate interpreter string:

```text
powershell
```

The write-up remains marked as a draft because HTB rejected the previous answers for Tasks 5 and 7.

Those two values must be confirmed from the actual local executable before this document is labelled fully solved or published as a completed answer key.

---

\<p align="center">
&#x20; \<b>Investigate safely · Preserve evidence · Verify every indicator\</b>
&#x20; \<br />
&#x20; HTB Sherlock — FortySeven-2
&#x20; \<br />\<br />
&#x20; \<a href="[https://github.com/arpitkumar28](https://github.com/arpitkumar28)">GitHub\</a> ·
&#x20; \<a href="[https://www.linkedin.com/in/arpitkumar0211/](https://www.linkedin.com/in/arpitkumar0211/)">LinkedIn\</a>
\</p>

\<p align="center">
&#x20; \#HackTheBox #Sherlocks #MalwareAnalysis #AsyncShell #APT47 #CyberSecurity #BlueTeam #SOCAnalyst
\</p>
