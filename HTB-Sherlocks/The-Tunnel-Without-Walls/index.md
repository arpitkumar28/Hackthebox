---
title: "HTB Sherlock: The Tunnel Without Walls — Linux Memory & Network Forensics"
description: "HTB Sherlock walkthrough covering Volatility 3 Linux memory forensics, hidden kernel modules, Docker log recovery, rogue DHCP and DNS, traffic analysis, and malicious software-update redirection."
permalink: /HTB-Sherlocks/The-Tunnel-Without-Walls/
last_modified_at: 2026-12-30
status: "Completed — 29 December 2026"
tags:
  - Hack The Box
  - HTB Sherlocks
  - Holmes 2025
  - Linux Memory Forensics
  - Volatility 3
  - Network Forensics
  - Docker Forensics
  - DHCP Spoofing
  - DNS Spoofing
  - Kernel Module Analysis
  - Rootkit Analysis
  - Supply Chain Security
  - Incident Response
  - SOC
---

# HTB Sherlock: The Tunnel Without Walls — Linux Memory and Network Forensics

![Hack The Box Sherlock](https://img.shields.io/badge/Hack%20The%20Box-Sherlock-9FEF00?style=for-the-badge&logo=hackthebox&logoColor=black)
![Difficulty: Hard](https://img.shields.io/badge/Difficulty-Hard-red?style=for-the-badge)
![Category: Forensics](https://img.shields.io/badge/Category-Memory%20%26%20Network%20Forensics-blue?style=for-the-badge)
![Status: Completed](https://img.shields.io/badge/Status-Completed-success?style=for-the-badge)

**Reconstructing a Linux compromise that turns a host into a rogue gateway and redirects a workstation into a malicious software update.**

*Volatility 3 · Linux Memory Forensics · Docker Artefacts · Kernel Modules · DHCP/DNS Manipulation · HTTP Traffic · Supply-Chain Analysis*

---

## Investigation Overview

A Linux server has been compromised and repurposed as network infrastructure. Its memory contains traces of attacker activity, suspicious services, kernel-level stealth, and traffic manipulation.

The investigation reveals that the attacker did more than compromise an individual Linux machine. The compromised host was used to influence how another workstation received network configuration, resolved domain names, and downloaded software.

This write-up reconstructs the incident by correlating memory artefacts, process ancestry, container logs, recovered files, network traffic, and configuration files.

<details markdown="1">
<summary><strong>Table of Contents</strong></summary>

1. [Sherlock Information](#1-sherlock-information)
2. [Scenario and Investigation Objectives](#2-scenario-and-investigation-objectives)
3. [Evidence and Environment](#3-evidence-and-environment)
4. [Linux Memory Triage](#4-linux-memory-triage)
5. [Reconstructing the Attacker's SSH Session](#5-reconstructing-the-attackers-ssh-session)
6. [Recovering the Privilege-Escalation Activity](#6-recovering-the-privilege-escalation-activity)
7. [Finding the Hidden Kernel Module](#7-finding-the-hidden-kernel-module)
8. [Identifying the Rogue Network Service](#8-identifying-the-rogue-network-service)
9. [Tracing the Compromised Workstation](#9-tracing-the-compromised-workstation)
10. [Reconstructing the Update Redirect](#10-reconstructing-the-update-redirect)
11. [Complete Attack Chain](#11-complete-attack-chain)
12. [Task Answer Summary](#12-task-answer-summary)
13. [SOC and Blue Team Lessons](#13-soc-and-blue-team-lessons)
14. [Tools and Command Reference](#14-tools-and-command-reference)
15. [Conclusion](#15-conclusion)
16. [Disclaimer and References](#16-disclaimer-and-references)

</details>

## 1. Sherlock Information

| Field | Details |
|---|---|
| Platform | Hack The Box |
| Event | Holmes 2025 |
| Sherlock | The Tunnel Without Walls |
| Difficulty | Hard |
| Category | Linux Memory Forensics / Network Forensics |
| Primary Evidence | `memdump.mem` |
| Memory Format | LiME Linux memory image |
| Kernel Version | `5.10.0-35-amd64` |
| Completion Date | 29 December 2026 |
| Sherlock Position | Player #460 |
| XP Earned | 725 |
| HTB Profile at Completion | Professional, Level 55 |

**Completion:** Successfully completed.

[Hack The Box Profile](https://app.hackthebox.com/profile) · [Hack The Box Sherlocks](https://app.hackthebox.com/sherlocks)

## 2. Scenario and Investigation Objectives

The Sherlock presents a compromised Linux server containing evidence of covert network activity, suspicious services, and traffic redirection.

The investigation establishes that the attacker repurposed the server as a rogue network gateway.

Several evidence sources are involved:

| Evidence Source | Investigation Purpose |
|---|---|
| Linux Bash history | Identify commands executed during the compromise |
| Process ancestry | Reconstruct the attacker's SSH session |
| Docker container logs | Recover modifications to the host account database |
| Linux page cache | Recover deleted files and configuration artefacts |
| Kernel module information | Identify a hidden kernel module |
| `dnsmasq` process and leases | Identify a workstation receiving rogue network settings |
| Recovered network traffic | Identify the internal portal and update activity |
| Nginx configuration | Reconstruct the final external redirect |

The central investigative question is:

**How did a compromised Linux server become a man-in-the-middle point capable of redirecting another workstation's software-update request?**

## 3. Evidence and Environment

The Sherlock provides a password-protected archive containing a Linux memory image.

The original challenge artefacts are not included in this repository.

### 3.1 Memory image identification

The published investigation records the following SHA-256 hash for the memory dump:

```text
0cfcab88826a9cab26035cf14a73f348bcfc3bc90ef1d48cd1176baaad066156
```

After downloading and extracting the challenge evidence using the password supplied by Hack The Box, I verified the image:

```bash
sha256sum memdump.mem
file memdump.mem
xxd -l 64 memdump.mem
```

The initial bytes identify the memory image as a LiME capture.

LiME (Linux Memory Extractor) is a Linux memory acquisition format. The investigation therefore uses Volatility 3 Linux plugins rather than Windows memory-analysis plugins.

### 3.2 Tools used

| Tool | Purpose |
|---|---|
| Volatility 3 | Linux memory analysis, processes, Bash history, modules, and page-cache recovery |
| `dwarf2json` | Generate Linux symbol tables for the matching kernel |
| `modinfo` | Inspect recovered kernel-module metadata |
| Hashcat | Analyse the recovered lab account hash |
| `bulk_extractor` | Recover network-related artefacts from memory |
| Wireshark | Inspect recovered HTTP traffic |
| Docker log artefacts | Reconstruct activity performed inside the attacker's container |
| Linux utilities | Inspect files, hashes, and recovered evidence |

## 4. Linux Memory Triage

The first stage was identifying the operating-system and kernel information contained in the memory image.

### 4.1 Identify the kernel banner

I started with the Volatility banner plugin:

```bash
vol3 -f memdump.mem banners
```

The output identified a Debian system running:

```text
5.10.0-35-amd64
```

This kernel version was important because Volatility requires matching Linux type information to interpret kernel structures correctly.

A symbol-table mismatch can prevent plugins from resolving the structures required for reliable memory analysis.

### 4.2 Prepare the Volatility symbol table

The matching Debian debug-symbol package provides the uncompressed kernel image and its corresponding `System.map`.

These files are used with `dwarf2json` to generate the Linux symbol table.

A typical workflow is:

```bash
# Locate the matching uncompressed kernel and System.map.

./dwarf2json linux \
  --elf /path/to/vmlinux \
  --system-map /path/to/System.map \
  | xz -c > debian-5.10.0-35-amd64.json.xz
```

Place the generated symbol table inside the Volatility 3 Linux symbols directory, typically:

```text
volatility3/volatility3/symbols/linux/
```

**Important:** Use the debug package and `System.map` corresponding to the exact kernel banner.

A similar kernel version is not necessarily sufficient. The symbol data should match the specific kernel build being investigated.

## 5. Reconstructing the Attacker's SSH Session

### 5.1 Review Bash history

The Linux Bash plugin provides a view of commands retained in the memory image.

```bash
vol3 -f memdump.mem linux.bash
```

The history contains commands associated with initial host reconnaissance.

The attacker investigated:

- Current user information.
- Operating-system release.
- Kernel version.
- Network interfaces.
- Routing information.
- Docker availability and usage.

The history also revealed a Docker container being started with the host's `/etc` directory mounted inside it.

The reconnaissance commands were associated with a Bash process having PID:

```text
13608
```

This process was an important starting point for reconstructing the attacker's SSH activity.

### 5.2 Correlate the process tree

Next, I inspected the process hierarchy:

```bash
vol3 -f memdump.mem linux.pstree
```

The process tree helps distinguish the attacker's original SSH session from a separate SSH session used by the investigator to run LiME and acquire memory.

The relevant attacker-side sequence was:

```text
sshd
└── bash (PID 13608)
    └── su (PID 20703)
        └── bash (PID 22714)
```

The Bash history and process tree corroborate one another.

PID `13608` performed initial reconnaissance, then invoked `su` and created another shell under a different account.

**Forensic finding:** Process ancestry helps establish which commands belong to the suspicious session rather than unrelated administrative or memory-acquisition activity.

## 6. Recovering the Privilege-Escalation Activity

### 6.1 Investigate the Docker container

The attacker's command history showed an Alpine container being launched with the host's `/etc` directory mounted inside the container at `/mnt`.

The command was:

```bash
docker run -v /etc/:/mnt -it alpine
```

The bind mount is significant.

Changes made to files under the container's `/mnt` directory also affect the corresponding files in the host's `/etc` directory.

This means that the container was not limited to modifying its own isolated filesystem.

### 6.2 Recover the Docker container log

Docker commonly stores container logs under a path similar to:

```text
/var/lib/docker/containers/<container_id>/<container_id>-json.log
```

Even when a file is no longer available through the normal filesystem, parts of it may remain recoverable through the kernel page cache.

I used Volatility's page-cache file listing:

```bash
vol3 -f memdump.mem linux.pagecache.Files > files.txt
```

Then searched for Docker JSON logs:

```bash
grep -i 'json.log' files.txt
```

The next step was correlating the candidate log files with the timestamp of the suspicious `docker run` command.

The log created around that activity was the strongest candidate for the attacker's container.

### 6.3 Recover the container log

After identifying its inode address, I used the page-cache inode recovery plugin:

```bash
vol3 -f memdump.mem linux.pagecache.InodePages \
  --inode <INODE_ADDRESS> \
  --dump
```

Replace `<INODE_ADDRESS>` with the relevant value obtained from the recovered file listing.

The recovered container log revealed that the attacker added an account named `jm` with root-level privileges to the host's `/etc/passwd` file.

This demonstrated that the Docker bind mount had been used to modify the host's account database.

### Finding: Host account modification through a container

The container provided an alternative route to modify host files because a sensitive host directory had been exposed inside the container.

The challenge's accepted response for Task 3 includes a lab-only username/password pair.

The password is intentionally not reproduced in this public write-up, following the repository's policy against redistributing credentials.

**Security takeaway:** Containers do not provide meaningful isolation from host resources when sensitive host directories are mounted into them with write access.

## 7. Finding the Hidden Kernel Module

The investigation then moved to the Linux kernel.

### 7.1 Compare normal and hidden module enumeration

First, I inspected the normally listed kernel modules:

```bash
vol3 -f memdump.mem linux.lsmod
```

No clearly suspicious module was immediately apparent in the ordinary listing.

However, a normal module listing cannot independently rule out a module attempting to hide from standard kernel enumeration structures.

I therefore ran the hidden-module scanner:

```bash
vol3 -f memdump.mem linux.malware.hidden_modules
```

The scan identified a suspicious hidden module named:

```text
Nullincrevenge
```

This was an important finding because the module was detected through a separate memory-analysis method rather than the normal module listing.

### 7.2 Recover the kernel-module path

Next, I searched the page-cache file listing for the module name:

```bash
grep -i 'Nullincrevenge' files.txt
```

The recovered path was:

```text
/usr/lib/modules/5.10.0-35-amd64/kernel/lib/Nullincrevenge.ko
```

The `.ko` extension identifies a Linux kernel object module.

### 7.3 Inspect the module metadata

After recovering the module, I examined its metadata:

```bash
modinfo dumped_module.ko
```

The module's author field contained:

```text
i-am-the@network.now
```

This was a useful investigative indicator.

However, an author field is metadata supplied by the module. It should not be treated as independent proof of the real-world identity of its author.

**Finding:** The memory analysis uncovered a hidden kernel module named `Nullincrevenge`, suggesting rootkit-style stealth activity on the compromised host.

## 8. Identifying the Rogue Network Service

The next stage involved identifying how the compromised machine was influencing other systems on the network.

### 8.1 Identify the network service

The attacker's Bash history showed changes to firewall and NAT rules using `iptables`, followed by installation and execution of `dnsmasq`.

`dnsmasq` is capable of providing DHCP and DNS services to network clients.

In this investigation, its presence is important because the attacker could use it to influence the network configuration and DNS resolution of a workstation.

I inspected the process list:

```bash
vol3 -f memdump.mem linux.pslist
```

The relevant process was:

| Process | PID |
|---|---:|
| `dnsmasq` | 38687 |

### 8.2 Identify the workstation receiving rogue configuration

The investigation then moved to the DHCP lease information.

The relevant `dnsmasq` lease-file locations included:

```text
/var/lib/misc/dnsmasq.leases
/var/db/dnsmasq.leases
```

I searched the recovered page-cache listing:

```bash
grep -i 'dnsmasq.leases' files.txt
```

After identifying the relevant file and inode, I recovered the lease data using:

```bash
vol3 -f memdump.mem linux.pagecache.InodePages \
  --inode <INODE_ADDRESS> \
  --dump
```

The recovered lease identified the workstation that had obtained the attacker's network configuration:

```text
Parallax-5-WS-3
```

**Finding:** The compromised server was not simply hosting suspicious processes. It was providing network-related services to another workstation.

This was the first important connection between the Linux compromise and the wider network incident.

## 9. Tracing the Compromised Workstation

### 9.1 Extract network artefacts from memory

The workstation itself was not directly available for investigation.

However, its traffic passed through the compromised Linux gateway, meaning that network-related artefacts could be recovered from the memory image.

I used `bulk_extractor`:

```bash
bulk_extractor -o extracted_data memdump.mem
```

The extracted network artefacts were then reviewed using Wireshark.

This allowed me to inspect HTTP activity and reconstruct communications involving the affected workstation.

### 9.2 Identify the workstation's HTTP activity

The recovered traffic showed the following connection:

| Field | Value |
|---|---|
| Workstation IP | `192.168.211.52` |
| Internal Portal IP | `10.129.232.25` |
| TCP Port | `8081` |
| Protocol | HTTP |
| Application | CogWork-1 People Portal |

Useful Wireshark display filters included:

```text
http
```

Filter for the workstation:

```text
ip.addr == 192.168.211.52
```

Filter for the internal portal:

```text
ip.addr == 10.129.232.25 && tcp.port == 8081
```

Show HTTP GET requests:

```text
http.request.method == "GET"
```

I inspected the HTTP request and response contents to understand which user was interacting with the internal portal.

### 9.3 Identify the portal user

The recovered page content from the CogWork-1 People Portal identified the signed-in user as:

```text
Mike.sullivan
```

The workstation's browser activity also included:

```text
profile.php
tasks.php
```

The tasks page instructed the user to update a software product named:

```text
AetherDesk
```

This was an important development in the investigation.

The compromise was no longer limited to the Linux host. The attacker had influenced a workstation that was accessing an internal portal and receiving software-update instructions.

## 10. Reconstructing the Update Redirect

This stage links the network configuration evidence to the final software-update destination.

### 10.1 Identify the update endpoint

The portal's update instructions led the workstation to download an AetherDesk update.

The recovered Nginx container log recorded the following request path:

```text
/win10/update/CogSoftware/AetherDesk-v74-77.exe
```

This identified the specific update endpoint requested by the workstation.

### 10.2 Recover the DNS redirection configuration

The attacker's `dnsmasq` configuration was located at:

```text
/etc/dnsmasq.conf
```

I searched the recovered page-cache file listing and identified the corresponding inode.

After recovering the configuration, I inspected its contents.

The configuration revealed two important behaviours:

1. Ordinary DNS requests were forwarded to `8.8.8.8`.
2. A specific address override was configured for `updates.cogwork-1.net`.

The hostname was resolved to the attacker's gateway instead of its legitimate update destination.

This was the DNS-redirection stage of the incident.

**Finding:** The attacker had configured a targeted DNS override for the software-update domain.

### 10.3 Recover the Nginx proxy configuration

The Bash history also showed that the attacker started a second Docker container based on Nginx.

Its custom configuration file, `default.conf`, had been created under `/tmp` and later deleted.

The file was therefore another important recovery target.

I searched the previously recovered page-cache listing:

```bash
grep -i '/tmp/default.conf' files.txt
```

After identifying the relevant inode, I recovered the configuration:

```bash
vol3 -f memdump.mem linux.pagecache.InodePages \
  --inode <INODE_ADDRESS> \
  --dump
```

The recovered Nginx configuration revealed a proxy listening on port 80 and forwarding requests to:

```text
13.62.49.86:7477
```

This was the final external destination identified in the investigation.

The redirect chain therefore involved two important stages:

- DNS directed the workstation to the attacker's gateway.
- Nginx intercepted the request and forwarded it to the external endpoint.

### 10.4 Complete software-update redirect

The reconstructed request path was:

```text
Compromised Workstation
Parallax-5-WS-3
        |
        | Requests updates.cogwork-1.net
        v
Attacker-Controlled dnsmasq
        |
        | DNS address override
        v
Compromised Linux Gateway
        |
        | Nginx reverse proxy :80
        v
External Endpoint
13.62.49.86:7477
        |
        v
AetherDesk Update Response
```

The evidence connects the compromised Linux host, workstation network configuration, DNS override, Nginx proxy, and requested software update.

This is the central finding of the Sherlock.

## 11. Complete Attack Chain

The investigation can be summarised as a sequence of connected activities.

```text
Initial SSH Access
        |
        v
Linux Host Reconnaissance
        |
        v
Docker Container Started
        |
        v
Host /etc Mounted Inside Container
        |
        v
Host Account Database Modified
        |
        v
Hidden Kernel Module Identified
        |
        v
Firewall / NAT Configuration Changed
        |
        v
dnsmasq Installed and Executed
        |
        v
Workstation Receives Rogue Network Settings
        |
        v
DNS Override for Update Domain
        |
        v
Workstation Accesses Internal Portal
        |
        v
AetherDesk Update Requested
        |
        v
Nginx Proxy Intercepts Request
        |
        v
External Endpoint: 13.62.49.86:7477
```

### Attack-chain interpretation

| Stage | Evidence | Investigative significance |
|---|---|---|
| Initial access | Bash history and SSH process tree | Identifies the suspicious session |
| Host modification | Docker container logs | Reveals modification of the host account database |
| Kernel stealth | Hidden-module scan | Identifies `Nullincrevenge` |
| Network manipulation | `iptables` activity and `dnsmasq` process | Establishes the rogue network-service role |
| Client configuration | DHCP lease data | Identifies `Parallax-5-WS-3` |
| User activity | Recovered HTTP traffic | Identifies `Mike.sullivan` |
| Update request | Portal activity and Nginx logs | Identifies the requested AetherDesk endpoint |
| Final redirect | `dnsmasq.conf` and Nginx configuration | Establishes the external destination |

**Overall finding:** A compromised Linux host was repurposed as a rogue gateway that influenced a workstation's network configuration and redirected its software-update request.

## 12. Task Answer Summary

<details markdown="1">
<summary><strong>Click to reveal the accepted Sherlock task answers</strong></summary>

| Task | Accepted Answer |
|---|---|
| 1 | `5.10.0-35-amd64` |
| 2 | `13608` |
| 3 | Lab-only `jm` username/password pair — password intentionally omitted |
| 4 | `/usr/lib/modules/5.10.0-35-amd64/kernel/lib/Nullincrevenge.ko` |
| 5 | `i-am-the@network.now` |
| 6 | `dnsmasq,38687` |
| 7 | `Parallax-5-WS-3` |
| 8 | `Mike.sullivan` |
| 9 | `/win10/update/CogSoftware/AetherDesk-v74-77.exe` |
| 10 | `updates.cogwork-1.net,13.62.49.86:7477` |

**Result:** Sherlock completed successfully.

The password for the lab-only account is intentionally excluded from this public write-up.

</details>

## 13. SOC and Blue Team Lessons

This Sherlock demonstrates how a host compromise can develop into a network-level incident.

It also shows why a SOC investigation should correlate endpoint, memory, container, DNS, DHCP, firewall, and HTTP evidence rather than analysing each artefact independently.

### 13.1 Linux Memory Forensics

A Linux memory image can preserve evidence of activity that may no longer be available on the live filesystem.

Important investigation techniques include:

- Recovering command history.
- Correlating process ancestry.
- Identifying suspicious processes.
- Recovering deleted files from page-cache data.
- Comparing normal module enumeration with hidden-module detection.
- Reconstructing attacker activity from multiple evidence sources.

**Blue Team recommendation:** Maintain reliable memory-acquisition procedures and ensure analysts have access to kernel-matched symbol tables.

### 13.2 Container and Host Boundary Monitoring

The Docker activity demonstrates the risks of allowing containers to access sensitive host directories.

A container with a writable bind mount to `/etc` can modify important host configuration files.

Defensive monitoring should include:

- Unexpected container creation.
- Containers mounting sensitive host paths.
- Writable mounts to host account and configuration directories.
- Unexpected account modifications.
- Docker activity associated with privileged or suspicious users.

**Blue Team recommendation:** Apply least privilege to container deployments. Avoid unnecessary host mounts and use read-only mounts wherever possible.

### 13.3 Rogue DHCP and DNS Detection

The `dnsmasq` investigation demonstrates how network configuration services can be abused.

Unauthorised DHCP or DNS services can influence how clients communicate with external systems.

Defensive monitoring should include:

- Unexpected DHCP servers.
- Changes to default gateways.
- Unexpected DNS resolver configurations.
- Suspicious DNS address overrides.
- Unusual DNS queries for software-update domains.
- Differences between expected DNS answers and actual destination IPs.

**Blue Team recommendation:** Implement DHCP snooping or equivalent network controls, restrict authorised DNS infrastructure, and monitor DNS changes.

### 13.4 Kernel Module Integrity

The hidden module named `Nullincrevenge` demonstrates the difficulty of investigating kernel-level stealth.

A normal list of loaded modules may not reveal everything present in a compromised system.

Defensive investigation should include:

- Monitoring new `.ko` files.
- Reviewing kernel-module loading events.
- Checking module signatures and provenance.
- Comparing disk-based module inventory with memory findings.
- Investigating inconsistencies between normal and hidden-module enumeration.

**Blue Team recommendation:** Use kernel integrity monitoring and investigate unexpected modules, especially those that cannot be explained by trusted software or approved administrative activity.

### 13.5 Software Supply-Chain Protection

The final stage demonstrates why software-update mechanisms must be protected.

An attacker who can influence DNS resolution and proxy traffic may be able to interfere with the software-update process.

Defensive controls should include:

- Verifying digital signatures before installation.
- Checking publisher identity.
- Using trusted software-update infrastructure.
- Monitoring unexpected update domains.
- Investigating redirects to unfamiliar external IP addresses.
- Maintaining DNS, proxy, firewall, and endpoint logs.
- Using authenticated transport and trusted update manifests.

**Blue Team recommendation:** Never rely exclusively on DNS resolution or HTTPS transport as proof that a software package is legitimate. Verify package signatures and publisher identity.

### 13.6 Practical SOC Detection Opportunities

| Suspicious Activity | Detection Opportunity |
|---|---|
| Container mounts host `/etc` | Docker audit and runtime monitoring |
| New account entry in host `/etc/passwd` | File-integrity monitoring |
| Unexpected `su` activity | Linux authentication and audit logs |
| Hidden kernel module | Kernel integrity monitoring |
| Unexpected `dnsmasq` process | Endpoint process monitoring |
| Changes to NAT rules | Firewall and system audit logs |
| Rogue DHCP configuration | Network monitoring |
| DNS override for update domain | DNS analytics |
| Unexpected software-update destination | Proxy and network telemetry |
| Suspicious executable download | Endpoint detection and package signature verification |

### 13.7 Incident Response Checklist

- [ ] Preserve the original memory image.
- [ ] Record and verify its SHA-256 hash.
- [ ] Identify the operating-system and kernel version.
- [ ] Load matching Volatility symbol information.
- [ ] Correlate suspicious processes with command history.
- [ ] Investigate container activity and host mounts.
- [ ] Recover suspicious files and deleted configurations.
- [ ] Investigate hidden kernel modules.
- [ ] Review DHCP, DNS, and firewall configuration.
- [ ] Identify affected workstations.
- [ ] Reconstruct the complete update request path.
- [ ] Preserve relevant logs and network evidence.
- [ ] Isolate affected infrastructure where appropriate.
- [ ] Verify trusted software-update sources before restoring service.

## 14. Tools and Command Reference

### Memory Analysis

| Command | Purpose |
|---|---|
| `vol3 -f memdump.mem banners` | Identify kernel banner information |
| `vol3 -f memdump.mem linux.bash` | Recover Bash history |
| `vol3 -f memdump.mem linux.pstree` | Reconstruct process ancestry |
| `vol3 -f memdump.mem linux.pslist` | Inspect process information |
| `vol3 -f memdump.mem linux.lsmod` | List normal kernel modules |
| `vol3 -f memdump.mem linux.malware.hidden_modules` | Detect hidden kernel modules |
| `vol3 -f memdump.mem linux.pagecache.Files` | Enumerate recoverable files |
| `vol3 -f memdump.mem linux.pagecache.InodePages` | Recover file contents from page cache |

### Supporting Tools

| Tool | Purpose |
|---|---|
| `dwarf2json` | Generate Linux symbol tables |
| `modinfo` | Read recovered kernel-module metadata |
| Hashcat | Analyse the recovered lab account hash |
| `bulk_extractor` | Recover network artefacts |
| Wireshark | Inspect recovered network traffic |
| `sha256sum` | Verify file integrity |
| `file` | Identify file formats |
| `xxd` | Inspect binary headers |

### Useful Investigation Commands

**Initial memory-image triage**

```bash
sha256sum memdump.mem
file memdump.mem
xxd -l 64 memdump.mem
```

**Kernel and user activity**

```bash
vol3 -f memdump.mem banners
vol3 -f memdump.mem linux.bash
vol3 -f memdump.mem linux.pstree
```

**Recover file and inode information**

```bash
vol3 -f memdump.mem linux.pagecache.Files > files.txt

grep -i 'json.log' files.txt
grep -i 'Nullincrevenge' files.txt
grep -i 'dnsmasq.leases' files.txt
grep -i '/tmp/default.conf' files.txt
```

**Kernel module and process investigation**

```bash
vol3 -f memdump.mem linux.lsmod

vol3 -f memdump.mem linux.malware.hidden_modules

vol3 -f memdump.mem linux.pslist
```

**Network artefact extraction**

```bash
bulk_extractor -o extracted_data memdump.mem
```

**Recover an identified inode**

```bash
vol3 -f memdump.mem linux.pagecache.InodePages \
  --inode <INODE_ADDRESS> \
  --dump
```

Replace `<INODE_ADDRESS>` with the value from the recovered file listing.

Plugin availability, command-line options, and output formats can vary between Volatility versions. Use the version and symbol configuration appropriate for the memory image.

## 15. Conclusion

**HTB Sherlock — The Tunnel Without Walls** was a challenging investigation that demonstrated how a compromised Linux host can become an instrument for a wider network compromise.

The investigation began with Linux memory triage and continued through process correlation, Docker log recovery, account modification, hidden kernel-module detection, and network-service analysis.

The most important discovery was the connection between the compromised Linux gateway and the workstation's software-update request.

By correlating `dnsmasq` leases, recovered HTTP traffic, portal activity, and Nginx configuration, the investigation reconstructed the redirect to the external endpoint.

The Sherlock reinforced several important defensive-security principles:

- Memory analysis can recover evidence that is no longer available on disk.
- Containers must not be trusted with unnecessary access to host resources.
- Kernel-level stealth requires more than ordinary process and module enumeration.
- DHCP and DNS infrastructure must be monitored as security-critical services.
- Software updates must be authenticated and verified.
- A strong investigation connects individual artefacts into a coherent incident timeline.

**Sherlock completed successfully — 29 December 2026.**

---

## 16. Disclaimer and References

This write-up documents an authorised Hack The Box Sherlock completed for educational purposes.

It is intended to explain forensic reasoning, evidence correlation, incident reconstruction, and defensive investigation techniques.

The original memory dump, challenge archive, restricted evidence, and recovered lab password are not included in this public repository.

All techniques discussed are intended for authorised labs and defensive security investigations.

### References

- [Hack The Box — The Tunnel Without Walls](https://app.hackthebox.com/sherlocks)
- [Hack The Box Profile](https://app.hackthebox.com/profile)
- [Volatility 3 Documentation](https://volatility3.readthedocs.io/)
- [Volatility Foundation](https://github.com/volatilityfoundation/volatility3)
- [dwarf2json](https://github.com/volatilityfoundation/dwarf2json)
- [Wireshark](https://www.wireshark.org/)
- [bulk_extractor](https://github.com/simsong/bulk_extractor)

---

<p align="center">
  <strong>Preserve Evidence · Correlate Artefacts · Verify the Redirect Chain</strong>
  <br>
  HTB Sherlock — The Tunnel Without Walls
  <br><br>
  <a href="https://github.com/arpitkumar28">GitHub</a> ·
  <a href="https://www.linkedin.com/in/arpitkumar0211/">LinkedIn</a>
</p>

<p align="center">
  #HackTheBox #Sherlocks #LinuxForensics #Volatility3 #NetworkForensics #BlueTeam #SOCAnalyst
</p>
