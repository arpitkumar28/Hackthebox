Metadata
title
HTB Sherlock: Holmes 2025 4 — The Tunnel Without Walls
description
Hard Hack The Box Sherlock walkthrough covering Linux memory forensics, Volatility 3, hidden kernel modules, Docker log recovery, rogue DHCP and DNS, traffic inspection, and a supply-chain redirect.
permalink
/HTB-Sherlocks/The-Tunnel-Without-Walls/
tags
Hack The Box
Sherlocks
Linux Memory Forensics
Volatility 3
Network Forensics
DHCP Spoofing
DNS Spoofing
Rootkit Analysis
Supply-Chain Attack
Incident Response
SOC
status
Completed — 29 December 2026
HTB Sherlock — Holmes 2025 4: The Tunnel Without Walls
<p align="center"> <img src="https://img.shields.io/badge/Hack%20The%20Box-Sherlock-9FEF00?style=for-the-badge&logo=hackthebox&logoColor=black" alt="Hack The Box Sherlock" /> <img src="https://img.shields.io/badge/Difficulty-Hard-red?style=for-the-badge" alt="Hard" /> <img src="https://img.shields.io/badge/Category-Memory%20%26%20Network%20Forensics-blue?style=for-the-badge" alt="Memory and Network Forensics" /> <img src="https://img.shields.io/badge/Status-Completed-success?style=for-the-badge" alt="Completed" /> </p><p align="center"> <b>Reconstructing a Linux compromise that turns a host into a rogue gateway and redirects a workstation into a malicious software update.</b> <br /> Volatility 3 · Linux memory forensics · Docker artefacts · DHCP/DNS manipulation · HTTP traffic · Supply-chain analysis </p>
Table of Contents
Sherlock Information
Scenario and Investigation Objectives
Evidence and Environment
Linux Memory Triage
Reconstructing the Attacker's SSH Session
Recovering the Privilege-Escalation Activity
Finding the Hidden Kernel Module
Identifying the Rogue Network Service
Tracing the Compromised Workstation
Reconstructing the Update Redirect
Attack Chain
Task Answer Summary
SOC and Blue-Team Lessons
Tools and Command Reference
Disclaimer
1. Sherlock Information
Field	Details
Platform	Hack The Box
Event	Holmes 2025
Sherlock	The Tunnel Without Walls
Difficulty	Hard
Category	Linux Memory Forensics / Network Forensics
Main evidence	memdump.mem
Memory format	LiME Linux memory image
Kernel	5.10.0-35-amd64
Completion date	29 December 2026
Sherlock position	Player #460
XP earned	725
HTB profile at completion	Professional, Level 55
Hack The Box profile · Hack The Box Sherlocks

2. Scenario and Investigation Objectives
A connected Linux server has been compromised. Its memory image contains traces of covert network activity, suspicious services, and traffic redirection. The investigation shows that the attacker did more than compromise one host: the machine was repurposed as network infrastructure capable of influencing how another workstation resolved names, received configuration, and downloaded software.

The investigation follows several evidence sources and links them together:

Linux Bash history and process ancestry identify the attacker's SSH session and commands.
Docker container logs reveal a change to the host's account database.
Linux kernel-module artefacts expose a hidden rootkit.
dnsmasq process and lease artefacts show a workstation receiving attacker-controlled network settings.
Recovered network traffic identifies the internal portal user and the software-update request.
An Nginx configuration recovered from memory reveals the final external redirect.
The central question is how a compromised Linux host became a man-in-the-middle point for a workstation's software update.

3. Evidence and Environment
The Sherlock provides a password-protected archive containing a Linux memory image. The original challenge artefacts are not included in this repository.

The published analysis records the following SHA-256 for the memory dump:

0cfcab88826a9cab26035cf14a73f348bcfc3bc90ef1d48cd1176baaad066156
Preserve the downloaded archive, extract a working copy using the password supplied by HTB, and verify the memory image before analysis:

sha256sum memdump.mem
file memdump.mem
xxd -l 64 memdump.mem
The first bytes identify the image as a LiME capture. LiME is a Linux memory acquisition format, so the investigation uses Volatility 3's Linux plugins rather than Windows memory plugins.

Tools used
Tool	Purpose
Volatility 3	Linux memory analysis, processes, Bash history, modules, and page-cache recovery
dwarf2json	Create a Linux symbol table for the matching kernel
modinfo	Inspect recovered kernel-module metadata
hashcat	Analyse the recovered lab account hash during the challenge
bulk_extractor	Recover network artefacts and packet data from memory
Wireshark	Inspect HTTP traffic and identify the internal portal activity
Docker log artefacts	Reconstruct activity performed in the attacker's container
4. Linux Memory Triage
4.1 Identify the kernel banner
Start with Volatility 3's Linux banner plugin:

vol3 -f memdump.mem banners
The banner output identifies the image as a Debian system running:

5.10.0-35-amd64
The kernel version matters because Volatility needs matching Linux type information to interpret structures in the memory image reliably.

4.2 Prepare the Volatility symbol table
The matching Debian debug-symbol package provides the uncompressed kernel image and System.map. These are used with dwarf2json to generate the Linux symbol table.

A typical workflow is:

# Extract the matching Debian debug-symbol package first.
# Locate the uncompressed vmlinux image and matching System.map.

./dwarf2json linux \
  --elf /path/to/vmlinux \
  --system-map /path/to/System.map \
  | xz -c > debian-5.10.0-35-amd64.json.xz
Place the resulting compressed symbol table in the Volatility 3 Linux symbols directory, typically:

volatility3/volatility3/symbols/linux/
Use the debug package and System.map that correspond to the exact kernel banner. A close but mismatched kernel build can prevent plugins from resolving the required structures.

5. Reconstructing the Attacker's SSH Session
5.1 Review Bash history
The Linux Bash plugin provides a quick view of recently executed commands:

vol3 -f memdump.mem linux.bash
The history contains basic host reconnaissance, including commands to inspect the user, operating-system release, kernel, interfaces, and routes. It also shows a Docker container being started with the host's /etc directory mounted inside it.

The reconnaissance commands are associated with a Bash process whose PID is:

13608
This is the shell used for the initial SSH reconnaissance.

5.2 Correlate the process tree
Next, inspect process ancestry:

vol3 -f memdump.mem linux.pstree
The process tree helps distinguish the attacker's SSH session from a second SSH session used by the analyst to run LiME and capture memory.

The relevant attacker-side sequence is:

sshd
└── bash (PID 13608)
    └── su (PID 20703)
        └── bash (PID 22714)
The Bash history and process tree corroborate one another: PID 13608 performs the initial discovery, then invokes su and starts another shell under a different account.

6. Recovering the Privilege-Escalation Activity
6.1 Investigate the Docker container
The attacker starts an Alpine container with the host's /etc directory mounted at /mnt:

docker run -v /etc/:/mnt -it alpine
This mount is significant because changes made to files under the container's /mnt directory affect the host's /etc directory as well.

The Bash history then shows the attacker switching to the account jm.

6.2 Recover the container log from page cache
Docker stores container logs under a path of this form:

/var/lib/docker/containers/<container_id>/<container_id>-json.log
Use Volatility's page-cache file listing to locate log files preserved in memory:

vol3 -f memdump.mem linux.pagecache.Files > files.txt
grep -i 'json.log' files.txt
Compare file creation timestamps with the suspicious docker run command. The log created shortly after the container was launched is the strongest candidate for the attacker's container.

Recover the matching file using its inode address from the file-list output:

vol3 -f memdump.mem linux.pagecache.InodePages \
  --inode <INODE_ADDRESS> \
  --dump
The recovered container log shows that the attacker added a new root-level account named jm to the host's /etc/passwd file. This is the privilege-escalation persistence step identified in the Sherlock.

The challenge's accepted response for Task 3 is a lab-only username/password pair. The password is intentionally not reproduced in this public repository, in keeping with the repository's policy against redistributing credentials.

7. Finding the Hidden Kernel Module
7.1 Compare loaded and hidden modules
Start with the normal kernel-module listing:

vol3 -f memdump.mem linux.lsmod
No clearly suspicious module is apparent in the ordinary listing. Run the hidden-module scanner as a follow-up:

vol3 -f memdump.mem linux.malware.hidden_modules
The scan identifies a stealth module named:

Nullincrevenge
This is an important distinction: a clean-looking result from a normal module listing does not rule out a module that is attempting to hide from the standard kernel data structures.

7.2 Recover the module path
Search the previously recovered page-cache file listing for the module name:

grep -i 'Nullincrevenge' files.txt
The recovered path is:

/usr/lib/modules/5.10.0-35-amd64/kernel/lib/Nullincrevenge.ko
The .ko extension identifies a Linux kernel object module.

7.3 Inspect the module metadata
After recovering the module from memory, inspect its metadata:

modinfo dumped_module.ko
The module's author field contains the following alleged author address:

i-am-the@network.now
This is a metadata claim embedded in the module, not independent proof of the real-world identity of its author.

8. Identifying the Rogue Network Service
8.1 Find the new package and process
The Bash history shows the attacker changing firewall/NAT rules with iptables and installing dnsmasq.

dnsmasq can provide DHCP and DNS services to a small network. In this incident, that capability is used to provide malicious network configuration to client workstations.

Use the process listing to identify the running instance:

vol3 -f memdump.mem linux.pslist
The relevant process is:

dnsmasq — PID 38687
8.2 Identify a workstation that received the configuration
The dnsmasq configuration and documentation point to its lease files, including:

/var/lib/misc/dnsmasq.leases
/var/db/dnsmasq.leases
Search the recovered file listing for the lease artefacts and dump the relevant inode with linux.pagecache.InodePages.

The recovered lease identifies the workstation that obtained the attacker's network configuration:

Parallax-5-WS-3
This is the first evidence that the compromise has moved beyond the Linux host and is affecting a client workstation.

9. Tracing the Compromised Workstation
9.1 Extract network artefacts from memory
Although the workstation itself is not available, its traffic is routed through the compromised Linux gateway. Network fragments can therefore be recovered from the memory image.

Run:

bulk_extractor -o extracted_data memdump.mem
Review the extracted network artefacts, including the packet capture generated by bulk_extractor, in Wireshark.

9.2 Locate the internal portal session
Filter for HTTP traffic and identify the workstation connection. The traffic shows the client workstation at 192.168.211.52 connecting to the internal portal server at 10.129.232.25 on TCP port 8081.

Useful Wireshark display filters include:

http
ip.addr == 192.168.211.52
ip.addr == 10.129.232.25 && tcp.port == 8081
http.request.method == "GET"
Inspect the HTTP request/response content for the CogWork-1 People Portal. The page content identifies the signed-in user as:

Mike.sullivan
The workstation's browser activity includes profile.php and tasks.php. The tasks page tells the user to update a software product named AetherDesk.

10. Reconstructing the Update Redirect
10.1 Identify the downloaded endpoint
The portal's update instructions lead the user to download an AetherDesk update. The recovered Nginx container log records the update path:

/win10/update/CogSoftware/AetherDesk-v74-77.exe
This is the Web endpoint requested by the workstation.

10.2 Recover the DNS redirection
The attacker's dnsmasq configuration is stored at:

/etc/dnsmasq.conf
Recover it from memory using the inode identified in linux.pagecache.Files and inspect the dumped contents.

The configuration forwards ordinary DNS requests to 8.8.8.8, but creates a specific address override for:

updates.cogwork-1.net
That name is resolved to the attacker's gateway instead of the legitimate update destination. This is the DNS redirection stage of the attack.

10.3 Recover the Nginx proxy configuration
The Bash history shows a second Docker container based on the Nginx image. Its custom default.conf was created under /tmp and later deleted.

Search the recovered page-cache file listing for the deleted configuration:

grep -i '/tmp/default.conf' files.txt
If the inode remains recoverable, dump it with:

vol3 -f memdump.mem linux.pagecache.InodePages \
  --inode <INODE_ADDRESS> \
  --dump
The Nginx configuration shows a proxy listening on port 80 and forwarding the request to:

13.62.49.86:7477
This is the final redirect destination. The request path is therefore intercepted in two stages: DNS directs the workstation to the attacker's gateway, and the Nginx proxy forwards the update request to the malicious external endpoint.

10.4 Full redirect chain
Workstation: Parallax-5-WS-3
        |
        | requests updates.cogwork-1.net
        v
Attacker-controlled dnsmasq
        |
        | DNS override to attacker gateway
        v
Compromised Linux host / Nginx proxy :80
        |
        | proxy_pass
        v
13.62.49.86:7477
        |
        v
Malicious AetherDesk update response
11. Attack Chain
The investigation supports the following high-level sequence:

The key lesson is that the Linux host becomes a control point for another system's network traffic. The attack combines host persistence, kernel-level stealth, DHCP/DNS manipulation, and update-channel redirection.

12. Task Answer Summary
<details> <summary><strong>Click to reveal the accepted task answers</strong></summary>
Task	Answer
1	5.10.0-35-amd64
2	13608
3	Lab-only jm credentials — password intentionally omitted from this public write-up
4	/usr/lib/modules/5.10.0-35-amd64/kernel/lib/Nullincrevenge.ko
5	i-am-the@network.now
6	dnsmasq,38687
7	Parallax-5-WS-3
8	Mike.sullivan
9	/win10/update/CogSoftware/AetherDesk-v74-77.exe
10	updates.cogwork-1.net,13.62.49.86:7477
</details>
13. SOC and Blue-Team Lessons
13.1 Linux memory forensics
A memory image can preserve process history, command history, deleted-file remnants, and page-cache data that may no longer exist on disk.
Match Volatility symbols to the exact kernel build before trusting plugin output.
Correlate Bash history with process ancestry; either source alone can be misleading.
Compare normal module enumeration with hidden-module detection when kernel-level stealth is suspected.
13.2 Container and host boundary monitoring
Alert on containers that mount sensitive host paths such as /etc.
Review Docker activity and container JSON logs during host investigations.
Treat unexpected account changes and privileged container activity as high-priority evidence.
13.3 Rogue DHCP and DNS detection
Use DHCP snooping or equivalent controls to prevent unauthorised DHCP servers from assigning client settings.
Monitor for unexpected changes to default gateways and DNS resolvers.
Alert on suspicious dnsmasq processes and unexpected DNS overrides for software-update domains.
Correlate DNS answers with the actual destination IPs used by clients.
13.4 Kernel-module integrity
Monitor new .ko files and unexpected module load events.
Compare the on-disk module inventory with kernel telemetry and memory-based findings.
Verify module provenance and signatures; an embedded author field is not proof of trust.
13.5 Software supply-chain protection
Verify update signatures and publisher identity before installation.
Use approved update sources and authenticated transport.
Monitor unusual update domains, unexpected redirects, and downloads from unfamiliar IP/port combinations.
Keep endpoint, DNS, proxy, and firewall logs long enough to reconstruct the full update path.
14. Tools and Command Reference
Command / Plugin	Use in this investigation
vol3 -f memdump.mem banners	Identify the Linux kernel banner
linux.bash	Recover Bash command history
linux.pstree	Correlate SSH and shell process ancestry
linux.pagecache.Files	Enumerate recoverable files and inode information
linux.pagecache.InodePages	Recover Docker logs, leases, and deleted configuration files
linux.lsmod	List normal loaded kernel modules
linux.malware.hidden_modules	Search for hidden kernel modules
linux.pslist	Identify the dnsmasq process and PID
dwarf2json	Build a kernel-matched Linux symbol table
modinfo	Read recovered module metadata
bulk_extractor	Recover packet/network artefacts from memory
Wireshark	Inspect HTTP requests and portal/update traffic
Useful investigation commands
# Initial memory-image triage
sha256sum memdump.mem
file memdump.mem
xxd -l 64 memdump.mem

# Kernel and user activity
vol3 -f memdump.mem banners
vol3 -f memdump.mem linux.bash
vol3 -f memdump.mem linux.pstree

# Recover file and inode information
vol3 -f memdump.mem linux.pagecache.Files > files.txt
grep -i 'json.log' files.txt
grep -i 'Nullincrevenge' files.txt
grep -i 'dnsmasq.leases' files.txt
grep -i '/tmp/default.conf' files.txt

# Kernel module and process investigation
vol3 -f memdump.mem linux.lsmod
vol3 -f memdump.mem linux.malware.hidden_modules
vol3 -f memdump.mem linux.pslist

# Network artefact extraction
bulk_extractor -o extracted_data memdump.mem
Replace <INODE_ADDRESS> with the inode value from the recovered file listing. Plugin output and available files depend on the memory image and the symbol table successfully loading.

15. Disclaimer
This write-up documents an authorised Hack The Box Sherlock completed for educational purposes. It is intended to explain digital-forensics reasoning and defensive investigation techniques.

The original memory dump, challenge archive, restricted evidence, and recovered lab password are not included. Do not use the indicators or techniques against systems without explicit authorisation.

<p align="center"> <b>Preserve evidence · Correlate artefacts · Verify the redirect chain</b> <br /> HTB Sherlock — The Tunnel Without Walls <br /><br /> <a href="https://github.com/arpitkumar28">GitHub</a> · <a href="https://www.linkedin.com/in/arpitkumar0211/">LinkedIn</a> </p><p align="center"> #HackTheBox #Sherlocks #LinuxForensics #Volatility3 #NetworkForensics #BlueTeam #SOCAnalyst </p>



