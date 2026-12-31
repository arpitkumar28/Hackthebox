
---
layout: default
title: "HTB Sherlock: ShellForSell — Complete DFIR Walkthrough"
description: "A detailed Hack The Box Sherlock walkthrough covering Apache log analysis, WordPress WP2Shell, CVE-2026-63030, CVE-2026-60137, webshell activity, SSH persistence, credential exposure and database collection."
permalink: /writeups/shellforsell/
date: 2026-12-31
categories: [HackTheBox, Sherlocks, DFIR, Linux, WordPress]
tags: [HTB, ShellForSell, DigitalForensics, WebForensics, UAC, WordPress, WP2Shell, CVE-2026-63030, CVE-2026-60137, Apache, MySQL, SSH]
---

# Hack The Box Sherlock — ShellForSell

**Platform:** Hack The Box  
**Type:** Sherlock / Digital Forensics & Incident Response  
**Difficulty:** Easy  
**Operating System:** Linux  
**Technology:** WordPress, Apache/Nginx, MySQL, SSH, UAC triage  
**Creator:** cyberjunkie  
**Result:** Completed — all 14 tasks accepted

> **Spoilers:** This walkthrough contains the complete answer key and investigation findings.

## 1. Scenario

Alliance Systems has identified a suspected compromise on a recently deployed internal server. The host performs several internal functions, so the investigation needs to establish how the attacker entered, what access was obtained, what persistence was added, and whether sensitive data was accessed or exported.

The investigation package contains a triage collection generated using the UAC tool. The incident was reportedly discovered at least a day after the activity, which makes historical artifacts—web server logs, authentication logs, application logs, shell history and filesystem metadata—more useful than relying only on the live state of the host.

The objective is to reconstruct the attack timeline from those artifacts and answer all 14 Sherlock questions.

## 2. Lab preparation and evidence handling

HTB Sherlocks are evidence-driven investigations: download the package, inspect the supplied artifacts, and submit answers from the evidence. HTB advises reading the package README and using an isolated environment because investigation archives can contain potentially malicious material. The standard Sherlock archive password is `hacktheblue`; follow the README packaged with the specific challenge if it gives additional handling instructions.

Extract the archive only in an isolated Linux analysis VM. Treat the contents as evidence: inspect logs and metadata, and do not execute binaries or scripts found in the collection.

Example extraction:

```bash
7z x ShellForSell.zip -p'hacktheblue' -oShellForSell
cd ShellForSell
```

Locate the important artifacts:

```bash
find . -type f \( \
  -name 'access.log*' -o \
  -name 'auth.log*' -o \
  -name 'debug.log' -o \
  -name '.bash_history' -o \
  -name 'bodyfile.txt' \
\) -print
```

The commands below use two variables:

- `BASE`: the top-level directory created by extracting the ZIP.
- `ROOT`: the directory representing the collected filesystem root—the directory that contains `var/`, `root/` and `home/`.

Change `ROOT` to match the directory structure in your archive. For example, if the archive contains `uac-admsrv01/[root]/var/` and `uac-admsrv01/[root]/root/`, use the `[root]` directory as `ROOT`.

```bash
BASE="$PWD"
ROOT="$BASE/uac-admsrv01/[root]"   # Example only; adjust to your archive
```

Relevant paths should resolve to locations similar to:

```text
$ROOT/var/log/apache2/access.log.1
$ROOT/var/log/auth.log
$ROOT/var/www/html/wordpress/wp-content/debug.log
$ROOT/root/.bash_history
$ROOT/root/.ssh/authorized_keys
```

If your archive uses a different top-level directory, update `ROOT`; do not assume the placeholder path is literal.

## 3. Investigation overview

The evidence supports a progression from web reconnaissance to WordPress exploitation, webshell execution, privileged SSH access, persistence and database collection:

1. The attacker enumerated the WordPress web server.
2. A credential-stuffing attempt generated 45 login requests.
3. The attacker chained two WordPress core vulnerabilities under the name **WP2Shell**.
4. A forged timestamp appeared in the SQL-injection output; this was application data, not the real attack time.
5. The attacker obtained OS-level command execution through a PHP webshell.
6. The attacker later logged in to the host using a privileged account, benefiting from password reuse.
7. An SSH public key was added for persistence.
8. The attacker read WordPress database credentials and dumped all databases.

## 4. Detailed investigation

### 4.1 Identify the attacker and first enumeration activity — Task 1

Start with the Apache access log and count the most active source addresses:

```bash
awk '{print $1}' "$ROOT/var/log/apache2/access.log.1" \
  | sort \
  | uniq -c \
  | sort -nr \
  | head -n 10
```

After identifying the suspicious source IP in the evidence, inspect its earliest request. The investigation references `192.168.72.131` as the relevant source address:

```bash
ATTACKER_IP='192.168.72.131'

grep -m1 -F "${ATTACKER_IP} " "$ROOT/var/log/apache2/access.log.1"
```

The earliest relevant request is consistent with web enumeration using WPScan. This establishes the beginning of activity against the WordPress service.

**Task 1 answer:** `2026-07-31 09:09:22`

### 4.2 Count credential-stuffing attempts — Task 2

Credential stuffing uses previously obtained username/password combinations against a login service. In this case, the requests are visible in the WordPress login activity in the Apache access log.

Filter the attacker's requests for POST attempts to `wp-login.php` that identify WPScan as the client:

```bash
grep -F "${ATTACKER_IP} " "$ROOT/var/log/apache2/access.log.1" \
  | grep -E 'POST /wp-login\.php' \
  | grep -i 'WPScan' \
  | wc -l
```

The relevant requests total 45 attempts.

**Task 2 answer:** `45`

### 4.3 Identify the WordPress vulnerability chain — Task 3

The web logs contain requests and paths associated with `wp2shell`. Correlating those indicators with WordPress debug output identifies the attack as the **WP2Shell** vulnerability chain.

Search the available web server logs:

```bash
zgrep -hE 'wp2shell_|/wp-json/batch/v1|author_exclude' \
  "$ROOT"/var/log/nginx/* \
  "$ROOT"/var/log/apache2/* 2>/dev/null
```

The chain combines two distinct flaws:

- **CVE-2026-63030 — REST API route/interpretation confusion.** WordPress's batch API can validate a batched request using one route's rules but dispatch it to a different handler. That mismatch can bypass the intended validation path.
- **CVE-2026-60137 — SQL injection in the `author__not_in` / `author_exclude` query path.** Crafted input can interfere with the SQL query used by WordPress's post-query functionality.

Together, the route-confusion flaw makes the SQL-injection path reachable without the normal authentication and validation controls. The chain can expose database information and manipulate the application data WordPress processes. The WP2Shell research describes how the flaws can be chained to create an administrator account and ultimately reach code execution.

**Task 3 answer:** `CVE-2026-60137, CVE-2026-63030`

### 4.4 Establish when the vulnerability was exploited — Task 4

Use the web server logs and the generated WP2Shell event timeline, if present in the triage collection, to identify the first exploitation event:

```bash
head -n 10 "$BASE/evidence/cves/wp2shell_chain.log" 2>/dev/null

grep -nE '2026-07-31 09:15:14|09:15:14' \
  "$BASE/evidence/cves/wp2shell_chain.log" 2>/dev/null
```

If that derived timeline file is not present, search the original logs instead:

```bash
zcat -f "$ROOT"/var/log/apache2/access.log* \
  | grep -i 'wp2shell' \
  | less
```

The exploitation event is recorded at **09:15:14** on 31 July 2026. This is distinct from the later timestamp at which the attacker first demonstrated operating-system-level command execution.

**Task 4 answer:** `2026-07-31 09:15:14`

### 4.5 Decode the spoofed timestamp — Task 5

The WordPress debug log contains SQL-injection activity. During the `UNION ALL SELECT` stage, the attacker supplied values that made the injected rows resemble legitimate WordPress post records. Because WordPress post records contain date fields, the injected rows included a fabricated timestamp.

Inspect the debug log:

```bash
less "$ROOT/var/www/html/wordpress/wp-content/debug.log"
```

The timestamp appears as hexadecimal text. Decode it with `xxd`:

```bash
printf '%s' '323032302d30312d30312030303a30303a3030' \
  | xxd -r -p
printf '\n'
```

Decoded value:

```text
2020-01-01 00:00:00
```

This is a **spoofed application timestamp** embedded in the SQL-injection output. It is not the real date or time of exploitation. Use the web and application logs for the actual incident timeline.

**Task 5 answer:** `2020-01-01 00:00:00`

### 4.6 Determine the first OS-level RCE event — Task 6

After the attacker obtained the ability to administer WordPress, a malicious plugin/PHP webshell was uploaded. Requests to the webshell include a command parameter, shown as `c=` in the request URL.

Search the web server logs for WP2Shell-related requests and then isolate PHP requests containing that command parameter:

```bash
zcat -f "$ROOT"/var/log/apache2/access.log* \
  | grep -i 'wp2shell' \
  | grep -E '\.php\?.*[?&]c=' \
  | head -n 10
```

Review the timestamp on the earliest request that actually invokes the command parameter. This is the point at which the attacker first demonstrates OS-level command execution, rather than merely exploiting the WordPress application or uploading the webshell.

**Task 6 answer:** `2026-07-31 09:16:08`

### 4.7 Locate the primary webshell — Task 7

The access logs show requests to the PHP file under the WordPress plugin directory. Count the plugin PHP paths to identify the file used most often:

```bash
zcat -f "$ROOT"/var/log/apache2/access.log* \
  | grep -oE '/wp-content/plugins/[^? ]+\.php' \
  | sort \
  | uniq -c \
  | sort -rn
```

The WordPress debug log can also reveal the absolute filesystem path:

```bash
grep -m1 -oE '/var/www/[^ ]+\.php' \
  "$ROOT/var/www/html/wordpress/wp-content/debug.log"
```

The primary webshell was located inside a plugin directory with a generated-looking name.

**Task 7 answer:**

```text
/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php
```

### 4.8 Correlate privileged SSH access — Task 8

The attacker later accessed the Linux host using a privileged account. This was possible because credentials used for the WordPress blog were reused for the system login.

Search the authentication log for successful SSH authentication from the identified source:

```bash
grep -E 'Accepted (password|publickey)' "$ROOT/var/log/auth.log" \
  | grep "$ATTACKER_IP"
```

Correlate the successful authentication entry with the event timeline. The successful privileged login occurred at 09:23:10 on 31 July 2026.

**Task 8 answer:** `2026-07-31 09:23:10`

### 4.9 Identify the persistence mechanism — Task 9

Inspect the root account's SSH directory and hidden files. The attacker's public key was added to the standard SSH authorized-keys file, allowing future key-based access.

```bash
ls -la "$ROOT/root/.ssh"
```

Confirm the file and inspect its entries:

```bash
cat "$ROOT/root/.ssh/authorized_keys"
```

**Task 9 answer:**

```text
/root/.ssh/authorized_keys
```

### 4.10 Find the database credential source — Task 10

WordPress stores database connection settings in `wp-config.php`. This file can contain the database name, username, password and host used by the application.

The root user's shell history provides an additional source of investigative context:

```bash
tail -n 20 "$ROOT/root/.bash_history"
```

Search specifically for the configuration file and database commands:

```bash
grep -nE 'wp-config\.php|mysql|mysqldump' \
  "$ROOT/root/.bash_history"
```

The configuration file that exposed the database credentials was:

**Task 10 answer:**

```text
/var/www/html/wordpress/wp-config.php
```

### 4.11 Recover the database dump command — Task 11

The attacker's shell history records the command used to dump all databases. Search the history directly:

```bash
grep -n 'mysqldump' "$ROOT/root/.bash_history"
```

The command used the MySQL root account and the `--all-databases` option, redirecting the output into `config.sql`:

**Task 11 answer:**

```bash
mysqldump -u root -p --all-databases > config.sql
```

The command is significant because it shows that the attacker attempted to collect every database on the server, not only the WordPress database.

### 4.12 Determine when the database dump was created — Task 12

The resulting dump was found at `/root/config.sql`. The UAC bodyfile records filesystem timestamps for the file. Search the bodyfile:

```bash
BODYFILE=$(find "$BASE" -type f -name 'bodyfile.txt' -print -quit)
grep -F '/root/config.sql' "$BODYFILE"
```

To display the creation and modification times from the bodyfile record, the following GNU awk example uses the fields in this collection's pipe-delimited bodyfile format:

```bash
grep -F '/root/config.sql' "$BODYFILE" \
  | awk -F'|' '{
      print "created:     " strftime("%F %T", $11, 1);
      print "modified:    " strftime("%F %T", $9, 1);
    }'
```

The record includes multiple timestamp fields. In this challenge, the creation-time value is the one accepted by HTB for the task. A later modification-time value is also present, so it is important not to confuse the two.

The accepted answer is the file creation timestamp:

**Task 12 answer:** `2026-07-31 09:27:23`

> **Timestamp note:** A community analysis also reports a later modification time of `2026-07-31 09:28:40` for the same file. That is not the value accepted for this task. HTB accepted `09:27:23`, corresponding to the creation-time field. This distinction matters when interpreting bodyfile metadata.

### 4.13 Identify the WordPress administrator created by the exploit — Task 13

The web access logs contain references to the attacker-created `wp2_` administrator accounts. Search those requests:

```bash
zcat -f "$ROOT"/var/log/apache2/access.log* \
  | grep -E 'wp2_[0-9a-f]+'
```

The evidence indicates that the attacker created an account for testing and then used a second account for most of the remaining operation, including the webshell/plugin activity. The latter account is the answer requested by HTB.

**Task 13 answer:** `wp2_758d54eed8a9`

### 4.14 Identify the attacker's username and hostname — Task 14

An SSH public key in `authorized_keys` normally contains three main fields: key type, key material and an optional comment. The comment often identifies the originating user and host.

Extract the comment field:

```bash
awk '{print $3}' "$ROOT/root/.ssh/authorized_keys"
```

The key comment identifies the source as `root@kali`.

**Task 14 answer:** `root, kali`

## 5. Complete answer key

| Task | Question summary | Accepted answer |
|---:|---|---|
| 1 | First server enumeration | `2026-07-31 09:09:22` |
| 2 | Credential-stuffing attempts | `45` |
| 3 | Chained vulnerabilities | `CVE-2026-60137, CVE-2026-63030` |
| 4 | Vulnerability exploitation time | `2026-07-31 09:15:14` |
| 5 | Spoofed timestamp | `2020-01-01 00:00:00` |
| 6 | First OS-level RCE | `2026-07-31 09:16:08` |
| 7 | Primary webshell path | `/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php` |
| 8 | Successful privileged SSH login | `2026-07-31 09:23:10` |
| 9 | Persistence file | `/root/.ssh/authorized_keys` |
| 10 | File containing DB credentials | `/var/www/html/wordpress/wp-config.php` |
| 11 | Database dump command | `mysqldump -u root -p --all-databases > config.sql` |
| 12 | Database dump creation time | `2026-07-31 09:27:23` |
| 13 | Main attacker-created WordPress admin | `wp2_758d54eed8a9` |
| 14 | Attacker username and hostname | `root, kali` |

## 6. Reconstructed incident timeline

| Date and time | Activity |
|---|---|
| 2026-07-31 09:09:22 | Initial server/WordPress enumeration begins. |
| During the initial web activity | 45 credential-stuffing attempts are recorded. |
| 2026-07-31 09:15:14 | WP2Shell vulnerability chain is exploited. |
| During exploitation | SQL-injection output includes the spoofed value `2020-01-01 00:00:00`. |
| 2026-07-31 09:16:08 | First confirmed OS-level command execution through the webshell. |
| 2026-07-31 09:23:10 | Attacker successfully authenticates to the host using a privileged account. |
| 2026-07-31 09:27:23 | `/root/config.sql` creation timestamp, accepted as the database-dump time by HTB. |

The timestamps represent the evidence timeline as used to answer the Sherlock tasks. The spoofed WordPress date is deliberately not included as a real incident event.

## 7. Impact assessment

The evidence supports the following impact:

- **Unauthenticated application compromise:** The WordPress vulnerability chain gave the attacker a route to administrative control.
- **Server-side code execution:** The attacker deployed and used a PHP webshell from the WordPress plugin directory.
- **Privileged host access:** Credential reuse allowed a later privileged SSH login.
- **Persistence:** An attacker-controlled SSH public key was written to root's `authorized_keys` file.
- **Credential exposure:** The WordPress configuration file exposed database connection credentials.
- **Potential data exposure:** The attacker ran `mysqldump` with `--all-databases`, creating a dump at `/root/config.sql`.

The database dump command and file metadata establish collection activity. They do not, by themselves, prove that the dump was successfully transferred off the host; that conclusion would require corroborating network, shell or transfer evidence.

## 8. Defensive recommendations

1. **Patch WordPress core immediately.** The WP2Shell chain relies on WordPress core flaws. Apply the vendor-fixed releases appropriate to the installed branch and verify that updates completed successfully.
2. **Review WordPress REST API telemetry.** Investigate unusual requests to `/wp-json/batch/v1`, malformed nested batch operations, unexpected `author_exclude` parameters and SQL-related payloads. A request to the batch endpoint alone is not proof of compromise; correlate it with subsequent account and filesystem changes.
3. **Audit administrator accounts and plugins.** Remove unapproved administrator accounts, unfamiliar plugins and unexpected PHP files. Compare changes with approved deployment records.
4. **Remove webshells and verify application integrity.** Rebuild from trusted WordPress core, plugin and theme sources where compromise is confirmed. Do not rely only on deleting the obvious PHP file.
5. **Rotate credentials.** Change WordPress, operating-system and database credentials. Never reuse passwords across a CMS account and a privileged Linux account.
6. **Harden SSH.** Remove unauthorized keys from `authorized_keys`, restrict root SSH access, prefer individually attributable keys and enforce appropriate authentication controls.
7. **Protect database configuration.** Restrict access to `wp-config.php`, use a least-privileged database account for WordPress and rotate any exposed secrets.
8. **Investigate possible data theft.** Preserve the dump and relevant logs, then review outbound connections, shell history, process/accounting records and other transfer artifacts to determine whether the collected database data left the server.
9. **Improve centralized logging and file integrity monitoring.** Retain rotated web/authentication logs off-host and alert on unexpected administrator creation, plugin installation, changes to SSH authorized keys and database dump activity.

## 9. Key takeaways

ShellForSell is a useful DFIR exercise because it requires correlating multiple independent sources rather than relying on one alert. Apache logs establish reconnaissance and web activity; WordPress debug output helps explain the SQL injection; authentication logs reveal the privileged SSH session; shell history exposes post-compromise commands; and filesystem metadata helps establish when the database dump was created.

The most important analytical lesson is to distinguish **event time**, **application-supplied time**, and **filesystem timestamps**. The value `2020-01-01 00:00:00` was deliberately spoofed inside application data. Likewise, the dump's creation and modification times are not interchangeable—the accepted Task 12 answer is `2026-07-31 09:27:23`.

## 10. References

- [Hack The Box — How to Play Sherlocks](https://help.hackthebox.com/en/articles/8570249-how-to-play-sherlocks)
- [TryHackMe — WP2Shell: How a WordPress API Bug Becomes a Shell](https://tryhackme.com/resources/blog/wp2shell-cve-2026-63030)
- [TryHackMe — WP2Shell: CVE-2026-63030 room](https://tryhackme.com/room/wordpresscve202663030)
- [NIST NVD — CVE-2026-60137](https://nvd.nist.gov/vuln/detail/CVE-2026-60137)
- [NHS England — Critical vulnerability chain in WordPress core under exploitation](https://digital.nhs.uk/cyber-alerts/2026/cc-4815/cc-4815)
- [Akamai — Mitigating the WordPress unauthenticated RCE chain](https://www.akamai.com/blog/security-research/2026/jul/wordpress-unauthenticated-rce-cve-2026-63030-cve-2026-60137)
- [Community investigation reference — ShellForSell walkthrough by spkide](https://medium.com/@spkide/shellforsell-1a3e6ff2aa9c)

---

**Author:** Arpit Kumar  
**Platform:** Hack The Box  
**Sherlock:** ShellForSell  
**Status:** Solved — 14/14 tasks accepted
