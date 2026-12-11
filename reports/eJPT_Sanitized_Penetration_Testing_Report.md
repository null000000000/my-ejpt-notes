# ENTERPRISE NETWORK PENETRATION TESTING REPORT (SANITIZED PORTFOLIO EDITION)

**Engagement Type:** Multi-Host Black-Box Network & Web Application Penetration Test (eJPT Practical Assessment)  
**Assessment Scope:** Dual-Segmented Corporate Network (`[EXTERNAL_SUBNET]/24` + Internal Pivot Segment `[INTERNAL_SUBNET]/24`)  
**Assessor:** Ahmed Mahdy  
**Sanitization Notice:** *To comply with certification NDA policies and responsible disclosure standards, all target IP addresses, hostnames, plaintext credentials, password hashes, and assessment flags have been strictly redacted (`[REDACTED]`). This report preserves the full technical methodology, root-cause findings, pivoting architecture, and remediation roadmap.*

---

## 1. Executive Summary

A comprehensive, multi-host black-box penetration test was conducted across a segmented Windows and Linux enterprise network comprising **six external-segment hosts** and **three internal-segment hosts** accessible only via dual-homed lateral pivoting.

### Engagement Outcome & Key Metrics

| Metric | Result |
|---|---|
| **External Hosts Assessed** | `6` (`TARGET-WIN-01`, `TARGET-WIN-02`, `TARGET-LNX-01`, `TARGET-PIVOT-01`, `TARGET-WIN-04`, `TARGET-LNX-02`) |
| **Internal Pivoted Hosts Discovered** | `3` (`INTERNAL-LNX-01`, `INTERNAL-LNX-02`, `INTERNAL-WIN-01`) + Internal Gateway & DNS |
| **Critical / High Findings** | **`6` Critical · `4` High · `3` Medium** |
| **Privilege Levels Achieved** | `NT AUTHORITY\SYSTEM` (`TARGET-WIN-01`) · `Administrator` (`TARGET-PIVOT-01`) · `uid=0(root)` (`TARGET-LNX-01`) · Web Shell RCE (`TARGET-WIN-02`) |
| **Network Pivoting** | Full Layer-4 SOCKS4a tunneling & routing established across `[INTERNAL_SUBNET]/24` via dual-NIC Windows pivot host |

### Overall Risk Posture: **CRITICAL**
Chained misconfigurations—specifically **passwordless database administration**, **anonymous FTP exposing an active web shell**, **weak service credentials**, **excessive `sudo` privileges (`NOPASSWD`)**, and **unsegmented dual-NIC routing**—enabled complete compromise of multiple core servers and direct discovery of an otherwise unreachable internal subnet.

---

## 2. Network Topology & Pivoting Architecture (Sanitized)

```mermaid
flowchart TD
    Attacker["Assessor Host ([EXTERNAL_SUBNET].x)"] --> ExtNet["External Segment ([EXTERNAL_SUBNET]/24)"]
    ExtNet --> W1["TARGET-WIN-01 (Win Server 2012 R2)\nApache/PHP/WordPress + MariaDB + RDP\n[COMPROMISED: SYSTEM]"]
    ExtNet --> W2["TARGET-WIN-02 (Win Server 2012 R2)\nIIS 8.5 + Anon FTP + Exposed Web Shell\n[COMPROMISED: RCE]"]
    ExtNet --> L1["TARGET-LNX-01 (Ubuntu 20.04)\nSSH + Drupal 7.57 + SMB + MariaDB\n[COMPROMISED: ROOT]"]
    ExtNet --> P1["TARGET-PIVOT-01 (Win Server 2019 Dual-NIC)\nIIS 10 + SMB + WinRM + RDP\n[COMPROMISED: ADMINISTRATOR]"]
    ExtNet --> W4["TARGET-WIN-04 (Win Server 2016)\nRDP (NLA) + WinRM [Hardened Creds]"]
    ExtNet --> L2["TARGET-LNX-02 (Ubuntu 20.04)\nSSH Only [Minimal Surface]"]

    P1 -->|SOCKS4a Pivot / AutoRoute| IntNet["Internal Segment ([INTERNAL_SUBNET]/24)"]
    IntNet --> I1["INTERNAL-LNX-01\nApache 2.4.41 + SSH (Password Auth) + xrdp"]
    IntNet --> I2["INTERNAL-LNX-02\nSSH Only (Key Auth + fail2ban Active)"]
    IntNet --> I3["INTERNAL-WIN-01\nRDP (NLA Enabled) + Stateful Firewall (DROP)"]
```

---

## 3. Master Vulnerability Findings Summary

| ID | Host | Finding | Severity (CVSS 4.0) | CWE / CVE | MITRE ATT&CK |
|---|---|---|---|---|---|
| **F-01** | `TARGET-WIN-01` | Unauthenticated MariaDB `root` Access Leading to WordPress Takeover & `SYSTEM` RCE | **CRITICAL (9.8)** | `CWE-287` / `CWE-434` | `T1190`, `T1505.003` |
| **F-02** | `TARGET-WIN-02` | Anonymous FTP Exposing Active ASP.NET Web Shell (`cmdasp.aspx`) | **CRITICAL (9.8)** | `CWE-284` / `CWE-94` | `T1078`, `T1505.003` |
| **F-03** | `TARGET-LNX-01` | Weak SSH Credentials + `NOPASSWD` `sudo` Misconfiguration (`/usr/bin/find`) → `root` | **CRITICAL (9.6)** | `CWE-521` / `CWE-269` | `T1110`, `T1548.003` |
| **F-04** | `TARGET-PIVOT-01` | Exposed Operational Note (`TODO.txt`) + Weak Administrator SMB/WinRM Password → Dual-NIC Pivot | **CRITICAL (9.4)** | `CWE-200` / `CWE-521` | `T1021.006`, `T1090` |
| **F-05** | `TARGET-LNX-01` | Unpatched Drupal `7.57` Core RCE (`Drupalgeddon2`) | **CRITICAL (9.8)** | `CVE-2018-7600` | `T1190` |
| **F-06** | `TARGET-LNX-01` | Unpatched OpenSMTPD `2.0.0` Command Injection | **CRITICAL (9.8)** | `CVE-2020-7247` | `T1190` |
| **F-07** | `TARGET-WIN-01` | Exposed `phpinfo()` Endpoint Disclosing OS, Paths & Loaded Modules (`Xdebug`, `COM`) | **HIGH (7.5)** | `CWE-200` | `T1592` |
| **F-08** | `TARGET-LNX-01` | Plaintext Database Credentials in `settings.php` & Weak Local Account Password | **HIGH (7.8)** | `CWE-256` / `CWE-521` | `T1552.001` |
| **F-09** | `TARGET-WIN-02` | IIS WebDAV Dangerous HTTP Methods Enabled (`PUT`, `DELETE`, `MOVE`, `COPY`, `TRACE`) | **HIGH (7.2)** | `CWE-650` | `T1190` |
| **F-10** | `TARGET-WIN-01` / `LNX-01` | Legacy SMBv1 Enabled, SMB Signing Disabled, & Anonymous Guest Share Access | **MEDIUM (6.5)** | `CWE-311` / `CWE-284` | `T1021.002` |
| **F-11** | `TARGET-WIN-01` / `WIN-02` | Sensitive Paths Disclosed via `robots.txt` / Directory Listing Enabled | **MEDIUM (5.3)** | `CWE-200` / `CWE-548` | `T1595` |

---

## 4. Detailed Host-by-Host Technical Breakdown

### 4.1 `TARGET-WIN-01` — Windows Server 2012 R2 (WAMP / WordPress / MariaDB / RDP)
- **Attack Surface:** `80/TCP` (Apache 2.4.51 / PHP 7.4.26 / WordPress 5.9.3), `139/445/TCP` (SMB — patched against `MS17-010`, SMBv1 enabled, signing disabled), `3307/TCP` (MariaDB), `3389/TCP` (RDP with NLA), `5985/TCP` (WinRM).
- **Attack Chain:**
  1. Web enumeration discovered `/wordpress`, `/phpmyadmin`, and an exposed `phpinfo()` diagnostic page leaking `C:\wamp64\www`, `expose_php=On`, `display_errors=On`, and `Xdebug 3.1.1`.
  2. MariaDB permitted passwordless `root` authentication, exposing the `wordpress.wp_users` table (`PHPass` hash `[REDACTED_HASH]`).
  3. Offline password audit recovered the weak WordPress Administrator password (`[REDACTED_CREDENTIAL]`), which was not reused on Windows WinRM/SMB.
  4. Authenticated WordPress Administrator access enabled arbitrary PHP execution under **`NT AUTHORITY\SYSTEM`** context, leading to local user enumeration (`[REDACTED_USER]`) and subsequent RDP foothold.
- **Root-Cause Remediation:**
  - Set a strong password on MariaDB `root`, restrict database binding to `127.0.0.1`, and remove external `/phpmyadmin` and `phpinfo()` exposure.
  - Run Apache/WAMP under a dedicated low-privilege service account (never `NT AUTHORITY\SYSTEM`).
  - Upgrade WordPress core & outdated plugins (`Spintech`, `Burger Companion`, `WP File Manager`) and enforce strong password policies.

---

### 4.2 `TARGET-WIN-02` — Windows Server 2012 R2 (IIS 8.5 / ASP.NET / Anonymous FTP)
- **Attack Surface:** `21/TCP` (Microsoft FTP Service — anonymous access enabled), `80/TCP` (IIS 8.5 / ASP.NET 4.0 with WebDAV `PUT/DELETE/MOVE/TRACE` enabled; `PUT` gated by `401 Unauthorized`).
- **Attack Chain:**
  1. Directory/extension enumeration uncovered `/robots.txt.txt`, which explicitly disclosed `Disallow: /cmdasp.aspx`.
  2. Anonymous FTP login (`230 User logged in`) exposed the web root, confirming `cmdasp.aspx` was an active ASP.NET command-execution shell invoking `cmd.exe /c` on unsanitized user input.
  3. Direct browser access to `/cmdasp.aspx` yielded immediate remote command execution and local account enumeration (`[REDACTED_USER]`).
- **Root-Cause Remediation:**
  - Immediately remove `cmdasp.aspx` and audit the entire web root for unauthorized artifacts.
  - Disable Anonymous FTP (`anonymous_enable=NO`) and migrate file transfers to SFTP/FTPS.
  - Disable WebDAV and unnecessary HTTP verbs (`PUT`, `DELETE`, `TRACE`, `MOVE`, `COPY`) in IIS Request Filtering.

---

### 4.3 `TARGET-LNX-01` — Ubuntu 20.04.3 LTS (SSH / Drupal 7.57 / SMB / OpenSMTPD / MariaDB)
- **Attack Surface:** `21/TCP` (vsftpd), `22/TCP` (OpenSSH 8.2p1 — password auth enabled), `25/TCP` (OpenSMTPD 2.0.0 in Docker — `CVE-2020-7247`), `80/TCP` (Apache 2.4.41 — Drupal `7.57` vulnerable to `CVE-2018-7600`), `445/TCP` (Samba 4.13.17 — anonymous guest read on `shared`, weak 5-char password policy), `3306/TCP` (MariaDB 10.3.34 — remote login denied).
- **Attack Chain:**
  1. SMB enumeration (`enum4linux`) disclosed local usernames (`[REDACTED_USERS]`) and confirmed a weak password policy (min length `5`, complexity disabled).
  2. Credential testing against SSH (`22/TCP`) succeeded with a weak dictionary password (`[REDACTED_CREDENTIAL]`), yielding a shell and user-level proof (`[REDACTED_FLAG]`).
  3. Local privilege enumeration (`sudo -l`) revealed `(root) NOPASSWD: /usr/bin/find`, enabling immediate privilege escalation to **`uid=0(root)`** and access to `/root/flag.txt` (`[REDACTED_FLAG]`).
  4. Post-exploitation inspection of Drupal `settings.php` recovered plaintext database credentials (`[REDACTED_CREDENTIAL]`) and enumerated `5` Drupal user accounts; `/etc/shadow` audit also revealed a second weak local password cracked in `< 1s`.
- **Root-Cause Remediation:**
  - Remove `NOPASSWD: /usr/bin/find` from `/etc/sudoers` immediately (enforce least privilege).
  - Disable SSH password authentication (`PasswordAuthentication no`), enforce SSH key-based auth + `fail2ban`, and enforce a minimum 14-character password complexity policy.
  - Patch Drupal (`7.57` → supported release) and OpenSMTPD (`CVE-2020-7247`), disable Samba guest access, and bind MariaDB strictly to `localhost`.

---

### 4.4 `TARGET-PIVOT-01` — Windows Server 2019 Datacenter (Dual-NIC Pivot Host)
- **Attack Surface:** External NIC `[EXTERNAL_SUBNET].x` (`80/TCP` IIS 10.0, `139/445/TCP` SMB, `3389/TCP` RDP, `5985/TCP` WinRM) + Internal NIC `[INTERNAL_SUBNET].x` (gateway `[INTERNAL_SUBNET].1`, AWS internal DNS `[INTERNAL_SUBNET].2`).
- **Attack Chain:**
  1. Web fuzzing discovered `/TODO.txt`, an operational note signed by `Administrator` explicitly stating that management must occur via SMB or RDP.
  2. Credential auditing against SMB/WinRM succeeded with a weak Administrator password (`[REDACTED_CREDENTIAL]`), granting WinRM and RDP administrative shells (`[REDACTED_FLAG]`).
  3. Network interface enumeration (`ipconfig /all`, `arp -a`, PowerShell ping sweep) identified a secondary internal subnet (`[INTERNAL_SUBNET]/24`) containing 3 live internal hosts (`INTERNAL-LNX-01`, `INTERNAL-LNX-02`, `INTERNAL-WIN-01`).
  4. Upgraded the administrative shell to a managed pivot session, configured `autoroute` + a **SOCKS4a proxy (`127.0.0.1:1080`)**, resolved a `proxychains4.conf` strict-chain conflict (removing stale default port `9050`), and evaluated `portfwd` vs. SOCKS stability—selecting SOCKS4a for reliable internal enumeration.
- **Internal Segment Enumeration Findings (Via Pivot):**
  - **`INTERNAL-LNX-01`:** `22/TCP` (OpenSSH — password auth enabled), `80/TCP` (Apache 2.4.41 default page, `/server-status` `403`), `3389/TCP` (`xrdp` with NLA + High 128-bit encryption).
  - **`INTERNAL-LNX-02`:** `22/TCP` (SSH key-only authentication) — **positive defensive control observed:** active `fail2ban` / rate-limiting automatically dropped the pivot IP after rapid authentication attempts.
  - **`INTERNAL-WIN-01`:** `3389/TCP` (RDP with CredSSP/NLA enabled) — **positive defensive control observed:** stateful host firewall enforcing silent `DROP` on all non-authorized ports.
- **Root-Cause Remediation:**
  - Enforce strong, unique local Administrator passwords (e.g., Windows LAPS) and restrict WinRM (`5985/5986`) and RDP (`3389`) strictly to a dedicated jump-host / management VLAN.
  - Remove operational notes (`TODO.txt`) from public IIS web roots.
  - Enforce strict east-west firewall segmentation between external-facing DMZ hosts and internal subnets to eliminate dual-homed pivot paths.

---

### 4.5 Hardened External Hosts Observed (Positive Security Controls)
- **`TARGET-WIN-04` (Windows Server 2016):** Exposed `3389/TCP` (RDP with NLA/CredSSP) and `5985/TCP` (WinRM). Verified **zero credential reuse** from `TARGET-PIVOT-01`; no unauthorized access achieved.
- **`TARGET-LNX-02` (Ubuntu 20.04):** Minimal attack surface (`22/TCP` OpenSSH 8.2p1 only; zero web, SMB, FTP, or database services exposed).

---

## 5. Prioritized Remediation Roadmap

| Priority | Action Item | Target Hosts | Risk Reduced |
|---|---|---|---|
| **P0 (Immediate — 24h)** | Remove `cmdasp.aspx` web shell; disable MariaDB passwordless `root`; revoke `NOPASSWD: /usr/bin/find` in `sudoers`; rotate all weak/compromised passwords. | `WIN-01`, `WIN-02`, `LNX-01`, `PIVOT-01` | Eliminates active RCE & `root`/`SYSTEM` takeover |
| **P1 (Urgent — 7 Days)** | Patch Drupal (`CVE-2018-7600`) & OpenSMTPD (`CVE-2020-7247`); disable Anonymous FTP & IIS WebDAV; remove `phpinfo()` & `TODO.txt`; move Apache off `SYSTEM`. | `WIN-01`, `WIN-02`, `LNX-01`, `PIVOT-01` | Closes critical web/service exploitation vectors |
| **P2 (Short-Term — 30 Days)** | Disable SSH password auth (enforce keys + `fail2ban` across all Linux hosts); disable SMBv1 & enforce SMB signing; implement Windows LAPS & strict DMZ-to-Internal firewall segmentation. | All External & Internal Hosts | Prevents credential stuffing, SMB relay, and lateral pivoting |
