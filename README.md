# Network Forensics Final Report: PCAP Analysis

Forensic analysis of two packet captures, written up as court-style evidence:

- **Case 001, "The Stolen Szechuan Sauce":** an RDP brute force against an internet-exposed domain controller, followed by a Metasploit payload, lateral movement and a persistent command-and-control (C2) channel.
- **Case 002, Agent Tesla credential theft:** an info-stealer downloads a payload disguised as a PNG, looks up the victim's public IP and emails saved logins out over unencrypted SMTP, all within 31 seconds.

All packet analysis was done in **Wireshark 4.6.9** only (no command-line packet tools).

| | |
|---|---|
| **Course** | Network Forensics, BINUS International University |
| **Authors** | Michael Arianno C & Harris Ekaputra Suryadi ([@MichaelFirstAC](https://github.com/MichaelFirstAC)) ([@HES2209](https://github.com/HES2209)) |
| **Michael's course blog** | [Network Forensics Course in Binus International](https://networkforensicscoursebinusmichael.blogspot.com/) |
| **Harris's course blog** | [???](???) |
| **Evidence** | `case001.pcap` from [DFIR Madness, Case 001](https://dfirmadness.com/the-stolen-szechuan-sauce/) · `2023-01-Unit42-Wireshark-quiz.pcap` from [Unit 42 Wireshark quizzes](https://github.com/pan-unit42/Wireshark-quizzes) |
| **Verdicts** | Case 001: high-risk breach, domain controller and workstation compromised · Case 002: confirmed credential theft by an Agent Tesla variant |

---

## Repository contents

| File | Contents |
|---|---|
| [`README.md`](README.md) | This overview |
| [`PCAP Analysis Final Project Report - Michael & Harris L6AC.pdf`](<PCAP Analysis Final Project Report - Michael & Harris L6AC.pdf>) | Full report for both cases, with methods, frame references and Wireshark screenshot exhibits |
| [`Network Forensics Project Presentation - Michael & Harris.pptx`](<Network Forensics Project Presentation - Michael & Harris.pptx>) | Final presentation slides (18 slides, with speaker notes) |

> The capture files themselves are **not** stored here. Case 001 is 197.6 MB, above GitHub's 100 MB file limit, and Case 002 contains live malware traffic. Download both from the sources below and verify their hashes before use.

## Methodology

Both captures were examined with the **OSCAR** process:

| Step | What we did |
|---|---|
| **Obtain** | Downloaded each capture, verified its hash, worked only on a copy |
| **Strategize** | Capture File Properties, Protocol Hierarchy, Conversations, Endpoints |
| **Collect** | Display filters, Follow TCP Stream, Export Objects, Show Packet Bytes |
| **Analyze** | Pivoted on suspicious hosts and built one UTC timeline per case |
| **Report** | Every finding cites frame numbers, a display filter and a screenshot exhibit |

All times are UTC (**View → Time Display Format → UTC Date and Time of Day**, Ctrl+Alt+7).

---

## Case 001: The Stolen Szechuan Sauce

**Scenario:** a DFIR Madness challenge. A company owner is told by the FBI that his secret Szechuan sauce recipe is for sale on the dark web. The investigator must work out how the attacker got in and what they did.

### Evidence

| Field | Value |
|---|---|
| Source | `https://dfirmadness.com/case001/case001-pcap.zip` |
| MD5 (zip, matches publisher) | `422046b753cf8a4df49d2c4ce892db16` |
| SHA-256 (`case001.pcap`) | `09abf49efea1852e047987d92907704d47f36d75f6c8056e2cafa6cc027791cb` |
| Capture window (UTC) | 2020-09-18 21:58:07 → 2020-09-19 05:38:57 (7 h 40 min) |
| Packets | 411,797 |

### What happened

| Time (UTC, 19 Sep 2020) | Event | Frame |
|---|---|---|
| 02:19:26 | Attacker `194.61.24.102` scans the DC's RDP port with Nmap | 84361 |
| 02:19 – 02:21 | RDP brute force: 29,309 SYNs (~14,100 connections) against the `Administrator` account | |
| 02:23:41 | Attacker browses from the DC's own browser: interactive session confirmed | 236787 |
| 02:24:06 | DC downloads `coreupdater.exe` (Metasploit stager) over HTTP | 238574 |
| 02:25:18 | DC opens C2 channel to `203.78.103.109:443` | 242207 |
| 02:35:55 | Lateral movement: RDP from DC to `DESKTOP-SDN1RPT` | 265205 |
| 02:39:58 | Desktop downloads the same payload, then joins the C2 at 02:40:49 | 339465 |
| 05:38:51 | Last C2 packet: channel still open when the capture ends | 411794 |

The DC's own clock runs one hour fast (SMB2 and NTP agree), so all times use the capture clock.

### Hosts

| IP | Host | Role |
|---|---|---|
| `10.42.85.10` | CITADEL-DC01 | Domain controller (`C137.local`), Windows Server 2012 R2 |
| `10.42.85.115` | DESKTOP-SDN1RPT | Workstation, Windows 10 (build 19041) |
| `194.61.24.102` | — | Attacker: scanning, brute force, malware hosting |
| `203.78.103.109` | — | Meterpreter C2 server |

### Key findings

1. **RDP brute force** against an internet-exposed domain controller. *(T1110.001, T1133)*
2. **Malicious binary download** of `coreupdater.exe` (7,168 bytes) over plain HTTP. *(T1105)*
3. **Meterpreter C2 on port 443 without TLS**: a 4-byte stage-size header followed by the Meterpreter stage (misparsed by Wireshark as "SSLv2"). The C2 address was also recovered from inside the payload by XOR-decoding its shellcode. *(T1095, T1571, T1041)*
4. **Lateral movement over RDP** from the DC to the workstation using the domain Administrator account, confirmed by Kerberos AS-REQ (frame 266013). *(T1021.001, T1078.002)*

---

## Case 002: Agent Tesla credential theft

**Scenario:** the Palo Alto Networks Unit 42 Wireshark quiz for January 2023, based on Agent Tesla-style activity from a possible OriginLogger infection found on 5 January 2023. The task is to identify the victim and the type of data stolen. Unit 42 populated the host with **fake** login data before running the malware, so no real accounts were exposed.

### Evidence

| Field | Value |
|---|---|
| Source | `2023-01-Unit42-Wireshark-quiz.pcap.zip` from [pan-unit42/Wireshark-quizzes](https://github.com/pan-unit42/Wireshark-quizzes) (zip password: `infected`) |
| SHA-256 (`.pcap`) | `204e689582e37a0a4164687dacbbc3fd0765e627b2a1bee0f7df744cc19f639d` |
| Capture window (UTC) | 2023-01-05 22:51:00 → 22:56:02 (5 min) |
| Packets | 1,049 |

### What happened

| Time (UTC, 5 Jan 2023) | Event | Frame |
|---|---|---|
| 22:51:00 | DNS query for `savory.com.bd` | 3 |
| 22:51:00 | `GET /sav/Ztvfo.png` with no User-Agent | 8 |
| 22:51:01 | Server returns 664,576 bytes labelled `image/png`; body is not a PNG | 616 |
| 22:51:26 | TLS Client Hello to `api.ipify.org` (public IP lookup) | 626 |
| 22:51:30 | SMTP login to `mail.transgear.in:587` without STARTTLS | 650 |
| 22:51:31 | Email with 8 stolen logins sent to the attacker | 673 |
| 22:53:09 | SMTP session closed | 686 |

### Victim

| Attribute | Value | Source |
|---|---|---|
| IP / MAC | `192.168.1.27` · `bc:ea:fa:22:74:fb` (HP) | Frame 8 |
| Host / user | `DESKTOP-WIN11PC` · `windows11user` | SMTP EHLO (frame 647), email body |
| Public IP | `173.66.46.112` | SMTP greeting (frame 649) |
| System | Windows 11 Pro · Intel Core i5-13600K · 32 GB RAM | Email body (frame 673) |

### Key findings

1. **Payload disguised as an image**: `Ztvfo.png` is requested without a User-Agent and served as `image/png`, but its body starts `1e 3c f8 64` instead of the PNG signature `89 50 4e 47`. *(T1105, T1027)*
2. **Public IP discovery** via `api.ipify.org`, visible in the TLS SNI field. *(T1016)*
3. **Credential exfiltration over unencrypted SMTP**: the server offered STARTTLS but the client never used it. The Base64 login decodes to `marketing@transgear.in`, and the message body lists 8 saved Thunderbird and Edge logins sent to `zaritkt@arhitektondizajn.com`. *(T1555, T1071.003, T1048.003)*

---

## Indicators of compromise (defanged)

| Case | Type | Indicator |
|---|---|---|
| 001 | IP | `194.61.24[.]102` |
| 001 | IP:Port | `203.78.103[.]109:443` |
| 001 | URL | `hxxp://194.61.24[.]102/coreupdater.exe` |
| 001 | MD5 | `eed41b4500e473f97c50c7385ef5e374` |
| 001 | SHA-256 | `10f3b92002bb98467334161cf85d0b1730851f9256f83c27db125e9a0c1cfda6` |
| 002 | Domain / IP | `savory[.]com[.]bd` · `45.56.99[.]101` |
| 002 | URL | `hxxp://savory[.]com[.]bd/sav/Ztvfo.png` |
| 002 | MD5 | `b559c03278a6148404bcf3cd89656848` |
| 002 | SHA-256 | `90d977ca0a3331d78005912d2b191d26e33fa2c6ef17602d6173164ba83fd85e` |
| 002 | Domain / IP:Port | `mail[.]transgear[.]in` · `204.11.58[.]28:587` |
| 002 | Email | `marketing@transgear[.]in` (sender) · `zaritkt@arhitektondizajn[.]com` (recipient) |

> ⚠️ No malware samples are included in this repository. Do not run anything carved from either capture outside an isolated analysis environment.

## Reproducing the analysis

1. Download the evidence and verify its hash.
2. Open the capture in Wireshark and set the time display to UTC (Ctrl+Alt+7).
3. Follow the **Method** steps under each finding in the report. Every finding lists its frame numbers and display filter. Jump to a frame with **Go → Go to Packet** (Ctrl+G).

**Case 001 filters**

```
rdp.rt_cookie
http.request.uri contains "coreupdater"
ip.addr==203.78.103.109
ip.src==10.42.85.10 && ip.dst==10.42.85.115 && tcp.dstport==3389
kerberos.CNameString == "Administrator"
```

**Case 002 filters**

```
dns.qry.name=="savory.com.bd" || http
tls.handshake.extensions_server_name=="api.ipify.org"
smtp
tcp.stream eq 2
```

For the SMTP login, select the `Username` or `Password` field in frame 650 or 653, then right-click → **Show Packet Bytes** → **Decode as: Base64**.

## Recommendations (summary)

| Action | Case |
|---|---|
| Remove RDP from the internet; require VPN + MFA and account lockout | 001 |
| Reimage affected hosts and reset every exposed credential | Both |
| Block the indicators above | Both |
| Deny SMTP (25/465/587) and unapproved 443 traffic from user endpoints | Both |
| Alert on RDP connection floods, HTTP without a User-Agent, executables served as images and cleartext SMTP authentication | Both |

## Scope and limitations

- Network evidence only. Questions that need Case 001's disk or memory images are out of scope.
- RDP and Meterpreter traffic are encrypted: the capture shows *that* sessions happened and how much data moved, not which files were accessed.
- In Case 002, how the downloaded payload is decoded and executed happens inside the host and cannot be seen in the capture.

## Credits

- Case 001 evidence: James Smith, [DFIR Madness](https://dfirmadness.com/).
- Case 002 evidence: [Palo Alto Networks Unit 42](https://unit42.paloaltonetworks.com/january-wireshark-quiz/).
- Analysis tool: [Wireshark](https://www.wireshark.org/).
