# Network Forensics Final Report: Case 001, "The Stolen Szechuan Sauce"

PCAP analysis of a real-world-style intrusion: an RDP brute force against an internet-exposed domain controller, followed by a Metasploit payload, lateral movement and a persistent command-and-control (C2) channel. All packet analysis was done in **Wireshark**.

| | |
|---|---|
| **Course** | Network Forensics, BINUS International University |
| **Author** | Michael Arianno C & Harris Ekaputra Suryadi ([@MichaelFirstAC](https://github.com/MichaelFirstAC)) ([@HES2209](https://github.com/HES2209)) |
| **Michael's Course blog** | [Network Forensics Course in Binus International](https://networkforensicscoursebinusmichael.blogspot.com/) |
| **Harris's Course blog** | [???](???) |
| **Evidence** | `case001.pcap` from [DFIR Madness, Case 001](https://dfirmadness.com/the-stolen-szechuan-sauce/) |
| **Verdict** | High-risk security breach: domain controller and workstation compromised |

---

## Repository contents

```
.
├── README.md                  ← you are here
├── report/                    ← final report (PDF / DOCX)
├── presentation/              ← final presentation slides
└── evidence/
    └── screenshots/           ← Wireshark screenshots used as exhibits (F1-A … F4-B)
```

> The capture file itself is **not** stored here (197.6 MB, above GitHub's 100 MB file limit). Download it from the source below and verify its hash before use.

## Evidence

| Field | Value |
|---|---|
| Source | `https://dfirmadness.com/case001/case001-pcap.zip` |
| MD5 (zip, matches publisher) | `422046b753cf8a4df49d2c4ce892db16` |
| SHA-256 (`case001.pcap`) | `09abf49efea1852e047987d92907704d47f36d75f6c8056e2cafa6cc027791cb` |
| Capture window (UTC) | 2020-09-18 21:58:07 → 2020-09-19 05:38:57 (7 h 40 min) |
| Packets | 411,797 |

## What happened (summary)

| Time (UTC, 19 Sep 2020) | Event |
|---|---|
| 02:19:26 | Attacker `194.61.24.102` scans the DC's RDP port with Nmap |
| 02:19 – 02:21 | RDP brute force: ~14,100 connections against the `Administrator` account |
| 02:23:41 | Attacker browses from the DC's own browser — interactive session confirmed |
| 02:24:06 | DC downloads `coreupdater.exe` (Metasploit stager) over HTTP |
| 02:25:18 | DC opens C2 channel to `203.78.103.109:443` |
| 02:35:55 | Lateral movement: RDP from DC to `DESKTOP-SDN1RPT` |
| 02:39:58 | Desktop downloads the same payload, then joins the C2 at 02:40:49 |
| 05:38:51 | Last C2 packet — channel still open when the capture ends |

### Hosts

| IP | Host | Role |
|---|---|---|
| `10.42.85.10` | CITADEL-DC01 | Domain controller (`C137.local`), Windows Server 2012 R2 |
| `10.42.85.115` | DESKTOP-SDN1RPT | Workstation, Windows 10 (build 19041) |
| `194.61.24.102` | — | Attacker: scanning, brute force, malware hosting |
| `203.78.103.109` | — | Meterpreter C2 server |

## Key findings

1. **RDP brute force** against an internet-exposed domain controller. *(T1110.001, T1133)*
2. **Malicious binary download** of `coreupdater.exe` over plain HTTP. *(T1105)*
3. **Meterpreter C2 on port 443 without TLS**: the C2 address was also recovered from inside the payload by XOR-decoding its shellcode. *(T1095, T1571, T1041)*
4. **Lateral movement over RDP** from the DC to the workstation using the domain Administrator account. *(T1021.001, T1078.002)*

## Indicators of compromise (defanged)

| Type | Indicator |
|---|---|
| IP | `194.61.24[.]102` |
| IP:Port | `203.78.103[.]109:443` |
| URL | `hxxp://194.61.24[.]102/coreupdater.exe` |
| MD5 | `eed41b4500e473f97c50c7385ef5e374` |
| SHA-256 | `10f3b92002bb98467334161cf85d0b1730851f9256f83c27db125e9a0c1cfda6` |

> ⚠️ The malware sample is **not** included in this repository. Do not run anything carved from the capture outside an isolated analysis environment.

## Reproducing the analysis

1. Download the evidence and verify its hash.
2. Open `case001.pcap` in Wireshark.
3. Set **View → Time Display Format → UTC Date and Time of Day** (Ctrl+Alt+7).
4. Follow the **Method** steps under each question in the report. Every finding lists its frame numbers and display filter, for example:

```
rdp.rt_cookie
http.request.uri contains "coreupdater"
ip.addr==203.78.103.109
ip.src==10.42.85.10 && ip.dst==10.42.85.115 && tcp.dstport==3389
kerberos.CNameString
```

## Scope and limitations

- Network evidence only. Questions that need the case's disk or memory images are out of scope.
- RDP and Meterpreter traffic are encrypted: the capture shows *that* sessions happened and how much data moved, not which files were accessed.

## Credits

- Case and evidence: James Smith, [DFIR Madness](https://dfirmadness.com/).
- Analysis tool: [Wireshark](https://www.wireshark.org/).
