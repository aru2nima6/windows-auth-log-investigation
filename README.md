# Windows Authentication Log Investigation

## Overview

This project investigates suspicious authentication activity using 
Windows Security Event Logs. I simulated a realistic failed-then-successful 
login scenario, analyzed the resulting events using Windows Event Viewer, 
and wrote a PowerShell script to automatically detect accounts with 
multiple failed logon attempts — a basic but genuinely useful detection 
technique used in real SOC environments.

## Table of Contents
1. [Environment](#environment)
2. [Methodology](#methodology)
3. [Investigation](#investigation)
4. [Detection Script](#detection-script)
5. [Key Takeaways](#key-takeaways)
6. [Recommendations](#recommendations)

---

## Environment

| Item | Details |
|---|---|
| Platform | Windows 10/11 (local machine) |
| Log Source | Windows Security Event Log |
| Tool | Windows Event Viewer, PowerShell |
| Event IDs Analyzed | 4625 (Failed Logon), 4624 (Successful Logon) |

---

## Methodology

Simulated a common real-world scenario: a user (or attacker) 
attempting to log in with incorrect credentials multiple times 
before either giving up or succeeding.

**Steps:**
1. Locked the Windows session
2. Entered an incorrect password 4 times
3. Entered the correct password on the 5th attempt, successfully logging in
4. Investigated the resulting events in Windows Event Viewer

---

## Investigation

### Failed Logon Events (Event ID 4625)

Filtered the Security log by Event ID 4625 to isolate the failed 
authentication attempts.

![Failed logons](screenshots/01_failed_logons_4625.png)

**Key field observed — Logon Type: 2 (Interactive)**

Logon Type is one of the most important fields in any authentication 
investigation. Type 2 indicates an interactive (console/local) logon — 
meaning this attempt happened directly at the machine, not over a 
network connection. This immediately distinguishes it from a remote 
attack attempt (which would typically show Logon Type 3 — Network, 
or Type 10 — RemoteInteractive/RDP).

![Event details showing Logon Type](screenshots/04_event_details_logon_type.png)

### Successful Logon Event (Event ID 4624)

Filtered for Event ID 4624 and located the successful logon that 
followed the failed attempts, confirming the timeline.

![Successful logon](screenshots/02_successful_logon_4624.png)

### Timeline Reconstruction

| Time | Event ID | Result | Logon Type |
|---|---|---|---|
| T+0s | 4625 | Failed | 2 (Interactive) |
| T+3s | 4625 | Failed | 2 (Interactive) |
| T+6s | 4625 | Failed | 2 (Interactive) |
| T+9s | 4625 | Failed | 2 (Interactive) |
| T+12s | 4624 | Success | 2 (Interactive) |

---

## Detection Script

Manually reviewing individual log entries does not scale — a real 
environment generates thousands of authentication events daily. 
I wrote a PowerShell script to automatically group failed logons 
by account and flag any account exceeding a defined threshold.

```powershell
$failedLogons = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 100
$grouped = $failedLogons | Group-Object -Property {$_.Properties[5].Value}
foreach ($group in $grouped) {
    if ($group.Count -ge 3) {
        Write-Host "ALERT: Account '$($group.Name)' had $($group.Count) failed logon attempts"
        $group.Group | Select-Object TimeCreated, Id | Format-Table
    }
}
```

Full script available in [`/scripts/detect_bruteforce.ps1`](scripts/detect_bruteforce.ps1)

### Script Output

![Detection script output](screenshots/03_detection_script_output.png)

The script successfully identified the account with 4 failed logon 
attempts, demonstrating the basic logic behind real brute-force 
detection rules used in SIEM platforms.

---

## Key Takeaways

**1. Logon Type is critical for triage**
Distinguishing interactive (local) logons from network or RDP logons 
is often the first and fastest way to assess whether a failed logon 
pattern represents a local user error or a remote attack attempt.

**2. Manual log review does not scale**
Reviewing authentication events one by one is impractical in any 
real environment. Grouping and threshold-based detection — even in 
a simple script — is the foundation of how SIEM brute-force 
detection rules work in production environments.

**3. Timing and volume both matter**
A single failed logon is normal human behavior. Multiple failed 
logons in a short window, especially from Logon Type 3 (network) 
rather than Type 2 (interactive), is a much stronger indicator of 
an actual attack attempt.

**4. This technique generalizes beyond PowerShell**
The same grouping logic demonstrated here — count failed events per 
account within a time window — is exactly how SIEM platforms like 
Splunk implement brute-force detection rules at scale, just applied 
across entire organizations instead of a single machine.

---

## Recommendations

- Enforce an account lockout policy after a defined number of failed 
  attempts (e.g., 5) to prevent sustained brute-force attempts
- Monitor Event ID 4625 volume per account as a SIEM alerting condition
- Pay particular attention to Logon Type 3 (network) and Type 10 
  (RDP) failed attempts, which are more likely to represent genuine 
  external attack attempts than Type 2 (interactive) failures
- Correlate failed logon source information with network logs where 
  available to identify external vs internal origin

---

*This investigation was conducted entirely on a local Windows 
machine using simulated authentication activity. No real attack 
or unauthorized access occurred.*
