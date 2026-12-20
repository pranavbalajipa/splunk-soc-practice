# Splunk SPL practice — SOC L1 scenarios

Basic SPL searches I have practised for common SOC triage scenarios. These are written for Windows Security/System event logs and PowerShell logs.

**Notes**

- Sourcetype and field names depend on the Splunk add-on and how the data is ingested. Check them with `| fieldsummary` or your Search reference before reusing a query.
- No real hostnames, usernames or IPs are included here.

## Queries

### 1. Failed logons by account and source IP

```spl
index=main sourcetype=WinEventLog:Security EventCode=4625
| stats count AS failed_logins BY Account_Name, Source_Network_Address
| sort - failed_logins
```

What it shows: which accounts are failing to log on and where the attempts come from.
Next check: whether failures are spread across many accounts or focused on one; whether the source IP is internal or external.

### 2. Successful logon after repeated failures

```spl
index=main sourcetype=WinEventLog:Security (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) AS failures, count(eval(EventCode=4624)) AS successes BY Account_Name, Source_Network_Address
| where failures >= 5 AND successes > 0
| sort - failures
```

What it shows: accounts that had several failed attempts and then at least one success from the same IP.
Next check: logon type, time gap between the last failure and the success, MFA status, and what happened after the logon.

### 3. Burst of failed logons in a short window

```spl
index=main sourcetype=WinEventLog:Security EventCode=4625
| bin _time span=5m
| stats count AS failed_logins BY _time, Source_Network_Address
| where failed_logins >= 10
```

What it shows: source addresses generating a high number of failures within 5 minutes.
Next check: whether this is a known scanner or a service account with an old password.

### 4. Successful logons outside normal hours

```spl
index=main sourcetype=WinEventLog:Security EventCode=4624
| eval hour = tonumber(strftime(_time, "%H"))
| where hour < 6 OR hour >= 20
| table _time, Account_Name, Source_Network_Address, Logon_Type
```

What it shows: successful logons at night or early morning (UTC in this search).
Next check: the user's normal working hours, whether they were on leave, and the logon type (network/interactive).

### 5. Special privileges assigned

```spl
index=main sourcetype=WinEventLog:Security EventCode=4672
| stats count BY Account_Name, Computer
| sort - count
```

What it shows: accounts receiving special privileges (often admin-equivalent).
Next check: unusual or new accounts appearing in the list.

### 6. New user account created

```spl
index=main sourcetype=WinEventLog:Security EventCode=4720
| table _time, Target_UserName, Subject_UserName, Computer
```

What it shows: new user accounts and who created them.
Next check: the creator account, whether the account is in a change ticket, and whether it gets used soon after.

### 7. User added to a privileged group

```spl
index=main sourcetype=WinEventLog:Security EventCode=4728
| table _time, Member_Name, Group_Name, Subject_UserName, Computer
```

What it shows: additions to global security groups (usually privileged groups).
Next check: whether the change was approved and who requested it.

### 8. Security audit log cleared

```spl
index=main sourcetype=WinEventLog:Security EventCode=1102
| table _time, Subject_UserName, Computer
```

What it shows: the Windows Security audit log was cleared.
Next check: cleared logs are unusual — check who was logged on, what happened before, and whether it was an approved IT task.

### 9. New service installed

```spl
index=main sourcetype=WinEventLog:System EventCode=7045
| table _time, Computer, Service_Name, Service_File_Name, Service_Account
```

What it shows: services installed on Windows hosts.
Next check: the service binary path (does it point to a temp folder or unusual location?) and the account it runs as.

### 10. PowerShell script blocks containing encoded or download content

```spl
index=main sourcetype=WinEventLog:PowerShell EventCode=4104
| search ScriptBlockText="*EncodedCommand*" OR ScriptBlockText="*FromBase64String*" OR ScriptBlockText="*DownloadString*"
| table _time, Computer, ScriptBlockText
```

What it shows: PowerShell script blocks that use encoded commands or download functions.
Next check: decode the block in an isolated lab environment, then look at the parent process and what ran next.
