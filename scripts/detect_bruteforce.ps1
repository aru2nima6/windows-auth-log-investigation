# Detect accounts with 3+ failed logon attempts (Event ID 4625)
# Groups failed logons by account name and flags accounts exceeding threshold

$failedLogons = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 100

$grouped = $failedLogons | Group-Object -Property {$_.Properties[5].Value}

foreach ($group in $grouped) {
    if ($group.Count -ge 3) {
        Write-Host "ALERT: Account '$($group.Name)' had $($group.Count) failed logon attempts" -ForegroundColor Red
        $group.Group | Select-Object TimeCreated, Id | Format-Table
    }
}
