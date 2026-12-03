# AgentGuard — Sysmon 설치(관리자 권한으로 실행됨). 하는 일:
#  1) Sysmon64.exe 서명이 유효한 Microsoft 서명인지 확인(아니면 중단)
#  2) agentguard-sysmon.xml 설정으로 Sysmon 설치(서비스 + 드라이버, 기록만 하고 차단하지 않음)
#  3) Sysmon 로그 채널에 '현재 사용자 읽기' 권한 추가 → AgentGuard가 관리자 권한 없이 이벤트를 읽음
# 되돌리기: uninstall_sysmon.ps1 (Sysmon64.exe -u)
param([Parameter(Mandatory = $true)][string]$UserSid)
$ErrorActionPreference = 'Stop'
$d = Split-Path -Parent $MyInvocation.MyCommand.Path
Start-Transcript -Path "$d\install.log" -Force | Out-Null
try {
    $exe = Join-Path $d 'bin\Sysmon64.exe'
    $sig = Get-AuthenticodeSignature $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "서명 확인 실패: $($sig.Status)" }
    Write-Output "서명 확인: $($sig.SignerCertificate.Subject)"
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
        & $exe -c (Join-Path $d 'agentguard-sysmon.xml')   # 이미 설치됨 → 설정만 갱신
    } else {
        if ((Test-Path "$env:WINDIR\Sysmon64.exe") -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{5770385f-c22a-43e0-bf4c-06f5698ffbd9}')) {
            Write-Output "이전 실패한 설치의 잔여물 정리(Sysmon64 -u force)"
            & $exe -u force
        }
        & $exe -accepteula -i (Join-Path $d 'agentguard-sysmon.xml')
    }
    if ($LASTEXITCODE -ne 0) { throw "Sysmon 설치/설정 실패 (코드 $LASTEXITCODE)" }
    $ch = 'Microsoft-Windows-Sysmon/Operational'
    $line = (wevtutil gl $ch | Select-String 'channelAccess:').ToString()
    $cur = $line.Split(':', 2)[1].Trim()
    if ($cur -notmatch [regex]::Escape($UserSid)) { wevtutil sl $ch "/ca:$cur(A;;0x1;;;$UserSid)"; Write-Output "읽기 권한 추가: $UserSid" }
    wevtutil gl $ch | Select-String 'channelAccess|maxSize'
    Get-Service Sysmon64 | Format-Table Name, Status -AutoSize | Out-String | Write-Output
    Write-Output "RESULT=OK"
} catch {
    Write-Output "RESULT=FAIL $_"
} finally {
    Stop-Transcript | Out-Null
}
