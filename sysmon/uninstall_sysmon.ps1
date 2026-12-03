# Sysmon 제거(관리자 권한 필요). 서비스·드라이버를 지우고, 로그 채널은 Windows가 정리한다.
$d = Split-Path -Parent $MyInvocation.MyCommand.Path
& (Join-Path $d 'bin\Sysmon64.exe') -u
Write-Output "종료 코드: $LASTEXITCODE"
