# Zero-dependency build for Windows PowerShell (JDK 21+ only, nothing downloaded). Same targets as build.sh.
#   .\build.ps1          compile + package build\vcrelay.jar (the relay)
#   .\build.ps1 test     ... and run the test suite (codec, relay, client core)
#   .\build.ps1 diff <voicechat-bukkit.jar> <netty jar>...
param([string]$Target = "", [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @())
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Invoke-Checked([string]$exe, [string[]]$arguments) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# relative paths: the project folder may contain spaces, which @argfiles would split
function Get-Sources([string[]]$roots, [switch]$Shallow) {
    foreach ($root in $roots) {
        $files = if ($Shallow) { Get-ChildItem -Path $root -Filter *.java -File } else { Get-ChildItem -Path $root -Recurse -Filter *.java -File }
        $files | ForEach-Object { (Resolve-Path -Relative $_.FullName) -replace '\\', '/' }
    }
}

function Write-Lines([string[]]$lines, [string]$listFile) {
    [System.IO.File]::WriteAllLines((Join-Path $PSScriptRoot $listFile), [string[]]$lines)
}

$flags = @("--release", "21", "-encoding", "UTF-8", "-Xlint:all,-serial")
if (Test-Path build\classes) { Remove-Item -Recurse -Force build\classes }
New-Item -ItemType Directory -Force build\classes\main, build\classes\test, build\classes\diff | Out-Null

Write-Lines (Get-Sources @("codec/src/main/java", "relay/src/main/java")) "build/main-sources.txt"
Invoke-Checked javac ($flags + @("-d", "build/classes/main", "@build/main-sources.txt"))
Invoke-Checked jar @("--create", "--file", "build/vcrelay.jar", "--main-class", "vcrelay.relay.Main", "-C", "build/classes/main", ".")
Write-Output "built build/vcrelay.jar"

switch ($Target) {
    "test" {
        $sources = @(Get-Sources @("codec/src/test/java", "relay/src/test/java", "shim/src/test/java")) + @(Get-Sources @("shim/src/main/java/vcrelay/shim") -Shallow)
        Write-Lines $sources "build/test-sources.txt"
        Invoke-Checked javac ($flags + @("-cp", "build/classes/main", "-d", "build/classes/test", "@build/test-sources.txt"))
        Invoke-Checked java @("-cp", "build/classes/main;build/classes/test", "vcrelay.testkit.TestRunner",
            "vcrelay.codec.CodecTests", "vcrelay.relay.RelayTests", "vcrelay.relay.RelaySecurityTests", "vcrelay.relay.PresenceTests", "vcrelay.shim.ShimTests", "vcrelay.shim.HostileRelayTests", "vcrelay.shim.E2eTests")
    }
    "diff" {
        if ($Rest.Count -lt 2) { Write-Error "usage: .\build.ps1 diff <voicechat-bukkit.jar> <netty jar>..." }
        Write-Lines (Get-Sources @("tools/svc-diff/src/main/java")) "build/diff-sources.txt"
        Invoke-Checked javac ($flags + @("-cp", "build/classes/main", "-d", "build/classes/diff", "@build/diff-sources.txt"))
        Invoke-Checked java (@("-cp", "build/classes/main;build/classes/diff", "vcrelay.svcdiff.SvcDiff") + $Rest)
    }
    "" { }
    default { Write-Error "unknown target: $Target" }
}
