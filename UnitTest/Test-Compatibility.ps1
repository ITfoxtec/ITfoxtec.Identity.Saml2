param (
    [Parameter(Mandatory)]
    [ValidateSet('net6.0', 'net7.0', 'net8.0', 'net9.0', 'net10.0', 'net11.0', 'net462', 'net48', 'netstandard2.1')]
    [string] $Target
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$work = Join-Path $root "artifacts/compatibility/$Target"
$results = Join-Path $work ("results/" + [guid]::NewGuid())
$project = Join-Path $PSScriptRoot 'ITfoxtec.Identity.Saml2.Compatibility.Tests/ITfoxtec.Identity.Saml2.Compatibility.Tests.csproj'
$options = @("-p:CompatibilityTarget=$Target")

if ($Target -eq 'netstandard2.1') {
    # A modern consumer normally selects its matching .NET asset. Pack only the Standard asset
    # into a uniquely versioned local package so restore also selects its real dependencies.
    $core = Join-Path $root 'src/ITfoxtec.Identity.Saml2/ITfoxtec.Identity.Saml2.csproj'
    $feed = Join-Path $work 'feed'
    $version = '0.0.0-ci.g' + [guid]::NewGuid().ToString('N')
    dotnet pack $core -c Release --disable-build-servers --artifacts-path (Join-Path $work 'pack') -o $feed -p:TargetFrameworks=netstandard2.1 -p:GeneratePackageOnBuild=false "-p:PackageVersion=$version"
    if ($LASTEXITCODE -ne 0) { throw 'Building the .NET Standard package failed.' }
    $options += "-p:CompatibilityPackageVersion=$version", "-p:RestoreAdditionalProjectSources=$feed"
}

dotnet test $project -c Release --artifacts-path (Join-Path $work 'build') -p:GeneratePackageOnBuild=false @options --logger 'trx;LogFileName=compatibility.trx' --results-directory $results
if ($LASTEXITCODE -ne 0) { throw "Compatibility tests failed for $Target." }

[xml]$report = Get-Content -Raw -LiteralPath (Join-Path $results 'compatibility.trx')
$counters = $report.TestRun.ResultSummary.Counters
if ([int]$counters.passed -eq 0 -or [int]$counters.passed -ne [int]$counters.total) {
    throw "Expected all discovered compatibility tests to run and pass for $Target."
}
foreach ($test in $report.TestRun.Results.UnitTestResult) {
    if ($test.Output.StdOut) { Write-Host $test.Output.StdOut }
}
Write-Host "$Target passed $($counters.passed) compatibility tests."
