# Run on Windows with the .NET SDK and .NET Framework 4.8.
$ErrorActionPreference = 'Stop'
$library = 'ITfoxtec.Identity.Saml2'
$results = Join-Path $PSScriptRoot ("TestResults/" + [guid]::NewGuid())
$minimumPercent = 75

function Test-LibraryCoverage {
    param (
        [string] $Project,
        [string[]] $Libraries,
        [string[]] $BuildOptions
    )

    $directory = Join-Path $results $Project
    $projectFile = Join-Path $PSScriptRoot "$Project/$Project.csproj"
    $include = ($Libraries | ForEach-Object { "[$_]*" }) -join ','
    & dotnet test $projectFile -c Release -p:GeneratePackageOnBuild=false @BuildOptions --collect 'XPlat Code Coverage' --results-directory $directory -- "DataCollectionRunSettings.DataCollectors.DataCollector.Configuration.Include=$include"
    if ($LASTEXITCODE -ne 0) { throw "Test run failed for $Project." }

    $files = @(Get-ChildItem -LiteralPath $directory -Recurse -Filter 'coverage.cobertura.xml')
    if ($files.Count -ne 1) { throw "Expected one coverage report for $Project in $directory." }
    [xml]$report = Get-Content -Raw -LiteralPath $files[0].FullName
    foreach ($name in $Libraries) {
        $package = $report.SelectSingleNode("//package[@name='$name']")
        if (!$package) { throw "Coverage report is missing $name." }
        $lines = $package.SelectNodes('classes/class/lines/line')
        $covered = $package.SelectNodes('classes/class/lines/line[@hits > 0]').Count
        if ($lines.Count -eq 0) { throw "No executable lines found for $name." }
        Write-Host ('{0}: {1}/{2} ({3:P2})' -f $name, $covered, $lines.Count, ($covered / $lines.Count))
        if (100 * $covered -lt $minimumPercent * $lines.Count) {
            throw "$name is below $minimumPercent% line coverage."
        }
    }
}

Test-LibraryCoverage -Project "$library.Tests" -Libraries @($library, "$library.MvcCore")

# Coverlet rewrites assemblies. Keep unsigned .NET Framework test binaries in a separate build directory.
$frameworkBuild = Join-Path $PSScriptRoot "$library.Mvc.Tests/obj/coverage-build"
Test-LibraryCoverage -Project "$library.Mvc.Tests" -Libraries "$library.Mvc" -BuildOptions @('--artifacts-path', $frameworkBuild, '-p:SignAssembly=false')
