# Repository Guidelines

## Project Structure & Module Organization
Solution `ITfoxtec.Identity.Saml2.sln` ties together three library projects stored in `src/` (core library plus ASP.NET MVC and ASP.NET Core MVC helpers). Sample and verification sites live in `test/` (e.g., `TestWebAppCore`, `TestIdPCore`, Key Vault demos) and mirror hosting models to reproduce IdP/RP conversations before publishing packages. NuGet artifacts are emitted only from the library folders; keep sample-specific assets there to avoid polluting the shipping assemblies.

## Build, Test, and Development Commands
- `dotnet restore ITfoxtec.Identity.Saml2.sln` - fetches every target framework dependency.
- `dotnet build ITfoxtec.Identity.Saml2.sln -c Release` - runs multi-targeted builds and produces signed binaries.
- `dotnet pack src/ITfoxtec.Identity.Saml2/ITfoxtec.Identity.Saml2.csproj -c Release` - prepares the NuGet package used for public releases.
- `dotnet run --project test/TestWebAppCore/TestWebAppCore.csproj` - exercises SP initiated, redirect, and post bindings locally.

## Coding Style & Naming Conventions
Use 4-space indentation, braces on new lines, and `PascalCase` for public types/members. Local variables and private fields use `camelCase` without a leading underscore (`_`). Keep namespaces explicit (`ITfoxtec.Identity.Saml2.*`) so bindings, cryptography helpers, and MVC extensions remain discoverable. Retain XML doc comments on public APIs; warnings `1591` and `1573` are suppressed only when documentation exists. Prefer guard clauses such as `ArgumentNullException(nameof(config))` and run `dotnet format` (or the equivalent IDE formatter) before submitting work.

Do not add production code used only by tests, including methods, overloads, overrides, exception handlers and fallback branches. Keep test helpers in the test projects and adapt fixtures and test doubles to the production contract. Check indirect calls from frameworks before deciding that an override is unused. Exercise such overrides through the public operation that invokes them.

Prefer constructor injection for service dependencies. Put new enums in their own files. Keep shared parameters in the same relative order across related methods. Use implementation comments to explain non-obvious protocol or compatibility constraints.

Trace affected callers across the core library and MVC adapters before changing shared code. Make the smallest change that meets the requirement. Preserve public signatures, parameter order, exception behaviour and data accepted by existing consumers unless the fix requires a change.

Reuse existing protocol models, constants and binding helpers. Keep protocol validation in the core library and framework-specific HTTP handling in its adapter. Complete validation before changing session state. Exercise the affected binding through its public API and check the observable outcome of rejection.

## Testing Guidelines
Automated coverage lives in `UnitTest/` and should be extended for behavior-changing library changes. Add focused xUnit tests for cryptography, bindings, metadata, validation, and protocol edge cases before relying on sample apps for broader regression checks. Keep the unit test project wired into `ITfoxtec.Identity.Saml2.sln`; use `dotnet test UnitTest/ITfoxtec.Identity.Saml2.Tests/ITfoxtec.Identity.Saml2.Tests.csproj` for the fast unit test pass and run the full solution test when local Visual Studio web targets are available. Follow the existing `Test<Context><Host>` naming pattern for any new runnable sample scenario in `test/`. Capture manual test notes covering IdP metadata, signing certificates, Key Vault references, and RelayState expectations inside the relevant `test/*` README.

Maintain at least 75% executable line coverage in **each** shipping library. Measure core and MVC Core on .NET 11 and classic MVC on .NET Framework 4.8. Prioritise signed login and logout, session handling, binding and artifact validation, and partner metadata. Cover successful exchanges and rejection paths through public APIs. From the repository root on Windows, run `./UnitTest/Measure-Coverage.ps1` to execute both test projects and check the threshold for each library.

The SAML tests workflow runs compatibility checks on pull requests and pushes to `development` and `main`. Run a matrix entry locally with PowerShell 7, for example `./UnitTest/Test-Compatibility.ps1 -Target net6.0`. Install the corresponding ASP.NET Core runtime for modern .NET targets. The `netstandard2.1` entry loads a locally packed core library in a .NET 11 test host. Add a compatibility entry when adding a shipping target.

On hosted Windows runners, the `net462` and `net48` tests load the matching package assemblies on the installed .NET Framework 4.x runtime. For exact-runtime checks on branch pushes, the optional repository variables `SAML_NET462_RUNNER` and `SAML_NET48_RUNNER` select dedicated Windows runner labels with the corresponding Framework version. The tests verify the installed Framework release on these runners.

## Security & Configuration Tips
Do not commit secrets or real certificates. Sample apps should load configuration via environment variables, `dotnet user-secrets`, or Azure Key Vault, matching the `TestWebAppCoreAzureKeyVault` example. When sharing traces, sanitize assertions, entity IDs, and thumbprints. Validate new bindings against trusted IdPs (Azure AD, AD FS, NemLog-in) before merging to avoid regressions for both SP and IdP consumers.

## Release / NuGet
- Releases are published through `.github/workflows/release-nuget.yml` when a GitHub Release is published.
- The GitHub release must target `main`; make sure `main` contains the release commit before publishing.
- The GitHub release tag must match `<Version>` in all three package projects exactly:
  - `src/ITfoxtec.Identity.Saml2/ITfoxtec.Identity.Saml2.csproj`
  - `src/ITfoxtec.Identity.Saml2.Mvc/ITfoxtec.Identity.Saml2.Mvc.csproj`
  - `src/ITfoxtec.Identity.Saml2.MvcCore/ITfoxtec.Identity.Saml2.MvcCore.csproj`
- `<AssemblyVersion>` and `<FileVersion>` must match `<Version>` in all three package projects.
- Keep the three package projects on the same version for a release.
- GitHub prerelease status must match the NuGet version: prereleases require a SemVer suffix such as `4.20.2-beta.1`; stable releases must not have a suffix.
- NuGet publishing uses Trusted Publishing through `NuGet/login@v1`; do not add a long-lived NuGet API key.
- The GitHub Actions secret `NUGET_USER` must contain the NuGet package owner name.
- NuGet packages cannot be overwritten. If a version has been published, bump all three package versions before preparing another release.
