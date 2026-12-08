#Requires -Version 7.4
<#
.SYNOPSIS
    Loads Kusto.Language at the version and SHA-256 this repository pins, through
    LibreDevOpsHelpers.

.DESCRIPTION
    Kusto.Language is the library behind Defender's own query editor, and the scripts that read a
    query through it call this first. It is .NET code loaded into the PowerShell process, so it is
    pinned here, in one place, by version and by the SHA-256 of its DLL: what is loaded cannot
    change without a pull request, and LibreDevOpsHelpers refuses a download that does not match.
    LibreDevOpsHelpers must be imported first (Import-LibreDevOpsHelpers.ps1).

.EXAMPLE
    ./scripts/Import-LibreDevOpsHelpers.ps1
    ./scripts/Import-KustoLanguage.ps1

.OUTPUTS
    None. The Kusto.Language types are loaded into the session.
#>
[CmdletBinding()]
[OutputType([void])]
param()

$ErrorActionPreference = 'Stop'

# Moving Kusto.Language on means both lines change together: the hash is the DLL's own
# (lib/netstandard2.0/Kusto.Language.dll in the NuGet package).
$kustoLanguageVersion = '12.4.1'
$kustoLanguageSha256 = '84ecda278b4c292a90fc25db119b97818e09736fb19021726a4840484f77e989'

Install-LdoKustoLanguage -Version $kustoLanguageVersion -ExpectedSha256 $kustoLanguageSha256 | Out-Null
