# Fleet Hound: remove one IDE extension from this host (Windows).
# One generic script: the server fills in the parameters below per run and
# sends it as a one-off Fleet script. Nothing is saved in Fleet.
#
# Stores: vscode (VS Code-family editors), jetbrains (IDE plugins), atom.
$ExtId = '__EXT_ID__'
$ExtStore = '__EXT_STORE__'
$Block = '__BLOCK__'
# Path prefix for tests only; always empty in production.
$Root = ''

$ErrorActionPreference = 'Stop'
$removed = 0
$failed = 0
$blockState = 'not_requested'

# VS Code-family extensions directories, relative to a user profile directory.
$vscodeRoots = @(
    '.vscode\extensions', '.vscode-insiders\extensions', '.vscode-oss\extensions',
    '.vscode-server\extensions', '.vscode-server-insiders\extensions',
    '.vscodium\extensions', '.vscodium-server\extensions',
    '.vscodium-insiders\extensions', '.vscodium-server-insiders\extensions',
    '.cursor\extensions', '.cursor-server\extensions',
    '.windsurf\extensions', '.windsurf-server\extensions', '.devin\extensions',
    '.trae\extensions', '.trae-server\extensions', '.trae-cn\extensions',
    '.antigravity\extensions', '.antigravity-ide\extensions', '.antigravity-server\extensions',
    '.kiro\extensions', '.local\share\code-server\extensions'
)

function Join-Rel([string]$base, [string]$rel) {
    return Join-Path $base $rel.Replace('\', [string][IO.Path]::DirectorySeparatorChar)
}

function Get-UserHomes {
    $usersDir = if ($Root) { Join-Path $Root 'Users' } else { "$env:SystemDrive\Users" }
    if (-not (Test-Path -LiteralPath $usersDir)) { return @() }
    $skip = @('Public', 'Default', 'Default User', 'All Users')
    return @(Get-ChildItem -LiteralPath $usersDir -Directory -Force |
            Where-Object { $skip -notcontains $_.Name } | ForEach-Object { $_.FullName })
}

function Test-Link($item) {
    return [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

# These folders belong to users and this script runs as SYSTEM, so a planted
# junction or symlink must never steer a delete.
function Test-NoLinkParents([string]$userHome, [string]$path) {
    $p = Split-Path -Parent $path
    while ($p -and ($p.TrimEnd('\', '/') -ne $userHome.TrimEnd('\', '/'))) {
        $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if (-not $item -or (Test-Link $item)) { return $false }
        $p = Split-Path -Parent $p
    }
    return [bool]$p
}

# Deletes a tree without following links: a reparse point is unlinked, never
# entered. Remove-Item -Recurse is not used because Windows PowerShell 5.1
# follows junctions with it.
function Remove-Tree([string]$path) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer) {
        if (-not (Test-Link $item)) {
            foreach ($child in @(Get-ChildItem -LiteralPath $path -Force)) { Remove-Tree $child.FullName }
        }
        [IO.Directory]::Delete($path, $false)
    } else {
        $item.Attributes = [IO.FileAttributes]::Normal
        [IO.File]::Delete($path)
    }
}

function Remove-Target([string]$userHome, [string]$path) {
    if (-not (Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue)) { return }
    if (-not (Test-NoLinkParents $userHome $path)) {
        Write-Output "skipped (link in path): $path"
        return
    }
    try {
        Remove-Tree $path
        $script:removed++
        Write-Output "removed: $path"
    } catch {
        $script:failed++
        Write-Output "FAILED to remove: $path ($($_.Exception.Message))"
    }
}

function Remove-VSCode {
    foreach ($userHome in Get-UserHomes) {
        foreach ($rel in $vscodeRoots) {
            $base = Join-Rel $userHome $rel
            if (-not (Test-Path -LiteralPath $base)) { continue }
            foreach ($child in @(Get-ChildItem -LiteralPath $base -Force)) {
                $name = $child.Name
                # Extension folders are <publisher>.<name>-<version>[-<platform>];
                # a version starts with a digit, so acme.tool-* never removes
                # another extension named acme.tool-other.
                $isMatch = ($name -ieq $ExtId)
                if (-not $isMatch -and $name.StartsWith("$ExtId-", [StringComparison]::OrdinalIgnoreCase)) {
                    $rest = $name.Substring($ExtId.Length + 1)
                    $isMatch = ($rest.Length -gt 0 -and [char]::IsDigit($rest[0]))
                }
                if ($isMatch) { Remove-Target $userHome $child.FullName }
            }
        }
    }
}

function Remove-JetBrains {
    foreach ($userHome in Get-UserHomes) {
        $base = Join-Rel $userHome 'AppData\Roaming\JetBrains'
        if (-not (Test-Path -LiteralPath $base)) { continue }
        foreach ($product in @(Get-ChildItem -LiteralPath $base -Directory -Force)) {
            $plugins = Join-Path $product.FullName 'plugins'
            Remove-Target $userHome (Join-Path $plugins $ExtId)
        }
    }
}

function Remove-Atom {
    foreach ($userHome in Get-UserHomes) {
        $base = Join-Rel $userHome '.atom\packages'
        Remove-Target $userHome (Join-Path $base $ExtId)
    }
}

# VS Code enterprise policy: HKLM\SOFTWARE\Policies\Microsoft\VSCode value
# AllowedExtensions is a JSON object. Adding "<id>": false is always
# restrictive, so an existing allowlist is never widened; other keys are kept.
function Block-VSCode {
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\VSCode'
    if ($Root) { return 'skipped_test_root' }
    try {
        $existing = (Get-ItemProperty -LiteralPath $key -Name 'AllowedExtensions' -ErrorAction SilentlyContinue).AllowedExtensions
        $table = [ordered]@{}
        if ([string]::IsNullOrWhiteSpace($existing)) {
            $table['*'] = $true
        } else {
            try {
                $parsed = $existing | ConvertFrom-Json -ErrorAction Stop
            } catch {
                Write-Output "block skipped: $key\AllowedExtensions is not valid JSON; add $ExtId there" | Out-Host
                return 'skipped_existing_policy'
            }
            if ($null -eq $parsed -or $parsed -isnot [System.Management.Automation.PSCustomObject]) {
                Write-Output "block skipped: $key\AllowedExtensions is not a JSON object; add $ExtId there" | Out-Host
                return 'skipped_existing_policy'
            }
            foreach ($prop in $parsed.PSObject.Properties) { $table[$prop.Name] = $prop.Value }
        }
        $table[$ExtId] = $false
        $json = $table | ConvertTo-Json -Compress -Depth 10
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name 'AllowedExtensions' -Value $json -PropertyType String -Force | Out-Null
        Write-Output "policy written: $key\AllowedExtensions" | Out-Host
        return 'written'
    } catch {
        Write-Output "block failed: $($_.Exception.Message)" | Out-Host
        return 'failed'
    }
}

if ($ExtStore -eq 'vscode') {
    Remove-VSCode
} elseif ($ExtStore -eq 'jetbrains') {
    Remove-JetBrains
} elseif ($ExtStore -eq 'atom') {
    Remove-Atom
} else {
    Write-Output 'FH_RESULT=error'
    Write-Output "unsupported store: $ExtStore"
    exit 2
}

if ($Block -eq '1') {
    if ($ExtStore -ne 'vscode') {
        $blockState = 'unsupported_store'
    } else {
        $blockState = Block-VSCode
    }
}

Write-Output "FH_REMOVED=$removed"
Write-Output "FH_BLOCK=$blockState"
if ($failed -gt 0) {
    Write-Output 'FH_RESULT=error'
    exit 1
}
if ($removed -gt 0) { Write-Output 'FH_RESULT=removed' } else { Write-Output 'FH_RESULT=not_found' }
exit 0
