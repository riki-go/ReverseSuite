# publish-github.ps1 - publish this project from the private workspace to the public repository.
#
# Replaces `git subtree push`: that rebuilds the history from the workspace, so GitHub rejects
# it as soon as master has a commit that was made anywhere else. This script always adds one
# commit on top of the current master, and stops if master has changes the workspace lacks.
#
#   build\publish-github.ps1 -Check          show what would be published
#   build\publish-github.ps1 -Message "..."  publish the committed project
#   build\publish-github.ps1 -Pull           copy changes made on GitHub into the workspace
param(
    [string]$Message = "",
    [switch]$Check,
    [switch]$Pull,
    [string]$Url = "https://github.com/riki-go/ReverseSuite.git",
    [string]$Branch = "master"
)
$ErrorActionPreference = "Stop"
$private = @("docs/CLAUDE_HANDOFF.md")          # never leaves the workspace
$marker = "refs/publish/reversesuite"            # the GitHub commit this workspace already contains

function Invoke-Git {
    $out = & git @args
    if ($LASTEXITCODE -ne 0) { throw "git $($args[0]) failed" }
    $out
}

$project = Split-Path -Parent $PSScriptRoot
$prefix = "$(Invoke-Git -C $project rev-parse --show-prefix)".TrimEnd("/")
if (-not $prefix) { throw "this is already the public repository: commit and use git push" }
Set-Location "$(Invoke-Git -C $project rev-parse --show-toplevel)"
if (Invoke-Git status --porcelain -- $prefix) { throw "commit the changes under $prefix first" }

Invoke-Git fetch --quiet --no-tags $Url $Branch
$remote = "$(Invoke-Git rev-parse FETCH_HEAD)"

# The project as committed, without the private files (in a throwaway index).
$index = [IO.Path]::GetTempFileName()
Remove-Item $index
$env:GIT_INDEX_FILE = $index
try {
    Invoke-Git read-tree "HEAD:$prefix"
    foreach ($file in $private) { Invoke-Git update-index --force-remove $file }
    $tree = "$(Invoke-Git write-tree)"
} finally {
    Remove-Item Env:GIT_INDEX_FILE
    Remove-Item $index -ErrorAction SilentlyContinue
}

if ($tree -eq "$(Invoke-Git rev-parse "$remote^{tree}")") {
    Invoke-Git update-ref $marker $remote
    Write-Host "Already up to date with GitHub."
    exit 0
}

$known = "$(& git for-each-ref --format='%(objectname)' $marker)"
if (-not $known) {
    Write-Host "First use: the project must match GitHub once. These files differ:"
    Invoke-Git diff --name-status $remote $tree
    exit 1
}
if ($Pull) {
    if ($known -eq $remote) { Write-Host "Nothing to pull."; exit 0 }
    $patch = [IO.Path]::GetTempFileName()
    try {
        Invoke-Git diff --binary "--output=$patch" $known $remote
        Invoke-Git apply --3way "--directory=$prefix" $patch
    } finally { Remove-Item $patch }
    Invoke-Git update-ref $marker $remote
    Write-Host "Changes from GitHub are staged. Review and commit them."
    exit 0
}
if ($known -ne $remote) {
    Write-Host "GitHub has changes that are not here yet. Run this script with -Pull first:"
    Invoke-Git diff --name-status $known $remote
    exit 1
}

Invoke-Git diff --stat $remote $tree
if ($Check) { exit 0 }
if (-not $Message) { throw "say what changed: -Message `"...`"" }
$commit = "$(Invoke-Git commit-tree $tree -p $remote -m $Message)"
Invoke-Git push $Url "${commit}:refs/heads/$Branch"
Invoke-Git update-ref $marker $commit
Write-Host "Published $commit"
