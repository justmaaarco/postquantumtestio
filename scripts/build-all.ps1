param(
    [string]$Version = "0.1.1",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"

if (Test-Path "$env:LOCALAPPDATA\Programs\Go\bin") {
    $env:PATH = "$env:LOCALAPPDATA\Programs\Go\bin;$env:PATH"
}

$targets = @(
    @{ OS = "linux";   Arch = "amd64"; Ext = "" },
    @{ OS = "linux";   Arch = "arm64"; Ext = "" },
    @{ OS = "darwin";  Arch = "amd64"; Ext = "" },
    @{ OS = "darwin";  Arch = "arm64"; Ext = "" },
    @{ OS = "windows"; Arch = "amd64"; Ext = ".exe" },
    @{ OS = "windows"; Arch = "arm64"; Ext = ".exe" }
)

if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$checksumLines = @()

foreach ($t in $targets) {
    $os = $t.OS
    $arch = $t.Arch
    $ext = $t.Ext
    $stageDir = Join-Path $OutDir "stage_${os}_${arch}"
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    $binPath = Join-Path $stageDir "postquantumtestio$ext"
    $env:CGO_ENABLED = "0"
    $env:GOOS = $os
    $env:GOARCH = $arch

    Write-Host "Building postquantumtestio $Version for $os/$arch..."
    go build -trimpath -ldflags "-s -w -X main.toolVersion=$Version" -o $binPath ./cmd/postquantumtestio
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Copy-Item "LICENSE", "README.md" -Destination $stageDir

    $baseName = "postquantumtestio_${Version}_${os}_${arch}"
    if ($os -eq "windows") {
        $archiveName = "$baseName.zip"
        $archivePath = Join-Path $OutDir $archiveName
        Compress-Archive -Path "$stageDir\*" -DestinationPath $archivePath -Force
    } else {
        $archiveName = "$baseName.tar.gz"
        $archivePath = Join-Path $OutDir $archiveName
        tar.exe -czf $archivePath -C $stageDir "postquantumtestio" "LICENSE" "README.md"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $hash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $checksumLines += "$hash  $archiveName"

    Remove-Item -Recurse -Force $stageDir
}

$checksumPath = Join-Path $OutDir "checksums.txt"
Set-Content -Path $checksumPath -Value $checksumLines -Encoding ASCII

Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue

Write-Host "`nBuilt release archives in ${OutDir}:"
Get-ChildItem $OutDir | Format-Table Name, Length -AutoSize
