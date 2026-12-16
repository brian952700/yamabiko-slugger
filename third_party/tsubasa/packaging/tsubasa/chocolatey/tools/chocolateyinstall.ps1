$ErrorActionPreference = 'Stop'
# The release archive is downloaded from GitHub and checked against its
# SHA-256; nothing of it is embedded in this package.
$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
Install-ChocolateyZipPackage -PackageName 'tsubasa' `
  -Url64bit '{{URL:tsubasa-windows-amd64}}' `
  -Checksum64 '{{SHA256:tsubasa-windows-amd64}}' -ChecksumType64 'sha256' `
  -UnzipLocation $toolsDir
