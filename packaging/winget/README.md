# winget manifest

The files under `manifests/` describe the Windows release for the
[Windows Package Manager](https://learn.microsoft.com/windows/package-manager/).
Once they are in [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs),
people can install Shatter with:

```powershell
winget install burakxrd.Shatter
```

winget downloads the release zip itself and checks it against
`InstallerSha256`, so the files do not carry the browser's download mark and
Windows SmartScreen does not stop `Shatter.exe` the way it does after a
browser download.

These files are a copy to submit; winget reads only the copy in winget-pkgs.

## Before the first submission

On a Windows machine:

```powershell
winget validate packaging\winget\manifests\b\burakxrd\Shatter\1.2.1
winget settings --enable LocalManifestFiles     # needs an admin prompt
winget install --manifest packaging\winget\manifests\b\burakxrd\Shatter\1.2.1
shatter                                          # starts the app
winget uninstall burakxrd.Shatter
```

Check that the app starts from the `shatter` command,
that it can download hashcat and John, and that a session
survives closing and reopening it.

Shatter keeps its settings, sessions and downloaded tools next to
`Shatter.exe`. winget installs portable apps under
`%LOCALAPPDATA%\Microsoft\WinGet\Packages\`, and `winget upgrade` may replace
that folder. Try `winget upgrade` from one version to the next before
announcing the winget install, and check what is left of that data.

## Submitting

[wingetcreate](https://github.com/microsoft/winget-create) opens the pull
request to winget-pkgs from your GitHub account:

```powershell
winget install Microsoft.WingetCreate
wingetcreate submit --token <GitHub token> packaging\winget\manifests\b\burakxrd\Shatter\1.2.1
```

winget-pkgs runs automated checks (including an antivirus scan of the zip)
and a moderator reviews the first submission.

## A new release

After a release is published, the new version's manifest can be made from
the last one:

```powershell
wingetcreate update burakxrd.Shatter --version <version> `
  --urls https://github.com/burakxrd/Shatter/releases/download/v<version>/Shatter-<version>-windows-x64.zip `
  --submit --token <GitHub token>
```

Copy the generated files back into `manifests/` so this folder matches.
