# winget manifest

The files under `manifests/` describe the Windows release for the
[Windows Package Manager](https://learn.microsoft.com/windows/package-manager/).
Shatter has been in [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs)
since 1.2.1, so people can install it with:

```powershell
winget install burakxrd.Shatter
```

winget downloads the release zip itself and checks it against
`InstallerSha256`, so the files do not carry the browser's download mark and
Windows SmartScreen does not stop `Shatter.exe` the way it does after a
browser download.

These files are a copy for reference; winget reads only the copy in winget-pkgs.

## Testing a manifest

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
that folder. This has not been tested yet: before submitting the version after
1.2.1, try `winget upgrade` and check what is left of that data.

## A new release

After a release is published, [wingetcreate](https://github.com/microsoft/winget-create)
(`winget install Microsoft.WingetCreate`) makes the new version's manifest from
the last one. Without `--submit` it only writes the files, so they can be
tested as above first; with it, it opens the pull request to winget-pkgs:

```powershell
wingetcreate update burakxrd.Shatter --version <version> `
  --urls https://github.com/burakxrd/Shatter/releases/download/v<version>/Shatter-<version>-windows-x64.zip `
  --submit --token <GitHub token>
```

winget-pkgs runs automated checks, including an antivirus scan of the zip, and a
moderator may review the pull request.

Copy the generated files back into `manifests/` so this folder matches.
