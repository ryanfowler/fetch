# Updates and installation

`fetch` ships as statically built Go binaries for Linux, macOS, and Windows on
amd64 and arm64. Unix release archives have lowercase SHA-256 sidecars.

## Install

For macOS and Linux, the installer downloads the matching Go archive, verifies
its sidecar before extraction, validates `fetch --version`, and atomically
renames a staged executable:

```sh
curl -fsSL https://raw.githubusercontent.com/ryanfowler/fetch/main/install.sh | bash
```

Set `FETCH_INSTALL_DIR` to choose an installation directory. The installer
rejects target symlinks and directories, archives with unexpected entries, and
partial or invalid binaries. It uses `/usr/local/bin` when writable and then
`~/.local/bin`. If it creates the directory, the directory is not writable by
its group or by other users. Windows users can use a release archive or `fetch --update`.

To build from source:

```sh
go install github.com/ryanfowler/fetch@latest
```

## Manual update

```sh
fetch --check-update
fetch --update
fetch --update --dry-run
```

`--check-update` reports the latest release. `--update` downloads the matching
archive and requires a SHA-256 sidecar. Neither installs nor offers an older
release: when the current version is newer than the latest release, as for a
build from the main branch, they report this and do nothing. Metadata is limited to 1 MiB, checksum
sidecars to 1 KiB, and archives to 128 MiB. Archive contents are bounded to
128 entries and 512 MiB unpacked data. The archive is not opened until checksum
verification succeeds. Before the replacement, `fetch` runs the new executable
with `--version` in the installation directory. Thus, the temporary directory
can be on a file system mounted with `noexec`. If this check fails, the current
executable stays in place.

Update requests inherit only operational proxy, DNS, CA, connect-timeout, and
request-timeout settings. They do not inherit origin headers, cookies, sessions,
credentials, `--insecure`, client certificates, Unix sockets, or forced HTTP
versions. Redirects remain HTTPS-only and are limited to 10.

Dry-run downloads bounded release metadata and the checksum sidecar to validate
asset selection and checksum availability. It does not download the executable
archive, replace the binary, or update the automatic-check timestamp.

The update destination must not be writable by its group or by other users. If
`--update` reports that the replacement directory is writable, remove those
permissions with `chmod go-w <directory>` (use `sudo` if needed), or install
`fetch` in a private directory such as `~/.local/bin`.

## Automatic checks

Set an interval in the configuration file:

```ini
auto-update = 12h
```

`true` means 24 hours and `false` disables checks. A normal validated request
may start one detached, silent updater child when the interval is due. Help,
version, build information, completion, skill management, dry-run, and updater
children do not start automatic checks. Automatic failures do not change the
requested fetch result. A failed automatic attempt waits for the next
interval. This includes an attempt that cannot replace the executable, for
example because its directory is not writable. To see the error, run
`fetch --update`. The interval is shared by all fetch executables of the
user. Metadata is advisory and stored in the platform user
cache with bounded, atomic, symlink-safe writes.
