# WireDrop 1.1.2

Direct, one-download sharing over private IPv4 LANs. The FLTK desktop client and the headless CLI use the same C++17 transfer code. Install **1.1.2 on both computers**. Earlier builds do not support the new review step and cannot connect. GPL-3.0-only.

## Test builds

The [1.1.2 downloads](https://github.com/SlopperMcSloppington/WireDrop/tree/main/builds/v1.1.2) include a Windows x64 ZIP, an x86-64 glibc Linux tarball, an amd64 Debian package and SHA256SUMS. Each package includes the desktop app and CLI. Extract the portable archives before launching either program. The Linux binaries require glibc 2.38 or later.

## Changes in 1.1.2

- Every download gets a fresh, receiver-generated `WireDrop-…` folder. This also applies to a single file or directory. Sender-supplied names stay inside that folder.
- The receiver shows the complete file tree after staging. Review it within two minutes and choose **Save files** or **Discard**. Closing the review or letting it time out discards the staged items. Names in the preview escape non-ASCII bytes as `\xNN`. Stored filenames are unchanged.
- Linux creates received folders with mode `0700` and files with mode `0600`, removes inherited POSIX access and default ACLs, and verifies permissions. The original download parent is left unchanged.
- The sender handles up to eight simultaneous nonblocking TLS handshakes, with at most two pending per address and four new admissions per address per second. Idle connections expire after one second. A handshake must complete within six seconds of first data. Only the first authenticated receiver can download. Reconnects require the original IP and share key.

## Changes in 1.1.1

- Reconnecting during a long disk check now keeps both computers' progress counters in sync.
- WireDrop checks the open file for changes during hashing, sending and disk verification. Editing the file or expected digest clears the last result in the Verify tab.
- Speed limits cover short transfers and the final block. Each side paces uncompressed bytes before exchanging block data.
- Multiple selections reuse open parent folders. A trailing slash on a folder works in mixed batches.
- The CLI restores terminal settings on cancellation, explains missing arguments and wakes as soon as a job finishes.
- Optional compression skips 15 blocks after two attempts save less than 1%. It samples again and resumes normal compression when the data compresses well. Each new file starts fresh.

## Desktop

1. Pick the correct LAN interface. On **Send**, choose files with Ctrl or Shift, select a folder, or drop files or folders onto the window. Multiple items arrive together in a batch subfolder. Choose items with distinct names.
2. Optionally enable fast compression for repetitive data. Set the speed limit in KiB/s on either end (0 for unlimited, otherwise 16 to 1048576). The sender can set a waiting period in minutes (default 30, maximum 10080, 0 disables expiry). Once authenticated, a transfer can finish after expiry.
3. Click **Start sharing**. Privately send the recipient the IP and key. **Copy IP and key** puts both on the clipboard. Clipboard managers may retain the key. Cancel to revoke a pending share.
4. On **Receive**, paste both into Sender IP, or enter the IP and key separately. Choose an existing downloads folder and click **Download**. Check the incoming names and sizes, then choose **Save files**. The status area shows the new folder name. WireDrop refuses to overwrite an existing folder.
5. **Pause** takes effect at a block boundary. Keep both programs running. A dropped connection triggers automatic retries for about two minutes after detection. Keep the same addresses. The key, open files and progress stay in memory. Quitting, cancelling or rebooting ends the session. There is no persistent resume database.

The completion line shows files, uncompressed bytes, elapsed time, average speed and reconnects. Timings include pauses and verification. The **To tray** button uses the Windows notification area or a Linux XEmbed tray such as LXPanel. Click the tray icon to restore. Use normal minimise if no tray is available.

**Verify file** calculates SHA-256 locally. Paste an optional expected digest to compare. No network is required. If the file changes while being checked, wait for other programs to finish writing it and retry.

## CLI

Extract the archive first. Use wiredrop-cli.exe on Windows or ./wiredrop-cli on Linux. No display server is required by the CLI.

```sh
./wiredrop-cli --list
./wiredrop-cli --send archive.7z
./wiredrop-cli --send notes.txt photos --compress --expire 15 --limit 4096
./wiredrop-cli --receive 192.168.1.50 --destination ~/Downloads
./wiredrop-cli --verify archive.7z
./wiredrop-cli --verify archive.7z EXPECTED_64_HEX_DIGEST
```

On an interactive terminal, enter `y` to save the reviewed download or `n` to discard it. For an unattended transfer from a trusted sender, explicitly pass `--accept` on receive. This is required when reading the key from a pipe. It skips the interactive review only. The private wrapper and integrity checks still apply.

Use --bind LOCAL_IP for a specific adapter. Receive prompts for the key via standard input. Avoid passing it on a command line. Protect sender console output because it displays the share key. Use --no-verify on receive to skip the second disk read only. During an interactive transfer, type p then Enter to pause or resume, or q then Enter to cancel. Exit status 0 indicates success, 1 a failed operation or mismatch, 2 invalid setup or arguments.

## Safety and limits

Use a trusted LAN. Private IPv4 addresses in 10/8, 172.16/12 and 192.168/16 on the same subnet are accepted. Outgoing TTL is 1. Allow TCP 45454 on the sender's private network only. Do not forward it. A bridge or virtual network can appear local. One receiver at a time. A rejected handshake leaves the share open. Connection limits reduce interference from idle clients. A saturated network can still delay a transfer.

TLS 1.2 ECDHE-PSK with ChaCha20-Poly1305 uses a new 128-bit random key represented by 32 lowercase hex digits. Anyone with that key and LAN access can receive the files. Do not edit source files during transfer. Handles stay open but contents can still change. No symlinks, junctions or special files. Use portable names. The maximum depth is 64 and the total entry limit is 512 including the batch folder. OS file handle and path limits may be lower. Permissions and timestamps are not copied.

Transfers use bounded 256 KiB blocks. Compression uses zlib when it reduces a block. Files stream into a private .wiredrop-*.part folder inside the destination. Allow at least 4 MiB extra and enough free file entries. Streaming SHA-256 is mandatory. By default WireDrop also reopens every saved file and compares size and SHA-256 with the sender before final rename. An OS cache may serve the read. This does not guarantee power-loss durability. Failure cancels the whole batch. Check for partial staging folders after a crash.

Use an ordinary inbox folder. Drive roots, your home directory itself and common startup and settings paths are refused. Never receive into a directory watched by an automatic importer. Review downloads from a trusted sender before opening them.

Linux requires procfs and a destination you own without group or other write permission. Create a private parent with `mkdir -m 700 ~/WireDrop-Inbox`. A parent that other users can list can reveal the name of the outer folder. Windows requires a fixed local drive with persistent ACLs. Test with copies first. The Windows binaries target Windows 7 SP1 or newer x64 and need runtime testing.

## Building

Use a clean checkout as an unprivileged user. Install GCC with C++17, GNU Make, tar, gzip and bzip2. The vendor archives include FLTK 1.3.11 and Mbed TLS 3.6.7. Linux needs zlib development headers. The supplied Linux binaries target x86-64 glibc 2.38+ with zlib. The desktop app needs X11 or XWayland, standard X libraries and fontconfig.

- bash build.sh linux builds both clients with FLTK 1.3 development files and X11 development libraries.
- bash build.sh cli builds just the headless Linux client. Use this on older distributions to target the installed libc.
- bash build.sh windows uses POSIX-thread MinGW-w64 x86_64 and FLTK's bundled zlib.

Outputs appear in build-linux, build-cli or build-windows. Linux builds run both transfer test programs and CLI checks in fresh temporary directories. The CLI checks use GNU coreutils.
