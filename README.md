# WireDrop 1.0.2
Direct, one-download file and folder sharing over a private IPv4 LAN. GPL-3.0-only.
The interface adapts Wireline 0.2.1. This is a test build. Use copies of non-sensitive files first.

## Using it
On both PCs select the local address for the same private network. Reopen after network changes.
On Send choose one file or one folder and click Start sharing. Click Show key to view and copy the generated 32-character share key.
Share the displayed IPv4 address and key privately. Anyone on that subnet with the key can download.
On Receive enter the sender's IP and key, select an existing destination folder and click Download.
TCP port 45454 is fixed. If needed allow incoming traffic on the sender for your private network only.
Do not forward the port. A rejected handshake leaves the share open. Cancel to revoke a key.
A matching destination name is refused. Keep the source unchanged until completion.

## Behaviour and limits
Private IPv4 only (10/8, 172.16/12 and 192.168/16), same interface subnet at both ends, outgoing TTL 1.
Bridged VPNs and virtual adapters can appear local. Avoid untrusted networks and network shares.
TLS 1.2 ECDHE-PSK with ChaCha20-Poly1305 and a new 128-bit random share key encoded as lowercase hex for each share.
Both peers require version 1.0.2. Keep the key private. No accounts or history.
A 256 KiB application buffer streams data to a new .wiredrop-*.part directory inside the destination.
Streaming SHA-256 verification is mandatory. Cancellation removes staging data when possible.
A crash may leave a partial directory. Check it before deleting. No resume. Allow extra disk space for metadata.
No symlinks, junctions or special files. Portable names only, maximum 64 levels and 512 entries including the root.
Old Windows path lengths and filesystem limits such as FAT32 still apply. File permissions and dates are not copied.

## Build on Linux
Use GCC with C++17, GNU Make, tar, gzip and bzip2. For Linux install FLTK 1.3 development files
and X11 development libraries, then run bash build.sh linux. The Linux tests use a temporary directory.
For Windows use POSIX-thread MinGW-w64 x86_64 and bash build.sh windows.
Run as a regular user in a clean checkout. Outputs are in build-linux or build-windows. The supplied Linux executable uses Debian 13 FLTK 1.3.11,
X11 or XWayland and glibc 2.38+. Windows x64 targets Windows 7 SP1 and newer. No XP support.
The vendor archives contain FLTK 1.3.11 and Mbed TLS 3.6.7 sources and licence notices.

## Security changes in 1.0.1
The sender keeps a fixed list of open source handles. File contents can still change on Linux.
Stop sharing before editing source files. Linux requires procfs and a destination you own
without group or other write permissions. Windows requires a fixed local drive supporting ACLs.
Avoid shared writable paths. Receiving uses a private staging folder and requires 4 MiB of headroom.
A handshake has an eight-second deadline. Each bounded transfer operation has a 30-second deadline.
One connection is served at a time. Repeated connection attempts can still delay a transfer.

## Saved-file verification in 1.0.2

On Receive, **Verify file after transfer (SHA-256)** is checked by default.
After closing the output files, WireDrop reopens every staged file, checks its
length and compares its SHA-256 with the sender's digest. The progress bar
switches to verification. Only after all checks pass does WireDrop move the
download into place and confirm success. A mismatch cancels the entire transfer.
Unchecking the option skips the extra read and keeps the streaming check.

The OS may serve reads from cache. This verifies what the filesystem returns
at that moment and cannot guarantee durability after power loss. Both peers
must run 1.0.2 because the receiver sends progress during long checks.
