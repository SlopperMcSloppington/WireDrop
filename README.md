# WireDrop 1.0
Direct, one-download file and folder sharing over a private IPv4 LAN. GPL-3.0-only.
The interface adapts Wireline 0.2.1. This is a test build. Use copies of non-sensitive files first.

## Using it
On both PCs select the local address for the same private network. Reopen after network changes.
On Send choose one file or one folder, enter a strong, unique password and start sharing.
Share the displayed IPv4 address and password privately. Anyone on that subnet with the password can download.
On Receive enter the sender's IP and password, select an existing destination folder and click Download.
TCP port 45454 is fixed. If needed allow incoming traffic on the sender for your private network only.
Do not forward the port. A failed handshake ends the share. Click Start sharing to try again.
A matching destination name is refused. Keep the source unchanged until completion.

## Behaviour and limits
Private IPv4 only (10/8, 172.16/12 and 192.168/16), same interface subnet at both ends, outgoing TTL 1.
Bridged VPNs and virtual adapters can appear local. Avoid untrusted networks and network shares.
TLS 1.2 ECDHE-PSK with ChaCha20-Poly1305, PBKDF2-HMAC-SHA256 (600000 rounds, fixed protocol label).
Use a long random password. No independent security audit. No password recovery, accounts or history.
A 256 KiB application buffer streams data to a new .wiredrop-*.part directory inside the destination.
SHA-256 verification precedes final rename. Cancellation removes staging data when possible.
A crash may leave a partial directory. Check it before deleting. No resume. Allow extra disk space for metadata.
No symlinks, junctions or special files. Portable names only, maximum 64 levels and 1 million entries.
Old Windows path lengths and filesystem limits such as FAT32 still apply. File permissions and dates are not copied.

## Build on Linux
Use GCC with C++17, GNU Make, tar, gzip and bzip2. For Linux install FLTK 1.3 development files
and X11 development libraries, then run bash build.sh linux. The Linux tests use a temporary directory.
For Windows use POSIX-thread MinGW-w64 x86_64 and bash build.sh windows.
Outputs are in build-linux or build-windows. The supplied Linux executable uses Debian 13 FLTK 1.3.11,
X11 or XWayland and glibc 2.38+. Windows x64 targets Windows 7 SP1 and newer. No XP support.
The vendor archives contain FLTK 1.3.11 and Mbed TLS 3.6.7 sources and licence notices.
