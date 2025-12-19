# disk_sanitize.sh

Interactive, best-effort disk sanitization wizard for Debian/Linux. It prioritizes **drive/firmware-level sanitize/erase commands** (ATA SANITIZE, ATA Secure Erase) over host-based overwrites (`dd`) where possible.

## Scope and guarantees

This script is **best-effort**. It can get very close to “forensically thorough” for **SATA drives directly attached to a SATA controller** *if* the relevant commands are actually executed on the drive (passthrough works). For **USB flash devices**, results vary widely and “success” is harder to guarantee or verify.

## Supported methods (high level)

* **ATA SANITIZE (preferred for SATA SSDs)**
  Tries `crypto -> block -> overwrite` where supported (via `hdparm`).
* **ATA Secure Erase Unit / Enhanced Secure Erase Unit**
  Drive-internal erase for SATA HDD/SSD (via `hdparm`).
* **SCSI SANITIZE (USB/bridge best-effort)**
  Uses `sg_sanitize` where devices/bridges implement it correctly.
* **Secure discard / discard**
  Uses `blkdiscard --secure` if available, otherwise `blkdiscard`.
* **Fallback overwrite (HDD best-effort)**
  `dd if=/dev/zero` (not reliable for SSD/flash due to wear-leveling/overprovisioning).
* **Crypto-erase for LUKS**
  `cryptsetup erase` removes LUKS keyslots (does not overwrite data blocks).

## Critical warning: ATA “set password” lock risk

ATA Secure Erase requires setting a temporary ATA security password (default: `p`). If the system loses power or crashes **after `--security-set-pass` but before erase completion**, the drive may come back **locked** on next boot. Recovery is usually possible (password is known), but disruptive.

The script includes a **Recovery mode**: **ATA UNLOCK/DISABLE only**.

## Requirements

Debian packages (recommended):

* `util-linux` (lsblk, blkdiscard, etc.)
* `hdparm`
* `gdisk` (for `sgdisk`, optional)
* `sg3-utils` (for `sg_sanitize`, optional but recommended for USB/bridge attempts)
* `cryptsetup` (optional, for LUKS crypto-erase)

Install:

* `sudo apt update`
* `sudo apt install util-linux hdparm gdisk sg3-utils cryptsetup`

## Usage

1. **Boot from a live USB** if you intend to wipe an internal/system disk.
2. Run:

   * `chmod +x disk_sanitize.sh`
   * `sudo ./disk_sanitize.sh`
3. Choose one of:

   * **Sanitize/Wipe (Wizard)**
   * **Recovery: ATA UNLOCK/DISABLE only**
   * **Info/Audit only** (no changes)

Optional: you can enable a session log in `/tmp` for auditability (note: it leaves a file behind).

## Practical notes

* **Best results**: SATA drives connected directly to a SATA controller (not via USB adapters).
* **USB/bridges**: may claim success while not actually performing a true sanitize at the controller level. Treat outcomes as best-effort unless you have device-specific evidence.
* After completion: **unplug/replug** the device, then re-partition and format as needed.
