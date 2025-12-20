#!/usr/bin/env bash
# disk_sanitize.sh — interactive Wipe/Sanitize Wizard (Debian)
#
# Best-effort “as forensically thorough as possible” within what software can realistically do.
#
# IMPORTANT WARNING (ATA Security Erase):
# - With ATA SEU/Enhanced SEU, a temporary ATA security password is set (default: "p"),
#   then an in-drive erase is started.
# - If a power loss / kernel panic / SIGKILL happens between "set-pass" and successful completion,
#   the drive may come back "locked" on next boot. Recovery is usually possible (password is known),
#   but annoying. This script provides a recovery mode: "UNLOCK/DISABLE only".
#
# IMPORTANT: Do not wipe the system disk on a running OS — boot a live USB.
set -euo pipefail
export LC_ALL=C

die(){ echo "ERROR: $*" >&2; exit 1; }
warn(){ echo "WARN:  $*" >&2; }
info(){ echo "INFO:  $*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

need_root(){ [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "Run as root (e.g. sudo ./disk_sanitize.sh)."; }

need_cmds(){
  local req=(lsblk findmnt blockdev umount wipefs dd sync awk sed grep blkid date)
  local miss=()
  for c in "${req[@]}"; do have "$c" || miss+=("$c"); done
  ((${#miss[@]}==0)) || die "Missing tools: ${miss[*]}"
}

confirm_phrase(){
  local phrase="$1" input
  echo
  echo "Final confirmation: type exactly:"
  echo "  $phrase"
  read -r -p "> " input
  [[ "$input" == "$phrase" ]] || die "Aborted."
}

menu(){
  local title="$1"; shift
  echo
  echo "=== $title ==="
  local i=1
  for opt in "$@"; do printf "  [%d] %s\n" "$i" "$opt"; i=$((i+1)); done
}

read_choice(){
  local max="$1" c
  while true; do
    read -r -p "Select [1-$max]: " c
    [[ "$c" =~ ^[0-9]+$ ]] || continue
    (( c>=1 && c<=max )) && { echo "$c"; return 0; }
  done
}

root_parent_disk(){
  local src pk
  src="$(findmnt -n -o SOURCE / 2>/dev/null || true)"
  [[ -n "$src" ]] || return 0
  pk="$(lsblk -no PKNAME "$src" 2>/dev/null || true)"
  [[ -n "$pk" ]] && { echo "/dev/$pk"; return 0; }
  [[ "$src" =~ ^/dev/ ]] && { echo "$src"; return 0; }
}

list_disks(){
  kv() {
    # extract KEY="value" from one lsblk -P line
    local key="$1" line="$2" v
    v="${line#*$key=\""}"
    [[ "$v" == "$line" ]] && { echo ""; return; }
    echo "${v%%\"*}"
  }

  lsblk -dn -e 7 -P -o NAME,SIZE,MODEL,SERIAL,ROTA,TRAN,TYPE |
  while IFS= read -r line; do
    local name size model serial rota tran type dev mps swaps in_use
    name="$(kv NAME "$line")"
    type="$(kv TYPE "$line")"
    [[ "$type" == "disk" ]] || continue

    size="$(kv SIZE "$line")"
    model="$(kv MODEL "$line")"
    serial="$(kv SERIAL "$line")"
    rota="$(kv ROTA "$line")"
    tran="$(kv TRAN "$line")"

    dev="/dev/$name"

    # aggregate all mountpoints below the disk (partitions, dm-crypt, etc.)
    mps="$(lsblk -ln "$dev" -o MOUNTPOINTS 2>/dev/null | awk 'NF{printf "%s%s", (c++?",":""), $0} END{print ""}')"

    # include swap partitions below the disk
    swaps="$(swap_children "$dev" 2>/dev/null | awk 'NF{printf "%s%s", (c++?",":""), $0} END{print ""}')"
    [[ -n "$swaps" ]] && mps="${mps:+$mps,}[SWAP:$swaps]"

    in_use="no"; [[ -n "$mps" ]] && in_use="yes"
    [[ -z "$mps" ]] && mps="-"
    [[ -z "$serial" ]] && serial="-"

    printf "%-6s %-7s %-30.30s %-18.18s %-4s %-6s %-4s %-5s %s\n" \
      "$name" "$size" "$model" "$serial" "$rota" "$tran" "$type" "$in_use" "$mps"
  done
}

mounted_children(){
  local dev="$1"
  lsblk -ln "$dev" -o NAME,MOUNTPOINT | awk 'NF==2{print "/dev/"$1" -> "$2}'
}

swap_children(){
  local dev="$1"
  have swapon || return 0
  swapon --noheadings --raw --show=NAME 2>/dev/null | while read -r s; do
    [[ -z "$s" ]] && continue
    local pk
    pk="$(lsblk -no PKNAME "$s" 2>/dev/null || true)"
    [[ -n "$pk" && "/dev/$pk" == "$dev" ]] && echo "$s"
  done
}

try_unmount_all(){
  local dev="$1"
  if have swapoff && have swapon; then
    while read -r s; do
      [[ -z "$s" ]] && continue
      warn "swapoff: $s"
      swapoff "$s" || die "swapoff $s failed."
    done < <(swap_children "$dev" || true)
  fi
  while read -r name mp; do
    [[ -n "${mp:-}" ]] || continue
    warn "umount: /dev/$name ($mp)"
    umount "/dev/$name" || die "umount /dev/$name failed (busy?)."
  done < <(lsblk -ln "$dev" -o NAME,MOUNTPOINT | awk 'NF==2{print $1" "$2}')
}

has_active_holders(){
  lsblk -ln "$1" -o TYPE | grep -Eq 'crypt|lvm|raid|mpath'
}

wipefs_zap(){
  local dev="$1"
  info "wipefs -a (remove known signatures)"
  wipefs -a "$dev" || true
  while read -r p; do
    [[ -n "$p" ]] || continue
    wipefs -a "/dev/$p" || true
  done < <(lsblk -ln "$dev" -o NAME | tail -n +2)
  if have sgdisk; then
    info "sgdisk --zap-all (remove GPT/MBR)"
    sgdisk --zap-all "$dev" || true
  fi
}

overwrite_zero(){
  local dev="$1" bs="${2:-16M}"
  info "1× full overwrite with zeros (dd, bs=$bs)"
  dd if=/dev/zero of="$dev" bs="$bs" conv=fdatasync status=progress
}

# --------------------------
# Optional Logging (Audit)
# --------------------------
LOG_FILE=""
maybe_enable_logging(){
  local ts; ts="$(date +%Y%m%d_%H%M%S)"
  read -r -p "Write a session log to /tmp (auditability; leaves a file behind)? [y/N]: " yn
  if [[ "${yn,,}" == "y" ]]; then
    LOG_FILE="/tmp/disk_sanitize_${ts}.log"
    exec > >(tee -a "$LOG_FILE") 2>&1
    info "Logging enabled: $LOG_FILE"
  fi
}

# --------------------------
# ATA / hdparm helpers
# --------------------------
hdparm_version(){
  have hdparm || return 1
  hdparm -V 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i ~ /^[0-9]+\.[0-9]+/) {print $i; exit}}'
}

ver_ge_954(){
  local v="${1:-}"
  [[ -n "$v" ]] || return 1
  awk -v v="$v" 'BEGIN{
    split(v,a,"."); maj=a[1]; min=a[2];
    if (maj>9) exit 0;
    if (maj<9) exit 1;
    if (min>=54) exit 0;
    exit 1
  }'
}

hdparm_has_sanitize(){
  have hdparm || return 1
  local v; v="$(hdparm_version || true)"
  ver_ge_954 "$v" || return 1
  hdparm --help 2>/dev/null | grep -q -- "--sanitize-status" || return 1
  return 0
}

hdparm_info(){
  have hdparm || return 1
  hdparm -I "$1" 2>/dev/null || return 1
}

hdparm_supports_security(){
  local I="$1"
  echo "$I" | grep -qi "supported:.*Security" || return 1
  return 0
}

hdparm_supports_enhanced_seu(){
  local I="$1"
  echo "$I" | grep -qi "supported:.*enhanced erase"
}

hdparm_is_locked(){
  local I="$1" line
  line="$(echo "$I" | awk '
    BEGIN{sec=0}
    tolower($0) ~ /^security:/ {sec=1}
    sec && tolower($0) ~ /(locked|not locked)/ {print tolower($0); exit}
  ')"
  echo "$line" | grep -q "locked" && ! echo "$line" | grep -q "not locked"
}

hdparm_is_frozen(){
  # FIX: must not treat "not frozen" as frozen
  local I="$1" line
  line="$(echo "$I" | awk '
    BEGIN{sec=0}
    tolower($0) ~ /^security:/ {sec=1}
    sec && tolower($0) ~ /frozen/ {print tolower($0); exit}
  ')"
  [[ -z "$line" ]] && return 1
  echo "$line" | grep -q "not frozen" && return 1
  echo "$line" | grep -q "frozen" && return 0
  return 1
}

hdparm_maybe_sanitize_supported_hint(){
  # Heuristic: there is no stable single line; look for "sanitize" anywhere in IDENTIFY output.
  local I="$1"
  echo "$I" | grep -qi "sanitize"
}

show_security_block(){
  local dev="$1"
  have hdparm || return 0
  local I; I="$(hdparm_info "$dev" || true)"
  [[ -n "$I" ]] || return 0
  echo
  echo "---- hdparm -I (Security excerpt) ----"
  echo "$I" | awk '
    BEGIN{sec=0}
    /^Security:/ {sec=1}
    sec {print}
    sec && NF==0 {exit}
  '
  echo "--------------------------------------"
}

show_audit_summary(){
  local dev="$1"
  echo
  echo "==== Audit Summary ===="
  echo "Device: $dev"
  lsblk -dn -o NAME,SIZE,MODEL,SERIAL,ROTA,TRAN "$dev" 2>/dev/null || true
  if have hdparm && hdparm_info "$dev" >/dev/null 2>&1; then
    local I; I="$(hdparm_info "$dev")"
    echo
    echo "hdparm -V: $(hdparm_version || echo '?')"
    echo
    echo "Identify (excerpt):"
    echo "$I" | awk '
      BEGIN{p=0}
      /^Model Number:/ || /^Device Model:/ || /^Serial Number:/ || /^Firmware Revision:/ {print}
    '
    echo
    echo "Time estimates / hints (if present):"
    echo "$I" | grep -iE "erase time|sanitize" || true
    show_security_block "$dev"
  else
    echo "hdparm -I: unavailable / no passthrough."
  fi
  if hdparm_has_sanitize; then
    echo
    echo "Sanitize status (if supported):"
    hdparm --sanitize-status "$dev" 2>/dev/null || true
  fi
  echo "======================="
}

# Trap/Cleanup to reduce lock risk on user-abort (NOT against powerloss/SIGKILL)
ATA_PW="p"
ATA_PW_SET=0
ATA_DEV=""

cleanup_ata(){
  if (( ATA_PW_SET==1 )) && [[ -n "$ATA_DEV" ]] && have hdparm; then
    warn "Cleanup: attempting ATA UNLOCK/DISABLE (reduces risk of a locked drive after abort)."
    hdparm --user-master u --security-unlock "$ATA_PW" "$ATA_DEV" >/dev/null 2>&1 || true
    hdparm --user-master u --security-disable "$ATA_PW" "$ATA_DEV" >/dev/null 2>&1 || true
  fi
}
trap cleanup_ata EXIT

with_interrupt_guard(){
  local old_int old_term
  old_int="$(trap -p INT || true)"
  old_term="$(trap -p TERM || true)"
  trap 'warn "Interrupt ignored (critical ATA phase). Power-loss remains unhandled.";' INT
  trap 'warn "TERM ignored (critical ATA phase).";' TERM

  "$@"
  local rc=$?

  eval "$old_int" 2>/dev/null || trap - INT
  eval "$old_term" 2>/dev/null || trap - TERM
  return $rc
}

ata_unlock_disable_only(){
  local dev="$1"
  have hdparm || die "hdparm is missing."
  local pw
  read -r -p "ATA password for UNLOCK/DISABLE [Default: p]: " pw
  pw="${pw:-p}"
  ATA_DEV="$dev"; ATA_PW="$pw"; ATA_PW_SET=0

  info "Recovery: UNLOCK/DISABLE only on $dev"
  show_audit_summary "$dev"
  confirm_phrase "RECOVER $dev"

  hdparm --user-master u --security-unlock "$pw" "$dev" || warn "UNLOCK failed."
  hdparm --user-master u --security-disable "$pw" "$dev" || warn "DISABLE failed."
  info "Recovery finished (best-effort)."
  show_security_block "$dev"
}

hdparm_security_erase(){
  local dev="$1" enhanced="$2"  # yes|no
  have hdparm || die "hdparm is missing (apt install hdparm)."

  local I; I="$(hdparm_info "$dev")" || die "hdparm -I failed (no ATA passthrough? USB bridge?)."
  hdparm_supports_security "$I" || die "ATA Security Feature Set not supported."
  hdparm_is_frozen "$I" && die "Device is 'frozen'. Fix: real power-cycle / suspend-resume in the right setup."
  if hdparm_is_locked "$I"; then
    warn "Drive reports 'locked'. Secure erase may fail; a different password may already be set."
  fi

  show_audit_summary "$dev"

  ATA_DEV="$dev"
  ATA_PW="p"
  ATA_PW_SET=1

  info "Setting temporary ATA security password (p)"
  with_interrupt_guard hdparm --user-master u --security-set-pass "$ATA_PW" "$dev"

  if [[ "$enhanced" == "yes" ]]; then
    info "Starting ATA ENHANCED SECURITY ERASE UNIT (do not interrupt)"
    with_interrupt_guard hdparm --user-master u --security-erase-enhanced "$ATA_PW" "$dev"
  else
    info "Starting ATA SECURITY ERASE UNIT (do not interrupt)"
    with_interrupt_guard hdparm --user-master u --security-erase "$ATA_PW" "$dev"
  fi

  ATA_PW_SET=0
  info "ATA Security Erase finished (return code OK)."
  show_security_block "$dev"
}

hdparm_sanitize_status(){
  hdparm --sanitize-status "$1" 2>&1
}

poll_hdparm_sanitize(){
  local dev="$1"
  info "Polling: hdparm --sanitize-status (every 60s) ..."
  while true; do
    local out state prog
    out="$(hdparm_sanitize_status "$dev" || true)"
    state="$(echo "$out" | sed -n 's/^[[:space:]]*State:[[:space:]]*/State: /p' | head -n1)"
    prog="$(echo "$out"  | sed -n 's/^[[:space:]]*Progress:[[:space:]]*/Progress: /p' | head -n1)"
    [[ -n "$state" ]] && echo "$state"
    [[ -n "$prog"  ]] && echo "$prog"
    echo "$out" | grep -qiE 'State:.*(idle|complete|completed|successful|success)' && break
    sleep 60
  done
}

hdparm_sanitize_run(){
  local dev="$1" mode="$2"  # block|crypto|overwrite
  hdparm_has_sanitize || die "hdparm SANITIZE is not available (hdparm >= 9.54 required)."

  show_audit_summary "$dev"

  case "$mode" in
    crypto)
      info "Starting ATA SANITIZE: CRYPTO SCRAMBLE"
      hdparm --yes-i-know-what-i-am-doing --sanitize-crypto-scramble "$dev"
      ;;
    block)
      info "Starting ATA SANITIZE: BLOCK ERASE"
      hdparm --yes-i-know-what-i-am-doing --sanitize-block-erase "$dev"
      ;;
    overwrite)
      info "Starting ATA SANITIZE: OVERWRITE"
      hdparm --yes-i-know-what-i-am-doing --sanitize-overwrite "$dev"
      ;;
    *) die "Unknown SANITIZE mode: $mode" ;;
  esac

  read -r -p "Wait until completion (poll via --sanitize-status)? [Y/n]: " yn
  if [[ -z "$yn" || "${yn,,}" == "y" ]]; then
    poll_hdparm_sanitize "$dev"
  else
    warn "Sanitize may still be running. Check: hdparm --sanitize-status $dev"
  fi

  info "Sanitize status after:"
  hdparm_sanitize_status "$dev" || true
}

# --------------------------
# blkdiscard helpers
# --------------------------
blkdiscard_has_secure(){
  have blkdiscard || return 1
  blkdiscard --help 2>/dev/null | grep -q -- "--secure" || return 1
  return 0
}

do_blkdiscard(){
  have blkdiscard || die "blkdiscard is missing (util-linux)."
  info "blkdiscard (normal)"
  blkdiscard -f "$1"
}

do_blkdiscard_secure(){
  blkdiscard_has_secure || die "blkdiscard --secure is not available."
  info "blkdiscard --secure (if supported by the device)"
  blkdiscard --secure -f "$1"
}

# --------------------------
# SCSI sanitize helpers (sg3_utils)
# --------------------------
sg_sanitize_run(){
  have sg_sanitize || die "sg_sanitize is missing (apt install sg3-utils)."
  local dev="$1" mode="$2"  # block|crypto|overwrite_zero
  case "$mode" in
    crypto)         info "SCSI SANITIZE: CRYPTO ERASE";    sg_sanitize --crypto --wait "$dev" ;;
    block)          info "SCSI SANITIZE: BLOCK ERASE";     sg_sanitize --block --wait "$dev" ;;
    overwrite_zero) info "SCSI SANITIZE: OVERWRITE zero";  sg_sanitize --overwrite --zero --wait "$dev" ;;
    *) die "Unknown sg_sanitize mode: $mode" ;;
  esac
}

# --------------------------
# LUKS Crypto-Erase helpers
# --------------------------
luks_partitions_on_disk(){
  local dev="$1" parts=()
  while read -r name type; do
    [[ "$type" == "part" ]] || continue
    local p="/dev/$name"
    local t; t="$(blkid -o value -s TYPE "$p" 2>/dev/null || true)"
    [[ "$t" == "crypto_LUKS" ]] && parts+=("$p")
  done < <(lsblk -ln "$dev" -o NAME,TYPE)
  printf "%s\n" "${parts[@]}"
}

crypto_erase_luks(){
  have cryptsetup || die "cryptsetup is missing (apt install cryptsetup)."
  local luksdev="$1"
  warn "Crypto-erase: deletes LUKS keyslots (does NOT overwrite the data area)."
  confirm_phrase "CRYPTOERASE $luksdev"
  cryptsetup erase "$luksdev"
  info "cryptsetup erase finished."
}

detect_props(){
  local dev="$1"
  local rota tran model size
  rota="$(lsblk -dn -o ROTA "$dev" 2>/dev/null | tr -d ' ')"
  tran="$(lsblk -dn -o TRAN "$dev" 2>/dev/null | tr -d ' ')"
  model="$(lsblk -dn -o MODEL "$dev" 2>/dev/null | sed 's/[[:space:]]\+/ /g' | sed 's/^ *//;s/ *$//')"
  size="$(lsblk -dn -o SIZE "$dev" 2>/dev/null | tr -d ' ')"
  echo "${size:-?}|${model:-?}|${rota:-?}|${tran:-?}"
}

main(){
  need_root
  need_cmds
  maybe_enable_logging

  echo "disk_sanitize.sh — Wipe/Sanitize Wizard (Debian)"
  echo "Recommended packages: util-linux hdparm gdisk sg3-utils cryptsetup"
  echo

  local rootdisk; rootdisk="$(root_parent_disk || true)"

  menu "Mode" \
    "Sanitize/Wipe (Wizard)" \
    "Recovery: ATA UNLOCK/DISABLE only (if drive is locked)" \
    "Info/Audit only (no changes)"
  local modec mode
  modec="$(read_choice 3)"
  case "$modec" in
    1) mode="wipe" ;;
    2) mode="recovery" ;;
    3) mode="info" ;;
  esac

  info "Detected disks:"
  echo "NAME   SIZE    MODEL                          SERIAL             ROTA TRAN   TYPE INUSE  MOUNTPOINTS"
  list_disks
  echo

  mapfile -t disks < <(lsblk -d -e 7 -o NAME,TYPE | awk '$2=="disk"{print "/dev/"$1}')
  ((${#disks[@]}>=1)) || die "No disks found."

  menu "Select target device" "${disks[@]}"
  local c dev; c="$(read_choice "${#disks[@]}")"; dev="${disks[$((c-1))]}"

  if [[ "$(basename "$dev")" == nvme* ]]; then
    die "NVMe is not implemented here. Use nvme-cli (sanitize/format)."
  fi

  local props size model rota tran
  props="$(detect_props "$dev")"
  IFS="|" read -r size model rota tran <<<"$props"

  echo
  echo "Target: $dev"
  echo "Size:   $size"
  echo "Model:  $model"
  echo "ROTA:   $rota   (1=HDD, 0=SSD/Flash)"
  echo "TRAN:   $tran   (sata/usb/...)"
  echo

  if [[ -n "${rootdisk:-}" && "$dev" == "$rootdisk" ]]; then
    die "Very likely the system disk ($dev). Boot from a live USB and run again."
  fi

  if [[ "$mode" == "info" ]]; then
    show_audit_summary "$dev"
    exit 0
  fi

  if [[ "$mode" == "recovery" ]]; then
    ata_unlock_disable_only "$dev"
    exit 0
  fi

  # wipe-mode: unmount/swapoff + mapper checks
  local mnt; mnt="$(mounted_children "$dev" || true)"
  if [[ -n "$mnt" ]]; then
    warn "Active mounts:"
    echo "$mnt"
    echo
    read -r -p "Try to unmount everything & swapoff? [y/N]: " yn
    [[ "${yn,,}" == "y" ]] || die "Aborted."
    try_unmount_all "$dev"
  fi
  has_active_holders "$dev" && die "Active mappers (crypt/lvm/raid) below $dev. Close them and try again."

  local cls
  if [[ "$rota" == "1" && "$tran" == "sata" ]]; then cls="sata_hdd"
  elif [[ "$rota" == "0" && "$tran" == "sata" ]]; then cls="sata_ssd"
  else cls="usb_or_bridge"
  fi

  echo
  case "$cls" in
    sata_hdd) info "Class: SATA HDD (direct).";;
    sata_ssd) info "Class: SATA SSD (direct).";;
    usb_or_bridge) warn "Class: USB/bridge. AUTO tries ATA first (if passthrough works), otherwise SCSI/Discard best-effort." ;;
  esac

  mapfile -t luks_parts < <(luks_partitions_on_disk "$dev" || true)

  local opts=() tags=()

  opts+=("AUTO (strongly preferred): SSD => ATA SANITIZE crypto->block->overwrite; HDD => Enhanced SEU; USB/bridge => try ATA first, otherwise SCSI SANITIZE/secure discard best-effort")
  tags+=("auto")

  if hdparm_has_sanitize; then
    opts+=("ATA SANITIZE: Crypto Scramble (hdparm)")
    tags+=("ata_sanitize_crypto")
    opts+=("ATA SANITIZE: Block Erase (hdparm)")
    tags+=("ata_sanitize_block")
    opts+=("ATA SANITIZE: Overwrite (hdparm)")
    tags+=("ata_sanitize_overwrite")
  fi

  if have hdparm && hdparm_info "$dev" >/dev/null 2>&1; then
    opts+=("ATA Enhanced Secure Erase Unit (hdparm)")
    tags+=("ata_eseu")
    opts+=("ATA Secure Erase Unit (hdparm)")
    tags+=("ata_seu")
  fi

  if have sg_sanitize; then
    opts+=("SCSI SANITIZE: Crypto Erase (sg_sanitize)")
    tags+=("scsi_crypto")
    opts+=("SCSI SANITIZE: Block Erase (sg_sanitize)")
    tags+=("scsi_block")
    opts+=("SCSI SANITIZE: Overwrite Zero (sg_sanitize)")
    tags+=("scsi_overwrite_zero")
  fi

  if have blkdiscard; then
    opts+=("blkdiscard --secure (if supported)")
    tags+=("discard_secure")
    opts+=("blkdiscard (normal)")
    tags+=("discard")
  fi

  opts+=("1× dd zeros (full) — HDD fallback; SSD/Flash: NOT forensically reliable (only if nothing else works)")
  tags+=("dd_zero")

  if ((${#luks_parts[@]}>=1)) && have cryptsetup; then
    opts+=("Crypto-erase: delete LUKS keyslots (cryptsetup erase)")
    tags+=("crypto_erase")
  fi

  opts+=("Metadata only (wipefs/sgdisk) — NOT forensically secure")
  tags+=("meta_only")

  opts+=("Abort")
  tags+=("abort")

  menu "Wipe method" "${opts[@]}"
  local mc sel; mc="$(read_choice "${#opts[@]}")"; sel="${tags[$((mc-1))]}"

  read -r -p "Post-step: run wipefs/sgdisk? [Y/n]: " post
  local do_post="yes"; [[ -n "$post" && "${post,,}" == "n" ]] && do_post="no"

  confirm_phrase "WIPE $dev"

  case "$sel" in
    auto)
      # AUTO: on USB/bridge, try ATA first (SAT passthrough), otherwise SCSI/Discard.
      if have hdparm && hdparm_info "$dev" >/dev/null 2>&1; then
        local I; I="$(hdparm_info "$dev")"
        warn "AUTO: ATA passthrough via hdparm -I seems to work (possible even via some bridges)."
        # SSD-like: prefer sanitize; HDD-like: prefer enhanced SEU
        if [[ "$rota" == "0" ]]; then
          if hdparm_has_sanitize && hdparm_maybe_sanitize_supported_hint "$I"; then
            hdparm_sanitize_run "$dev" crypto || hdparm_sanitize_run "$dev" block || hdparm_sanitize_run "$dev" overwrite
          elif hdparm_supports_security "$I"; then
            if hdparm_supports_enhanced_seu "$I"; then hdparm_security_erase "$dev" yes
            else hdparm_security_erase "$dev" no
            fi
          else
            warn "AUTO: ATA works, but neither SANITIZE hints nor Security Erase support is detectable."
            # fall through
          fi
        else
          if hdparm_supports_security "$I" && ! hdparm_is_frozen "$I"; then
            if hdparm_supports_enhanced_seu "$I"; then hdparm_security_erase "$dev" yes
            else hdparm_security_erase "$dev" no
            fi
          else
            warn "AUTO: ATA Security Erase not possible/supported (or frozen)."
            # fall through
          fi
        fi
      fi

      # If ATA did not run/work: SCSI/Discard best-effort (especially USB)
      if have sg_sanitize; then
        sg_sanitize_run "$dev" crypto || sg_sanitize_run "$dev" block || sg_sanitize_run "$dev" overwrite_zero || true
      fi
      if have blkdiscard; then
        if blkdiscard_has_secure; then do_blkdiscard_secure "$dev" || do_blkdiscard "$dev" || true
        else do_blkdiscard "$dev" || true
        fi
      fi

      # SATA SSD: no dd fallback in AUTO (manual only)
      if [[ "$cls" == "sata_ssd" ]]; then
        info "AUTO (SATA SSD): no dd fallback was used."
      fi
      ;;
    ata_sanitize_crypto)    hdparm_sanitize_run "$dev" crypto ;;
    ata_sanitize_block)     hdparm_sanitize_run "$dev" block ;;
    ata_sanitize_overwrite) hdparm_sanitize_run "$dev" overwrite ;;
    ata_eseu)
      I="$(hdparm_info "$dev" || true)"; [[ -n "$I" ]] || die "hdparm -I failed."
      hdparm_supports_enhanced_seu "$I" || die "Enhanced Secure Erase is not reported as supported."
      hdparm_security_erase "$dev" yes
      ;;
    ata_seu) hdparm_security_erase "$dev" no ;;
    scsi_crypto)         sg_sanitize_run "$dev" crypto ;;
    scsi_block)          sg_sanitize_run "$dev" block ;;
    scsi_overwrite_zero) sg_sanitize_run "$dev" overwrite_zero ;;
    discard_secure)      do_blkdiscard_secure "$dev" ;;
    discard)             do_blkdiscard "$dev" ;;
    dd_zero)
      if [[ "$cls" != "sata_hdd" ]]; then
        warn "SSD/Flash: dd overwrite is NOT forensically reliable."
        confirm_phrase "I ACCEPT SSD/FLASH RISK $dev"
      fi
      overwrite_zero "$dev" "16M"
      ;;
    crypto_erase)
      ((${#luks_parts[@]}>=1)) || die "No LUKS partitions found."
      menu "Select LUKS partition (crypto-erase)" "${luks_parts[@]}"
      local lc lp; lc="$(read_choice "${#luks_parts[@]}")"; lp="${luks_parts[$((lc-1))]}"
      crypto_erase_luks "$lp"
      ;;
    meta_only)
      info "Metadata-only: not forensically secure."
      ;;
    abort) die "Aborted." ;;
    *) die "Unknown selection." ;;
  esac

  [[ "$do_post" == "yes" ]] && wipefs_zap "$dev"

  sync
  echo
  info "Done: $dev"
  if [[ -n "$LOG_FILE" ]]; then
    info "Log: $LOG_FILE"
  fi
  info "Recommendation: unplug/replug the device; then re-partition/format."
}

main "$@"
