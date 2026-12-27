#!/usr/bin/env bash
# kali-guard: read-only security audit for Kali Linux
set -uo pipefail
export LC_ALL=C
umask 077

OUT_DIR="./reports"
OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
PASS=0 WARN=0 FAIL=0
RESULTS=()

usage() { echo "Usage: sudo $0 [-o report_dir] [-h]"; }

while getopts "o:h" opt; do
  case $opt in
    o) OUT_DIR=$OPTARG ;;
    h) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

grep -qx 'ID=kali' "$OS_RELEASE" 2>/dev/null || { echo "Error: this tool runs only on Kali Linux." >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [[ $EUID -eq 0 ]]; }

report() { # status, message
  local color
  case $1 in
    PASS) color=32; ((PASS++)) ;;
    WARN) color=33; ((WARN++)) ;;
    FAIL) color=31; ((FAIL++)) ;;
    *)    color=36 ;;
  esac
  printf '\e[%sm[%s]\e[0m %s\n' "$color" "$1" "$2"
  RESULTS+=("$1|$2")
}

section() {
  printf '\n\e[1m== %s ==\e[0m\n' "$1"
  RESULTS+=("HEAD|$1")
}

check_accounts() {
  section "User accounts"
  local extra empty
  extra=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd | paste -sd' ')
  if [[ -n $extra ]]; then report FAIL "Extra UID 0 accounts: $extra"
  else report PASS "Only root has UID 0"; fi

  if ! is_root; then report INFO "Empty password check skipped (needs sudo)"; return; fi
  empty=$(awk -F: '$2 == "" {print $1}' /etc/shadow | paste -sd' ')
  if [[ -n $empty ]]; then report FAIL "Accounts with empty password: $empty"
  else report PASS "No empty passwords"; fi
}

check_ssh() {
  section "SSH"
  if ! have sshd; then report INFO "SSH server not installed"; return; fi
  if ! is_root; then report INFO "SSH check skipped (needs sudo)"; return; fi
  local cfg
  if ! cfg=$(sshd -T 2>/dev/null); then report INFO "Could not read SSH config"; return; fi
  if grep -qx 'permitrootlogin yes' <<<"$cfg"; then report FAIL "Root login over SSH is allowed"
  else report PASS "Root password login over SSH is blocked"; fi
  if grep -qx 'passwordauthentication yes' <<<"$cfg"; then report WARN "Password authentication is on; prefer SSH keys"
  else report PASS "Password authentication is off"; fi
}

check_firewall() {
  section "Firewall"
  if ! is_root; then report INFO "Firewall check skipped (needs sudo)"; return; fi
  if have ufw && grep -q '^Status: active' < <(ufw status 2>/dev/null); then report PASS "UFW is active"
  elif have nft && grep -Eq 'drop|reject' < <(nft list ruleset 2>/dev/null); then report PASS "nftables has blocking rules"
  elif have iptables && grep -Eq 'DROP|REJECT' < <(iptables -S 2>/dev/null); then report PASS "iptables has blocking rules"
  else report WARN "No active firewall rules found"; fi
}

check_ports() {
  section "Listening ports"
  if ! have ss; then report INFO "'ss' not found"; return; fi
  local exposed line
  exposed=$(ss -tulnH | awk '$5 !~ /^(127\.|\[::1\])/ {print $1, $5}' | sort -u)
  if [[ -z $exposed ]]; then report PASS "No ports exposed beyond localhost"; return; fi
  while IFS= read -r line; do report WARN "Exposed: $line"; done <<<"$exposed"
}

check_files() {
  section "File permissions"
  local mode writable f unknown=()
  mode=$(stat -c %a /etc/shadow)
  if (( (8#$mode & 8#007) == 0 )); then report PASS "/etc/shadow is not open to others (mode $mode)"
  else report FAIL "/etc/shadow is open to others (mode $mode)"; fi

  writable=$(find /etc -xdev -type f -perm -0002 2>/dev/null)
  if [[ -z $writable ]]; then report PASS "No world-writable files in /etc"
  else while IFS= read -r f; do report FAIL "World-writable: $f"; done <<<"$writable"; fi

  # SUID files that no installed package owns deserve a closer look
  while IFS= read -r -d '' f; do
    dpkg -S "$f" >/dev/null 2>&1 || dpkg -S "${f#/usr}" >/dev/null 2>&1 || unknown+=("$f")
  done < <(find /usr /opt /home /tmp -xdev -type f -perm -4000 -print0 2>/dev/null)
  if (( ${#unknown[@]} == 0 )); then report PASS "All SUID files found belong to packages"
  else for f in "${unknown[@]}"; do report WARN "SUID file not from a package: $f"; done; fi
}

check_logins() {
  section "Failed SSH logins (last 24 hours)"
  if ! is_root || ! have journalctl; then report INFO "Skipped (needs sudo and journalctl)"; return; fi
  local top count ip
  top=$(journalctl --since "24 hours ago" --no-pager -q _COMM=sshd + _COMM=sshd-session 2>/dev/null |
        grep 'Failed password' | grep -oP 'from \K\S+(?= port)' | sort | uniq -c | sort -rn | head -5)
  if [[ -z $top ]]; then report PASS "No failed SSH password logins found"; return; fi
  while read -r count ip; do
    if (( count >= 5 )); then report FAIL "Possible brute force: $ip ($count attempts)"
    else report WARN "$ip had $count failed attempt(s)"; fi
  done <<<"$top"
}

html_escape() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }

write_reports() {
  local stamp base total score entry status msg
  stamp=$(date +%Y%m%d-%H%M%S)
  mkdir -p "$OUT_DIR" || exit 1
  base="$OUT_DIR/kali-guard-$stamp"
  total=$((PASS + WARN + FAIL))
  score=$(( total ? PASS * 100 / total : 0 ))

  {
    echo "kali-guard report - $(hostname) - $(date)"
    echo "Score: $score/100 (PASS=$PASS WARN=$WARN FAIL=$FAIL)"
    for entry in "${RESULTS[@]}"; do
      status=${entry%%|*} msg=${entry#*|}
      if [[ $status == HEAD ]]; then printf '\n== %s ==\n' "$msg"
      else echo "[$status] $msg"; fi
    done
  } > "$base.txt"

  {
    echo '<!DOCTYPE html><meta charset="utf-8"><title>kali-guard report</title>'
    echo '<style>body{font-family:sans-serif;max-width:800px;margin:2em auto}.PASS{color:green}.WARN{color:#b36b00}.FAIL{color:#c00}.INFO{color:#06c}</style>'
    echo "<h1>kali-guard report</h1><p>Score: <b>$score/100</b> | PASS $PASS | WARN $WARN | FAIL $FAIL</p>"
    for entry in "${RESULTS[@]}"; do
      status=${entry%%|*}
      msg=$(html_escape <<<"${entry#*|}")
      if [[ $status == HEAD ]]; then echo "<h2>$msg</h2>"
      else echo "<p class=\"$status\">[$status] $msg</p>"; fi
    done
  } > "$base.html"

  # let the user who ran sudo open the reports
  [[ -n ${SUDO_USER:-} ]] && chown "$SUDO_USER" "$OUT_DIR" "$base".{txt,html}
  printf '\nScore: %s/100\nReports: %s.txt and %s.html\n' "$score" "$base" "$base"
}

check_accounts
check_ssh
check_firewall
check_ports
check_files
check_logins
write_reports
