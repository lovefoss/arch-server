#!/usr/bin/env bash
#
# hardened_arch-mail v1.0
#
# Installs a mail server on a server that was set up with hardened_arch-server. It is the counterpart of
# emailwiz by Luke Smith (https://github.com/LukeSmithxyz/emailwiz) for this hardened Arch Linux. Run it
# once, as root, after the reboot that finishes the hardening:
#
#   bash hardened_arch-mailv1.0.sh             asks a few questions, then does the rest on its own
#   bash hardened_arch-mailv1.0.sh --dry-run   changes nothing, only shows what it would do
#
# What it sets up, all from the official repositories:
#   - Postfix sends and receives your mail, Dovecot stores it and gives it to your mail programs
#   - OpenDKIM signs your mail, SpamAssassin sorts out spam
#   - a certificate from Let's Encrypt, renewed on its own
#
# You need a domain and access to its DNS records. The script shows the records to create and waits
# until they are there. More domains: adddomain.sh
#
# What is different from emailwiz:
#   - Mail accounts are not accounts of this server, so a mail password does not work for SSH.
#     Passwords are never written to a file, only their Argon2 hashes.
#   - Only three mail ports are open: 25, 465 and 993. The old ones 587, 110 and 995 are not needed.
#   - Every program runs in a sandbox of its own.
#   - No fail2ban: Dovecot slows down who guesses passwords, and the firewall limits the connections.
#
# You can run the script again, for example after an error. Keys, mail and passwords stay. It works with
# or without hardened_arch-services, in any order.
#
# Many settings follow GrapheneOS's own mail server, made smaller for one person:
# https://github.com/GrapheneOS/mail.grapheneos.org

set -Eeuo pipefail
export LC_ALL=C.UTF-8
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset TMOUT 2>/dev/null || true
umask 022

readonly NAME=hardened_arch-mail
readonly VERSION="1.0 (2026-12-23)"

# --- Values you may want to change ---------------------------------------------------------------

readonly MAX_MAIL_MIB=50          # the largest mail that can be sent or received

# --- Paths and state -----------------------------------------------------------------------------

readonly CONF_DIR=/etc/server-hardening           # created by hardened_arch-server
readonly ANSWERS=$CONF_DIR/mail.conf              # your answers for the next run, without passwords
readonly LOG_FILE=/var/log/server-mail.log
readonly RECORDS_FILE=/root/dns-records-mail.txt
readonly DOMAINS=/etc/postfix/domains             # adddomain.sh adds lines to these files
readonly ADDRESSES=/etc/postfix/addresses
readonly DKIM_KEY=/etc/opendkim/mail.private
BACKUP_DIR=/var/lib/server-hardening/services-backup/$(date +%Y%m%d-%H%M%S)
readonly BACKUP_DIR

DRY_RUN=0
CURRENT_STEP="Start"
LAST_COMMAND=""
WARNINGS=()

DOMAIN="" MAIL_HOST="" MAIL_ADDRESS="" MAIL_PASSWORD=""
USED_NAMES=()
IP4="" IP6="" HAS_IPV6=0
DKIM_RECORD=""
RECORDS=()

readonly SANDBOX="LockPersonality=yes
MemoryDenyWriteExecute=yes
PrivateDevices=yes
PrivateIPC=yes
PrivateTmp=yes
ProcSubset=pid
ProtectClock=yes
ProtectControlGroups=yes
ProtectHome=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=invisible
ProtectSystem=strict
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native"

# --- Small helpers -------------------------------------------------------------------------------

step() { CURRENT_STEP=$1; printf '\n\033[1m==> %s\033[0m\n' "$1"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    \033[32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m[warning]\033[0m %s\n' "$*"; WARNINGS+=("$*"); }
die()  { printf '\n\033[31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

on_error() {
    local code=$? line=$1 command=$2
    if (( BASH_SUBSHELL )); then exit "$code"; fi    # the main shell reports it
    trap - ERR
    if [[ ${FUNCNAME[1]} == run ]]; then line=${BASH_LINENO[1]} command=$LAST_COMMAND; fi
    printf '\n\033[31m[error]\033[0m The step "%s" failed at line %s (exit code %s):\n        %s\n' \
        "$CURRENT_STEP" "$line" "$code" "$command" >&2
    printf '        Fix the cause and run the script again. Full log: %s\n' "$LOG_FILE" >&2
    exit "$code"
}

# Runs a command, or only shows it with --dry-run.
run() {
    if (( DRY_RUN )); then
        printf '    would run:   %s\n' "$*"
        return 0
    fi
    LAST_COMMAND=$*
    "$@"
}

# write_file PATH [MODE] [OWNER:GROUP] <content : replaces a file in one step. If the file had other
# content before, that version is kept in the backup folder.
write_file() {
    local path=$1 mode=${2:-0644} owner=${3:-root:root} content
    content=$(cat; printf x)
    content=${content%x}
    if (( DRY_RUN )); then
        printf '    would write: %s (%s lines)\n' "$path" "$(printf '%s' "$content" | wc -l)"
        return 0
    fi
    mkdir -p -- "$(dirname -- "$path")"
    if [[ -e $path ]] && ! cmp -s -- "$path" <(printf '%s' "$content"); then
        install -d -m 0700 "$BACKUP_DIR"
        cp -a --parents -- "$path" "$BACKUP_DIR/"
    fi
    install -m 0600 /dev/null "$path.tmp-services"
    printf '%s' "$content" >"$path.tmp-services"
    chown "$owner" "$path.tmp-services"
    chmod "$mode" "$path.tmp-services"
    mv -fT -- "$path.tmp-services" "$path"
}

# sandbox SERVICE <settings : adds the settings and the common sandbox to a service.
sandbox() {
    { echo "[Service]"; cat; printf '%s\n' "$SANDBOX"; } |
        write_file "/etc/systemd/system/$1.service.d/50-services.conf"
}

# known FILE NAME : a value that another script has asked before, or nothing.
known() {
    # shellcheck source=/dev/null
    (. "$CONF_DIR/$1" 2>/dev/null && printf '%s' "${!2:-}") || true
}

start_service() {
    run systemctl --quiet enable "$1"
    run systemctl restart "$1"
}

ask_yn() {  # ask_yn QUESTION 1|0
    local question=$1 default=$2 answer hint='[y/N]'
    if (( default )); then hint='[Y/n]'; fi
    while true; do
        read -r -p "  $question $hint " answer || die "No answer received."
        case $answer in
            "") if (( default )); then return 0; else return 1; fi ;;
            [Yy] | [Yy][Ee][Ss]) return 0 ;;
            [Nn] | [Nn][Oo]) return 1 ;;
            *) echo "  Please answer y or n." ;;
        esac
    done
}

ask_password() {  # ask_password LABEL may-be-empty(0|1)  -> REPLY_PASSWORD
    local LC_ALL=C label=$1 optional=$2 first second printable='^[ -~]+$'
    while true; do
        read -r -s -p "  $label: " first || die "No answer received."
        echo
        if [[ -z $first ]] && (( optional )); then REPLY_PASSWORD=""; return 0; fi
        if (( ${#first} < 10 || ${#first} > 120 )); then echo "  Use 10 to 120 characters."; continue; fi
        if [[ ! $first =~ $printable ]]; then echo "  Use only plain letters, digits and symbols."; continue; fi
        read -r -s -p "  Repeat it: " second || die "No answer received."
        echo
        if [[ $first == "$second" ]]; then REPLY_PASSWORD=$first; return 0; fi
        echo "  The two entries differ."
    done
}

ask_host() {  # ask_host QUESTION DEFAULT [DOMAIN]  -> REPLY_HOST, a new name inside of DOMAIN
    local question=$1 default=$2 domain=${3:-} answer label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    while true; do
        read -r -p "  $question${default:+ [$default]}: " answer || die "No answer received."
        answer=${answer:-$default}
        answer=${answer,,}
        if [[ ! $answer =~ ^$label(\.$label)*\.[a-z][a-z0-9-]*[a-z0-9]$ ]] || (( ${#answer} > 200 )); then
            echo "  This is not a valid name. It looks like this: ${default:-example.com}"
        elif [[ -n $domain && $answer != *".$domain" ]]; then
            echo "  The name has to end with .$domain"
        elif [[ " ${USED_NAMES[*]} " == *" $answer "* ]]; then
            echo "  Something else already has this name."
        else
            USED_NAMES+=("$answer")
            REPLY_HOST=$answer
            return 0
        fi
    done
}

ask_word() {  # ask_word QUESTION DEFAULT PATTERN HINT  -> REPLY_WORD
    local answer
    while true; do
        read -r -p "  $1${2:+ [$2]}: " answer || die "No answer received."
        answer=${answer:-$2}
        if [[ $answer =~ ^$3$ ]]; then REPLY_WORD=$answer; return 0; fi
        echo "  $4"
    done
}

hash_password() {
    printf '%s' "$1" | argon2 "$(openssl rand -hex 16)" -id -t 3 -m 16 -p 1 -l 32 -e
}

usage() {  # the comment at the top of this file
    awk 'NR > 2 && !/^#/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"
}

parse_arguments() {
    while (( $# )); do
        case $1 in
            --dry-run) DRY_RUN=1 ;;
            --version) echo "$NAME $VERSION"; exit 0 ;;
            -h | --help) usage; exit 0 ;;
            *) die "Unknown option: $1 (try --help)" ;;
        esac
        shift
    done
}

# --- Checks: stop before touching anything if this server is not ready ---------------------------

preflight() {
    step "Checking this server"
    if [[ $EUID -ne 0 ]]; then die "Run this script as root."; fi
    if [[ ! -t 0 ]]; then die "Save the script to a file and run it from a terminal, it asks questions."; fi
    if [[ ! -s $CONF_DIR/kernel-params ]]; then
        die "This server was not set up with hardened_arch-server. Run that script first."
    fi
    if [[ " $(cat /proc/cmdline) " != *" $(cat "$CONF_DIR/kernel-params") "* ]] ||
       ! nft list chain inet filter new_connection &>/dev/null; then
        die "The hardening is not active yet. Reboot the server and run this script again."
    fi
    ok "The hardening is active"
    if [[ $(drill -D archlinux.org 2>/dev/null) != *"rcode: NOERROR"* ]] ||
       ! grep -qE '^nameserver (::1|127\.0\.0\.1)$' /etc/resolv.conf; then
        die "The DNS server on this machine (unbound) does not work. Look at: systemctl status unbound"
    fi
    ok "DNS"

    IP4=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p') || true
    IP6=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | sed -n 's/.* src \([23][0-9a-f:]*\).*/\1/p') || true
    if [[ $(ip -6 address show dev lo 2>/dev/null) == *::1/128* ]]; then HAS_IPV6=1; fi
    if [[ -z $IP4 ]]; then die "This server has no IPv4 address. Most mail servers and networks need one."; fi
    ok "Address: $IP4${IP6:+ and $IP6}"
}

# --- Questions: everything is asked here ---------------------------------------------------------

# The admin account from the first script.
admin_name() {
    local name=${SUDO_USER:-}
    if [[ -z $name || $name == root ]]; then name=$(getent group wheel | cut -d: -f4 | cut -d, -f1) || true; fi
    printf '%s' "${name:-root}"
}

# Asks for the domain, and for the address of the server if it is behind a router.
ask_domain() {
    local hostname guess=$DOMAIN private='^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'
    if [[ $IP4 =~ $private ]]; then
        ask_word "This server is behind a router. Its IPv4 address on the internet" "" '[0-9]+(\.[0-9]+){3}' "It looks like this: 45.9.148.10"
        IP4=$REPLY_WORD
    fi
    hostname=$(cat /etc/hostname 2>/dev/null) || true
    if [[ -z $guess && $hostname == *.*.* ]]; then guess=${hostname#*.}; fi
    if [[ -z $guess && $hostname == *.* ]]; then guess=$hostname; fi
    ask_host "Your domain" "$guess"
    DOMAIN=$REPLY_HOST
    USED_NAMES+=("www.$DOMAIN")
}

# confirm VARIABLE... : the last question. The variables are kept for the next run.
confirm() {
    echo
    if ! ask_yn "Start?" 1; then echo "  Nothing was changed."; exit 0; fi
    declare -p "$@" | sed 's/^declare -[^ ]* //' | write_file "$ANSWERS" 0600
}

ask_questions() {
    local before guess
    step "Questions (Enter accepts the value in brackets)"
    if [[ -e $ANSWERS ]]; then
        # shellcheck source=/dev/null
        . "$ANSWERS"
        info "The answers of the last run are in brackets."
    else
        DOMAIN=$(known services.conf DOMAIN)
    fi
    if (( DRY_RUN )); then info "Dry run: passwords are not asked."; fi
    USED_NAMES=("$(known services.conf SEARCH_HOST)" "$(known services.conf LOGIN_HOST)")

    before=$DOMAIN
    ask_domain
    if [[ $DOMAIN != "$before" ]]; then MAIL_HOST="" MAIL_ADDRESS=""; fi

    guess=$MAIL_HOST
    if [[ -z $guess && $(cat /etc/hostname) == *".$DOMAIN" ]]; then guess=$(cat /etc/hostname); fi
    ask_host "Name of the mail server" "${guess:-mail.$DOMAIN}" "$DOMAIN"
    MAIL_HOST=$REPLY_HOST

    guess=${MAIL_ADDRESS%@*}
    ask_word "Your mail address, the part before @$DOMAIN" "${guess:-$(admin_name)}" '[a-z0-9]([a-z0-9._-]{0,60}[a-z0-9])?' "Type only what comes before the @, with lowercase letters, digits, dots, - and _."
    MAIL_ADDRESS=$REPLY_WORD@$DOMAIN
    if (( ! DRY_RUN )); then
        if grep -qs "^$MAIL_ADDRESS:" /etc/dovecot/users; then
            ask_password "New password for $MAIL_ADDRESS (empty keeps the current one)" 1
        else
            ask_password "Password for $MAIL_ADDRESS" 0
        fi
        MAIL_PASSWORD=$REPLY_PASSWORD
    fi

    echo
    echo "  Mail server:    $MAIL_HOST"
    echo "  Your address:   $MAIL_ADDRESS"
    echo "  Open ports:     25, 465, 993 for mail, 80 for the certificate"
    echo
    echo "  The system is updated first."
    echo "  The certificate comes from Let's Encrypt. By starting you accept its terms of service:"
    echo "  https://letsencrypt.org/repository/"
    confirm DOMAIN MAIL_HOST MAIL_ADDRESS
}

start_logging() {
    if (( DRY_RUN )); then return 0; fi
    touch "$LOG_FILE"
    chmod 0600 "$LOG_FILE"
    # Keep going even if the SSH connection drops in the middle.
    trap '' HUP
    exec > >(tee -a --output-error=warn "$LOG_FILE") 2>&1
    printf '\n----- %s  %s %s -----\n' "$(date -u '+%F %T UTC')" "$NAME" "$VERSION"
}

# --- DNS records ---------------------------------------------------------------------------------

# Every mail that leaves this server is signed with this key. Its public half is a DNS record.
prepare_dkim_key() {
    if (( DRY_RUN )); then DKIM_RECORD="v=DKIM1; k=rsa; p=(the key is created in the real run)"; return 0; fi
    if [[ ! -s $DKIM_KEY ]]; then
        install -d -m 0700 "${DKIM_KEY%/*}"
        (umask 077; openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$DKIM_KEY")
    fi
    DKIM_RECORD="v=DKIM1; k=rsa; p=$(openssl pkey -in "$DKIM_KEY" -pubout -outform DER | base64 -w 0)"
}

# Each entry: need|type|name|value. The certificate needs the "first" record, the mail server needs the
# others. "extra" records can be left out.
plan_records() {
    prepare_dkim_key
    RECORDS=("first|A|$MAIL_HOST|$IP4"
             "needed|MX|$DOMAIN|10 $MAIL_HOST"
             "needed|TXT|$DOMAIN|v=spf1 mx -all"
             "needed|TXT|_dmarc.$DOMAIN|v=DMARC1; p=reject"
             "needed|TXT|mail._domainkey.$DOMAIN|$DKIM_RECORD"
             "needed|PTR|$IP4|$MAIL_HOST")
    if [[ -n $IP6 ]]; then RECORDS+=("extra|AAAA|$MAIL_HOST|$IP6" "extra|PTR|$IP6|$MAIL_HOST"); fi
}

# Prints what the DNS servers of the internet answer for a record now.
lookup() {  # lookup TYPE NAME
    local answer options=("$2" "$1")
    if [[ $1 == PTR ]]; then options=(-x "$2"); fi
    answer=$(drill "${options[@]}" 2>/dev/null) || true
    awk -v type="$1" '
        /^;; / { answer = /ANSWER SECTION/ }
        answer && $4 == type {
            sub(/^([^ \t]+[ \t]+){4}/, "")
            if (type == "TXT") { gsub(/"[ \t]+"/, ""); gsub(/"/, ""); gsub(/\\;/, ";") } else sub(/\.$/, "")
            print
        }' <<<"$answer"
}

# record_is_right TYPE NAME VALUE : also sets FOUND to the current value.
record_is_right() {
    FOUND=$(lookup "$1" "$2")
    # Other TXT records of the same name do not matter, for example the ones of search engines.
    if [[ $1 == TXT ]]; then FOUND=$(grep "^${3%%[; ]*}" <<<"$FOUND") || true; else FOUND=${FOUND,,}; fi
    # The priority of the mail server does not matter if it is the only one.
    if [[ $1 == MX ]]; then FOUND=$(sed "s/^[0-9]* ${3#* }$/$3/" <<<"$FOUND"); fi
    [[ $FOUND == "$3" ]]
}

# Compares the plan with reality. OPEN: what is missing or different. BLOCKING: Let's Encrypt could not
# reach one of the names now. It prefers IPv6, so a wrong AAAA record is as bad as a missing A record.
check_records() {
    local record need type name value
    OPEN=() UNREACHABLE=" " BLOCKING=0
    # A restart makes unbound forget old answers.
    systemctl reset-failed unbound.service 2>/dev/null || true
    systemctl restart unbound.service
    for record in "${RECORDS[@]}"; do
        IFS='|' read -r need type name value <<<"$record"
        if record_is_right "$type" "$name" "$value"; then continue; fi
        OPEN+=("$need|$type|$name|$value|${FOUND//$'\n'/, }")
        if [[ $type == A ]] || [[ $type == AAAA && -n $FOUND ]]; then UNREACHABLE+="$name "; fi
    done
    for record in "${RECORDS[@]}"; do
        IFS='|' read -r need type name value <<<"$record"
        if [[ $type != A ]]; then continue; fi
        if [[ -z $IP6 ]]; then
            FOUND=$(lookup AAAA "$name")
            if [[ -n $FOUND ]]; then
                OPEN+=("$need|AAAA|$name|(delete this record, the server has no IPv6)|${FOUND//$'\n'/, }")
                UNREACHABLE+="$name "
            fi
        fi
        if [[ $need == first && $UNREACHABLE == *" $name "* ]]; then BLOCKING=1; fi
    done
}

# show_group HEADING needed|extra RECORD...
show_group() {
    local heading=$1 group=$2 record need type name value found
    shift 2
    for record in "$@"; do
        IFS='|' read -r need type name value found <<<"$record"
        if [[ $need != extra ]]; then need=needed; fi
        if [[ $need != "$group" ]]; then continue; fi
        if [[ -n $heading ]]; then printf '\n    %s\n' "$heading"; heading=""; fi
        if [[ $type == PTR ]]; then
            printf '\n    PTR   %s   (the reverse name, in the control panel of this server)\n          %s\n' "$name" "$value"
        else
            printf '\n    %-5s %s\n          %s\n' "$type" "$name" "$value"
        fi
        if [[ -n ${found:-} ]]; then printf '          now it is: %s\n' "$found"; fi
    done
}

show_records() {
    show_group "" needed "$@"
    show_group "Optional, everything also works without these:" extra "$@"
    echo
}

wait_for_records() {
    local answer
    step "DNS records"
    plan_records
    if (( DRY_RUN )); then show_records "${RECORDS[@]}"; return 0; fi
    show_records "${RECORDS[@]}" >"$RECORDS_FILE"
    while true; do
        check_records
        if (( ! ${#OPEN[@]} )); then ok "All records are there"; return 0; fi
        info "These records are missing or different. Create them where you manage your domain:"
        show_records "${OPEN[@]}"
        info "Many providers want only the part before .$DOMAIN as the name, and @ for $DOMAIN itself."
        info "The complete list is also in $RECORDS_FILE"
        echo
        if (( BLOCKING )); then
            info "With Cloudflare, switch the proxy off for these names (\"DNS only\")."
            read -r -p "  Enter checks again, q stops here: " answer || die "No answer received."
        else
            read -r -p "  Enter checks again, c continues without them, q stops here: " answer || die "No answer received."
            if [[ $answer == [cC] ]]; then return 0; fi
        fi
        if [[ $answer == [qQ] ]]; then
            echo "  Stopped. Run the script again when the records exist, it remembers your answers."
            exit 0
        fi
    done
}

# At the end: which records are still missing?
remind_of_records() {
    local open
    check_records
    open=$(show_group "These DNS records are still missing or different:" needed "${OPEN[@]}")
    if [[ -n $open ]]; then printf '%s\n' "$open"; fi
}

# --- Packages, firewall and DNS server -----------------------------------------------------------

install_packages() {  # install_packages PACKAGE... : after an update of the whole system
    run pacman -Sy --noconfirm --needed archlinux-keyring
    run pacman -Su --noconfirm --needed "$@"
    ok "Packages"
}

# load_firewall NAME <rules : writes this script's part of the firewall and loads everything.
load_firewall() {
    local file=$CONF_DIR/firewall.d/$1.nft
    {
        cat <<EOF
# Created by $NAME. /etc/nftables.conf includes this file.
# Apply a change with: nft -f /etc/nftables.conf
EOF
        cat
    } | write_file "$file"
    if (( DRY_RUN )); then return 0; fi
    if ! nft -c -f /etc/nftables.conf; then
        rm -f -- "$file"
        die "The new firewall rules do not load, so nothing was changed in the firewall."
    fi
    nft -f /etc/nftables.conf
}

# extend_dns_server NAME <settings : adds a file with settings to unbound.
extend_dns_server() {
    local file=/etc/unbound/$1.conf config=/etc/unbound/unbound.conf include attempt
    include="include: \"$file\""
    write_file "$file"
    if ! grep -qsxF "$include" "$config"; then
        { cat "$config"; printf '\n%s\n' "$include"; } | write_file "$config"
    fi
    if (( DRY_RUN )); then return 0; fi
    unbound-checkconf "$config" >/dev/null
    systemctl restart unbound.service
    for attempt in 1 2 3 4 5; do
        if [[ $(drill -D archlinux.org 2>/dev/null) == *"rcode: NOERROR"* ]]; then ok "DNS server"; return 0; fi
        sleep "$attempt"
    done
    die "unbound does not answer with the new settings. Look at: journalctl -u unbound"
}

configure_firewall() {
    step "Opening the ports in the firewall"
    load_firewall mail <<EOF

# 25: mail from other servers, 465: your programs send mail, 993: your programs read mail.
# 80: Let's Encrypt checks this port before it renews the certificate.
add element inet filter tcp_open { 25, 80, 465, 993 }
# Postfix delivers your mail to other servers, and the spam filter downloads its rules.
insert rule inet filter output meta skuid $(id -u postfix 2>/dev/null || echo postfix) tcp dport 25 accept
insert rule inet filter output meta skuid $(id -u spamd 2>/dev/null || echo spamd) tcp dport { 80, 443 } accept
EOF
    ok "Open: 25, 80, 465, 993"
}

configure_dns_server() {
    local name
    step "Extending the DNS server"
    {
        echo "server:"
        echo "    # The spam filter asks these lists. They answer with addresses like 127.0.0.2, which"
        echo "    # unbound would throw away otherwise."
        for name in zen.spamhaus.org dbl.spamhaus.org dwl.spamhaus.org multi.surbl.org multi.uribl.com \
                    bl.spamcop.net psbl.surriel.com bl.mailspike.net wl.mailspike.net list.dnswl.org \
                    fresh.fmb.la iadb.isipp.com bl.score.senderscore.com sa-trusted.bondedsender.org \
                    sa-accredit.habeas.com bl.btcblack.it; do
            echo "    private-domain: $name"
        done
    } | extend_dns_server mail
}

# --- Certificate ---------------------------------------------------------------------------------

listen_on() {
    printf '        listen %s;\n' "$1"
    if (( HAS_IPV6 )); then printf '        listen [::]:%s;\n' "$1"; fi
}

# nginx shows the files that Let's Encrypt wants to see, certbot asks for the certificates and renews them.
sandbox_web_server() {
    sandbox nginx <<'EOF'
PIDFile=/run/nginx/nginx.pid
RuntimeDirectory=nginx
ReadWritePaths=/var/lib/nginx /var/log/nginx
Restart=always
RestartSec=1s
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_NET_BIND_SERVICE CAP_SETGID CAP_SETUID
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallFilter=~@keyring
EOF
    sandbox certbot-renew <<'EOF'
ReadWritePaths=/etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt /srv/certbot
CapabilityBoundingSet=CAP_CHOWN
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallFilter=~@keyring @resources
EOF
    run systemctl daemon-reload
    run install -d -m 0750 -o root -g http /srv/certbot
}

# get_certificate SERVICES NAME... : the first name is also the name of the certificate. The services
# load it again after every renewal.
get_certificate() {
    local services=$1 name options=()
    shift
    for name in "$@"; do options+=(--domain "$name"); done
    info "Certificate for $*"
    if ! run certbot certonly --quiet --non-interactive --agree-tos --register-unsafely-without-email \
        --webroot --webroot-path /srv/certbot --key-type ecdsa --cert-name "$1" \
        --keep-until-expiring --renew-with-new-domains \
        --deploy-hook "systemctl try-reload-or-restart $services" "${options[@]}"; then
        die "There is no certificate for $*. The reason is above. Often it is a DNS record that is
        wrong or too new. Let's Encrypt allows only a few failed attempts per hour."
    fi
}

# Does the web server show the files for Let's Encrypt under the name of the mail server?
answers_letsencrypt() {
    local folder=/srv/certbot/.well-known/acme-challenge answer
    install -d -m 0755 /srv/certbot/.well-known "$folder"
    echo "it works" >"$folder/test"
    answer=$(curl -sS --max-time 10 --resolve "$MAIL_HOST:80:127.0.0.1" \
        "http://$MAIL_HOST/.well-known/acme-challenge/test" 2>/dev/null) || true
    rm -f -- "$folder/test"
    [[ $answer == "it works" ]]
}

configure_certificate() {
    step "Getting the certificate"
    # If your website is already here, its web server answers Let's Encrypt for the mail server too.
    if systemctl is-enabled --quiet nginx.service 2>/dev/null; then
        if (( ! DRY_RUN )) && ! answers_letsencrypt; then
            die "The web server on this machine does not answer Let's Encrypt for $MAIL_HOST.
        Run the newest version of hardened_arch-services first."
        fi
        info "The web server that is already here answers Let's Encrypt"
    else
        sandbox_web_server
        write_file /etc/nginx/nginx.conf <<EOF
# This web server only answers Let's Encrypt, which checks port 80 before it gives out a certificate.
# hardened_arch-services replaces this file when it sets up your website.

user http;
worker_processes 1;
pid /run/nginx/nginx.pid;
error_log syslog:server=unix:/dev/log,nohostname;

events {
}

http {
    server_tokens off;
    access_log off;

    server {
$(listen_on "80 default_server")
        location /.well-known/acme-challenge/ {
            root /srv/certbot;
        }

        # Everything else gets no answer.
        location / {
            return 444;
        }
    }
}
EOF
        start_service nginx.service
    fi
    get_certificate "postfix dovecot" "$MAIL_HOST"
    start_service certbot-renew.timer
    ok "Certificate, renewed on its own"
}

# --- Mail server ---------------------------------------------------------------------------------
#
# The way of a mail that arrives:  port 25 -> Postfix -> Dovecot -> SpamAssassin -> INBOX or Junk
# The way of a mail that you send: port 465 -> Postfix -> OpenDKIM signs it -> the other server

# add_line TABLE KEY VALUE <header : adds "KEY VALUE", unless the table already has the key. A new table
# begins with the header.
add_line() {
    local table=$1 key=$2 value=$3 header
    header=$(cat)
    if (( DRY_RUN )); then printf '    would add:   %s to %s\n' "$key" "$table"; return 0; fi
    if [[ ! -e $table ]]; then printf '%s\n\n' "$header" | write_file "$table"; fi
    if ! awk -v key="$key" '$1 == key { found = 1 } END { exit !found }' "$table"; then
        printf '%-40s %s\n' "$key" "$value" >>"$table"
    fi
}

# The domains and addresses of this server. What adddomain.sh or you have added stays.
configure_domains() {
    local name
    add_line "$DOMAINS" "$DOMAIN" "REJECT Log in on port 465 to send mail from this domain" <<'EOF'
# The domains of this mail server. The text after a domain is what other servers hear when they try to
# send mail in its name. Add a domain with adddomain.sh.
EOF
    add_line /etc/opendkim/keys "$DOMAIN" "$DOMAIN:mail:$DKIM_KEY" <<'EOF'
# The keys that sign your mail. After the name of the key: domain:selector:file
EOF
    add_line /etc/opendkim/senders "*@$DOMAIN" "$DOMAIN" <<'EOF'
# Which key signs the mail of which sender.
EOF
    for name in "${MAIL_ADDRESS%@*}" postmaster abuse root; do
        add_line "$ADDRESSES" "$name@$DOMAIN" "$MAIL_ADDRESS" <<EOF
# The addresses of this server, and the mail account that gets their mail. The account can also send
# from all of its addresses.
#
# To add an address, add a line and run: systemctl reload postfix
# This line would take the mail for every other address of the domain:
#   @$DOMAIN   $MAIL_ADDRESS
EOF
    done
}

configure_signing() {
    write_file /etc/opendkim/opendkim.conf <<'EOF'
# Signs the mail that leaves this server. SpamAssassin checks the signatures of mail that arrives.
Mode              s
KeyTable          file:/etc/opendkim/keys
SigningTable      refile:/etc/opendkim/senders
Canonicalization  relaxed/simple
OversignHeaders   From
Socket            local:/var/spool/postfix/opendkim/opendkim.sock
UMask             007
Syslog            yes
EOF
    sandbox opendkim <<'EOF'
# Postfix hands over the mail through a file, so this service needs no network.
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=/var/spool/postfix/opendkim
Restart=always
RestartSec=1s
CapabilityBoundingSet=
NoNewPrivileges=yes
SystemCallFilter=@system-service
SystemCallFilter=~@keyring @privileged
EOF
    run install -d -m 2750 -o opendkim -g postfix /var/spool/postfix/opendkim
    run chown opendkim:opendkim /etc/opendkim "$DKIM_KEY"
    run chmod 0400 "$DKIM_KEY"
}

# The part of the spam filter that knows the domains of this server.
own_domains() {
    local list
    list=$(awk '/^[^#]/ { gsub(/\./, "\\."); print $1 }' "$DOMAINS" 2>/dev/null | paste -sd '|') || true
    echo "# Created from $DOMAINS by hardened_arch-mail and adddomain.sh."
    echo "header   __FROM_OWN_DOMAIN  From:addr =~ /\\@(${list:-$DOMAIN})\$/i"
}

configure_spam_filter() {
    local extra=/etc/apparmor.d/local/curl
    # SpamAssassin downloads its rules with curl. The AppArmor profile for curl that comes with Arch
    # does not let it save them, so without this line there would be no spam filter.
    if (( DRY_RUN )) || [[ -e /etc/apparmor.d/curl ]] && ! grep -qs '^/var/lib/spamassassin/' "$extra"; then
        { cat "$extra" 2>/dev/null || true; echo "/var/lib/spamassassin/** rw,"; } | write_file "$extra"
        run apparmor_parser --replace /etc/apparmor.d/curl
    fi
    write_file /etc/mail/spamassassin/local.cf <<EOF
# Spam filter. All settings: https://spamassassin.apache.org/full/4.0.x/doc/Mail_SpamAssassin_Conf.html

# Mail with this many points or more goes to the folder Junk.
required_score 5.0

# Only add headers, do not change the mail itself.
report_safe 0

# This server. The senders behind it are checked.
trusted_networks 127.0.0.0/8 ::1 $IP4 $IP6

# Mail that claims to be from one of your domains but was not signed by this server. The domains are in
# the file own-domains.cf.
meta     FORGED_OWN_DOMAIN  __FROM_OWN_DOMAIN && !DKIM_VALID_AU && !NO_RELAYS && !ALL_TRUSTED
describe FORGED_OWN_DOMAIN  Claims to be from your domain, but this server did not sign it
score    FORGED_OWN_DOMAIN  10
EOF
    own_domains | write_file /etc/mail/spamassassin/own-domains.cf
    sandbox spamassassin <<'EOF'
# Runs without root rights from the start, and Dovecot reaches it through a file, not over the network.
ExecStart=
ExecStart=/usr/bin/vendor_perl/spamd --nouser-config --listen=/run/spamd/spamd.sock --max-children=2
User=spamd
Group=spamd
RuntimeDirectory=spamd
ReadWritePaths=/var/lib/spamassassin
RestartSec=1s
CapabilityBoundingSet=
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
SystemCallFilter=@system-service
SystemCallFilter=~@keyring @privileged
EOF
}

configure_postfix() {
    local protocols=all
    if (( ! HAS_IPV6 )); then protocols=ipv4; fi
    write_file /etc/postfix/main.cf <<EOF
# Postfix takes mail from other servers (port 25) and from your mail programs (port 465), and delivers
# your mail to other servers. All settings: https://www.postfix.org/postconf.5.html
compatibility_level = 3.11

myhostname = $MAIL_HOST
mydomain = $DOMAIN
myorigin = \$mydomain
inet_protocols = $protocols
message_size_limit = $(( MAX_MAIL_MIB * 1024 * 1024 ))

# --- Whose mail arrives here
# Only mail for the domains and the addresses in these two tables. The accounts of this server get none.
virtual_mailbox_domains = texthash:$DOMAINS
virtual_mailbox_maps = texthash:$ADDRESSES
virtual_alias_maps = \$virtual_mailbox_maps
virtual_transport = lmtp:unix:private/dovecot-lmtp
virtual_mailbox_limit = 0
# you+anything@$DOMAIN arrives too.
recipient_delimiter = +
mydestination =
local_transport = error:there are no local mailboxes
local_recipient_maps =
alias_maps =
alias_database =
# Of the programs on this server, only those of root can send mail.
authorized_submit_users = root

# --- What another mail server has to do right
# Spam programs often talk before it is their turn.
postscreen_greet_action = enforce
postscreen_greet_wait = 2s
smtpd_helo_required = yes
smtpd_helo_restrictions = reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname
smtpd_client_restrictions = reject_unknown_reverse_client_hostname
smtpd_sender_restrictions =
    reject_non_fqdn_sender,
    reject_unknown_sender_domain,
    check_sender_access texthash:$DOMAINS
smtpd_relay_restrictions = reject_unauth_destination
smtpd_recipient_restrictions = reject_non_fqdn_recipient
disable_vrfy_command = yes

# --- Login of your mail programs, only on port 465 (see master.cf)
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
# An account can send only from its own addresses.
smtpd_sender_login_maps = \$virtual_mailbox_maps

# --- Signing (DKIM), also for error messages that this server sends
non_smtpd_milters = unix:opendkim/opendkim.sock
internal_mail_filter_classes = bounce

# --- Encryption
smtpd_tls_security_level = may
smtpd_tls_auth_only = yes
smtpd_tls_chain_files =
    /etc/letsencrypt/live/$MAIL_HOST/privkey.pem,
    /etc/letsencrypt/live/$MAIL_HOST/fullchain.pem
smtpd_tls_protocols = >=TLSv1.2
smtpd_tls_received_header = yes
smtpd_tls_loglevel = 1
# DANE: servers that publish their key in DNS have to prove that they own it.
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_protocols = >=TLSv1.2
smtp_tls_mandatory_protocols = >=TLSv1.2
smtp_tls_loglevel = 1

# IPv4 addresses have a better reputation, and their reverse name is set more often.
smtp_address_preference = ipv4
EOF
    write_file /etc/postfix/master.cf <<'EOF'
# The parts of Postfix. All of them run in a closed-off folder ("chroot"), /var/spool/postfix.
#
# service  type  private unpriv  chroot  wakeup  maxproc command
smtp       inet  n       -       y       -       1       postscreen
smtpd      pass  -       -       y       -       -       smtpd
tlsproxy   unix  -       -       y       -       0       tlsproxy

# Your mail programs. Without a login they can do nothing here.
submissions inet n       -       y       -       -       smtpd
    -o syslog_name=postfix/submissions
    -o smtpd_tls_wrappermode=yes
    -o smtpd_tls_mandatory_protocols=>=TLSv1.3
    -o smtpd_sasl_auth_enable=yes
    -o smtpd_client_restrictions=permit_sasl_authenticated,reject
    -o smtpd_helo_restrictions=
    -o smtpd_sender_restrictions=reject_sender_login_mismatch
    -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
    -o smtpd_milters=$non_smtpd_milters
    -o milter_macro_daemon_name=ORIGINATING
    -o smtpd_hide_client_session=yes
    -o cleanup_service_name=subcleanup
# Your own address and the name of your mail program are not sent along.
subcleanup unix  n       -       y       -       0       cleanup
    -o { header_checks = regexp:{ { /^(X-Originating-IP|X-Mailer|User-Agent):/ IGNORE } } }

pickup     unix  n       -       y       60      1       pickup
cleanup    unix  n       -       y       -       0       cleanup
qmgr       unix  n       -       y       300     1       qmgr
tlsmgr     unix  -       -       y       1000?   1       tlsmgr
rewrite    unix  -       -       y       -       -       trivial-rewrite
bounce     unix  -       -       y       -       0       bounce
defer      unix  -       -       y       -       0       bounce
trace      unix  -       -       y       -       0       bounce
verify     unix  -       -       y       -       1       verify
flush      unix  n       -       y       1000?   0       flush
smtp       unix  -       -       y       -       -       smtp
showq      unix  n       -       y       -       -       showq
error      unix  -       -       y       -       -       error
retry      unix  -       -       y       -       -       error
discard    unix  -       -       y       -       -       discard
lmtp       unix  -       -       y       -       -       lmtp
anvil      unix  -       -       y       -       1       anvil
scache     unix  -       -       y       -       1       scache
EOF
    sandbox postfix <<'EOF'
Restart=always
RestartSec=1s
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_NET_BIND_SERVICE CAP_SETGID CAP_SETUID CAP_SYS_CHROOT
NoNewPrivileges=yes
ReadWritePaths=/var/lib/postfix /var/spool/postfix
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
SystemCallFilter=@system-service chroot
SystemCallFilter=~@keyring
# The few system files that its parts need inside of the closed-off folder.
TemporaryFileSystem=/var/spool/postfix/etc:ro
BindReadOnlyPaths=/etc/hosts:/var/spool/postfix/etc/hosts
BindReadOnlyPaths=/etc/resolv.conf:/var/spool/postfix/etc/resolv.conf
BindReadOnlyPaths=/etc/services:/var/spool/postfix/etc/services
EOF
}

configure_dovecot() {
    local users=/etc/dovecot/users profile
    {
        cat <<EOF
# Dovecot stores the mail and gives it to your mail programs (IMAP, port 993).
# All settings: https://doc.dovecot.org
dovecot_config_version = 2.4.4
dovecot_storage_version = 2.4.4

protocols = imap lmtp
$( (( HAS_IPV6 )) || echo 'listen = *')

# --- Accounts: the lines in $users. They are not accounts of this server.
auth_default_domain = $DOMAIN
passdb passwd-file {
  passwd_file_path = $users
}
userdb static {
}

# --- Mail: /var/vmail/domain/name/Maildir, one file for each mail. It belongs to the user "vmail".
mail_driver = maildir
mail_home = /var/vmail/%{user | domain}/%{user | username}
mail_path = ~/Maildir
mail_uid = vmail
mail_gid = vmail
mail_utf8_extensions = yes
mailbox_list_utf8 = yes

EOF
        cat <<'EOF'
namespace inbox {
  inbox = yes
  mailbox Drafts {
    auto = subscribe
    special_use = \Drafts
  }
  mailbox Sent {
    auto = subscribe
    special_use = \Sent
  }
  mailbox Archive {
    auto = subscribe
    special_use = \Archive
  }
  mailbox Trash {
    auto = subscribe
    special_use = \Trash
  }
  # Spam is deleted after 30 days.
  mailbox Junk {
    auto = subscribe
    special_use = \Junk
    autoexpunge = 30d
  }
}

# --- Connections
# Port 143, which starts without encryption, stays closed.
service imap-login {
  inet_listener imap {
    port = 0
  }
}
# Postfix asks here whether a login is right, and delivers the mail here.
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0660
    user = postfix
    group = postfix
  }
}
# hardened_malloc reserves more address space than the default allows. systemd limits the real memory.
default_vsz_limit = unlimited

EOF
        cat <<EOF
ssl = required
ssl_min_protocol = TLSv1.3
ssl_server {
  cert_file = /etc/letsencrypt/live/$MAIL_HOST/fullchain.pem
  key_file = /etc/letsencrypt/live/$MAIL_HOST/privkey.pem
}

EOF
        cat <<'EOF'
# --- Spam filter: this script runs for every mail that arrives.
protocol lmtp {
  mail_plugins {
    sieve = yes
  }
}
sieve_script spam {
  type = before
  path = /etc/dovecot/sieve/spam.sieve
}
sieve_plugins {
  sieve_extprograms = yes
}
sieve_global_extensions {
  vnd.dovecot.filter = yes
}
sieve_filter_bin_dir = /usr/bin/vendor_perl
sieve_filter_exec_timeout = 60s
EOF
    } | write_file /etc/dovecot/dovecot.conf
    write_file /etc/dovecot/sieve/spam.sieve <<'EOF'
require ["vnd.dovecot.filter", "fileinto", "mailbox"];

# SpamAssassin reads the mail and writes its result into the header. If it does not answer, the mail
# is delivered as it is. After a change here: systemctl restart dovecot
if filter "spamc" ["-x", "-U", "/run/spamd/spamd.sock"] {
    if header :is "X-Spam-Flag" "YES" {
        fileinto :create "Junk";
        stop;
    }
}
EOF
    if [[ -n $MAIL_PASSWORD ]]; then
        {
            if [[ -e $users ]]; then
                grep -v "^$MAIL_ADDRESS:" "$users" || true
            else
                echo "# Mail accounts, one per line: address:password hash"
                echo "# This command asks for a password and prints its hash: doveadm pw -s ARGON2ID"
                echo "# A new account also needs a line in /etc/postfix/addresses."
            fi
            echo "$MAIL_ADDRESS:{ARGON2ID}$(hash_password "$MAIL_PASSWORD")"
        } | write_file "$users" 0640 root:dovecot
    fi
    if ! id vmail &>/dev/null; then
        run useradd --uid 5000 --user-group --home-dir /var/vmail --no-create-home --shell /usr/bin/nologin vmail
    fi
    run install -d -m 0700 -o vmail -g vmail /var/vmail

    # The AppArmor profiles for Dovecot that come with Arch were made for an older version. With them
    # nobody can log in. The sandbox below does their work, like on GrapheneOS's servers.
    run mkdir -p /etc/apparmor.d/disable
    for profile in /etc/apparmor.d/usr.*.dovecot*; do
        if [[ ! -e $profile || -L /etc/apparmor.d/disable/${profile##*/} ]]; then continue; fi
        run ln -s "$profile" /etc/apparmor.d/disable/
        if (( ! DRY_RUN )); then apparmor_parser --remove "$profile" 2>/dev/null || true; fi
    done
    sandbox dovecot <<'EOF'
# Translate the spam script again at every start, because an update of Dovecot can change the format.
ExecStartPre=+/usr/bin/sievec /etc/dovecot/sieve/spam.sieve
Restart=always
RestartSec=1s
MemoryMax=1G
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_KILL CAP_NET_BIND_SERVICE CAP_SETGID CAP_SETUID CAP_SYS_CHROOT
NoNewPrivileges=yes
ReadWritePaths=/var/vmail /var/lib/dovecot /var/spool/postfix/private
RuntimeDirectory=dovecot
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service chroot
SystemCallFilter=~@keyring
EOF
}

configure_mail() {
    step "Setting up the mail server"
    configure_domains
    configure_signing
    configure_spam_filter
    configure_postfix
    configure_dovecot
    run systemctl daemon-reload

    info "Downloading the rules of the spam filter, this can take a few minutes"
    run systemctl start spamassassin-update.service || true
    if (( ! DRY_RUN )) && ! compgen -G '/var/lib/spamassassin/*/updates_spamassassin_org.cf' >/dev/null; then
        warn "The rules of the spam filter could not be downloaded, so spam is not sorted out yet.
              Try it again later: systemctl start spamassassin-update; systemctl restart spamassassin"
    fi
    start_service spamassassin-update.timer
    start_service spamassassin.service
    start_service opendkim.service
    start_service dovecot.service
    start_service postfix.service
    ok "Mail server"
}

# --- Daily report --------------------------------------------------------------------------------

# The daily report of hardened_arch-server knows about packages, but not about these things.
configure_report() {
    step "Extending the daily report"
    write_file /usr/local/lib/server-hardening/services-report 0755 <<'SCRIPT'
#!/usr/bin/env bash
#
# Looks for new versions of the containers and for certificates that were not renewed. It installs
# nothing. The result is shown at login, below the server report.

set -uo pipefail
report=/run/motd.d/91-services-report
lines=()

if command -v podman >/dev/null; then
    updates=$(podman auto-update --dry-run --format '{{.ContainerName}} {{.Updated}}' 2>/dev/null |
        awk '$2 == "pending" {print $1}' | paste -sd ' ')
    if [[ -n $updates ]]; then lines+=("New versions of containers: $updates. Install them with: sudo podman auto-update"); fi
fi
for certificate in /etc/letsencrypt/live/*/cert.pem; do
    if [[ -e $certificate ]] && ! openssl x509 -in "$certificate" -noout -checkend $(( 10 * 86400 )) >/dev/null; then
        name=$(basename "$(dirname "$certificate")")
        lines+=("The certificate of $name ends soon and was not renewed. Look at: sudo journalctl -u certbot-renew")
    fi
done

if (( ${#lines[@]} )); then printf '  - %s\n' "${lines[@]}" | tee "$report"; else rm -f -- "$report"; fi
SCRIPT
    write_file /etc/systemd/system/server-report.service.d/50-services.conf <<'EOF'
[Service]
ExecStartPost=+/usr/local/lib/server-hardening/services-report
EOF
    run systemctl daemon-reload
    ok "Daily report"
}

# --- Does everything work? -----------------------------------------------------------------------

# Logs in to the mail server like a mail program would. The password is not visible in the process list.
mail_login() {
    local password=${MAIL_PASSWORD//\\/\\\\}
    printf 'user = "%s:%s"\n' "$MAIL_ADDRESS" "${password//\"/\\\"}" | curl -sS --max-time 60 --config - "$@"
}

test_mail() {
    local id message attempt answer
    id=$(openssl rand -hex 12)@$MAIL_HOST
    message=$(mktemp)
    cat >"$message" <<EOF
From: <$MAIL_ADDRESS>
To: <$MAIL_ADDRESS>
Subject: Your mail server works
Date: $(date -R)
Message-ID: <$id>

This mail was sent to port 465, signed, checked for spam and stored.
EOF
    if ! mail_login "smtps://$MAIL_HOST" --mail-from "$MAIL_ADDRESS" --mail-rcpt "$MAIL_ADDRESS" --upload-file "$message"; then
        warn "Sending a test mail to yourself failed. Look at: journalctl -u postfix -u dovecot"
        rm -f -- "$message"
        return 0
    fi
    rm -f -- "$message"
    for (( attempt = 0; attempt < 30; attempt++ )); do
        answer=$(mail_login "imaps://$MAIL_HOST/INBOX" --request "SEARCH HEADER Message-ID $id" 2>/dev/null) || true
        if [[ $answer == *SEARCH\ [0-9]* ]]; then ok "Sent a test mail to $MAIL_ADDRESS and received it"; return 0; fi
        sleep 2
    done
    warn "The test mail to yourself did not arrive in the inbox. Look at: journalctl -u postfix -u dovecot -u spamassassin"
}

# Can this server deliver mail to others?
test_delivery() {
    local banner="" listed reversed
    banner=$(timeout 15 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -n 1 <&3' 2>/dev/null) || true
    if [[ $banner == 220* ]]; then
        ok "Port 25 is open to the outside"
    else
        warn "Other mail servers cannot be reached on port 25. Ask the provider of this server to open it."
    fi
    reversed=$(awk -F. '{print $4 "." $3 "." $2 "." $1}' <<<"$IP4")
    listed=$(lookup A "$reversed.zen.spamhaus.org")
    if [[ $listed == 127.0.0.* ]]; then
        warn "The address $IP4 is on a block list, so many servers will refuse your mail.
              You can have it removed here: https://check.spamhaus.org/results/?query=$IP4"
    fi
}

check_services() {
    local unit broken=()
    if (( DRY_RUN )); then return 0; fi
    step "Checking the mail server"
    for unit in nginx certbot-renew.timer postfix dovecot opendkim spamassassin; do
        if ! systemctl is-active --quiet "$unit"; then broken+=("$unit"); fi
    done
    if (( ${#broken[@]} )); then
        warn "Not running: ${broken[*]}. Look at: systemctl status ${broken[*]}"
    else
        ok "All services are running"
    fi
    if [[ -n $MAIL_PASSWORD ]]; then test_mail; fi
    test_delivery
}

# --- End -----------------------------------------------------------------------------------------

finish() {
    step "Finished"
    if (( DRY_RUN )); then info "Dry run: nothing was changed."; return 0; fi
    cat <<EOF

    Your mail program
      Address and user name:  $MAIL_ADDRESS
      Incoming (IMAP):        $MAIL_HOST, port 993, SSL/TLS
      Outgoing (SMTP):        $MAIL_HOST, port 465, SSL/TLS

    More
      Another domain:         bash adddomain.sh DOMAIN
      Another address:        a line in $ADDRESSES
      Another account:        a line in /etc/dovecot/users
EOF
    remind_of_records
    if [[ ! -d /usr/lib/modules/$(uname -r) ]]; then WARNINGS+=("The update brought a new kernel. Reboot to use it."); fi
    if (( ${#WARNINGS[@]} )); then
        printf '\n    Please look at these points:\n'
        printf '      - %s\n' "${WARNINGS[@]}"
    fi
    if [[ -d $BACKUP_DIR ]]; then printf '\n    The old versions of changed files are in %s\n' "$BACKUP_DIR"; fi
    echo
}

main() {
    parse_arguments "$@"
    preflight
    ask_questions
    start_logging
    trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR
    wait_for_records
    step "Updating the system and installing packages"
    install_packages postfix dovecot pigeonhole opendkim spamassassin argon2 certbot nginx
    configure_firewall
    configure_dns_server
    configure_certificate
    configure_mail
    configure_report
    check_services
    finish
}

main "$@"
