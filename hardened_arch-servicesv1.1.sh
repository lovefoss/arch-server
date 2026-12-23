#!/usr/bin/env bash
#
# hardened_arch-services v1.1
#
# Installs your services on a server that was set up with hardened_arch-server. Run it once, as root,
# after the reboot that finishes the hardening:
#
#   bash hardened_arch-servicesv1.1.sh             asks a few questions, then does the rest on its own
#   bash hardened_arch-servicesv1.1.sh --dry-run   changes nothing, only shows what it would do
#
# You choose which of these it installs:
#   - Website: nginx with certificates from Let's Encrypt
#   - SearXNG, a private search engine in a container, behind a login page (Authelia)
#   - WireGuard VPN for your phone and your computer
#
# The mail server has its own script, hardened_arch-mail. You can run the two in any order.
#
# For the website and the search engine you need a domain and access to its DNS records. The script
# shows the records to create and waits until they are there.
#
# Good to know:
#   - The login of the search engine is not an account of this server. Its password does not work for
#     SSH, and SSH itself stays as it is.
#   - Passwords are never written to a file, only their Argon2 hashes.
#   - You can run the script again, for example after an error. Keys and passwords stay.

set -Eeuo pipefail
export LC_ALL=C.UTF-8
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset TMOUT 2>/dev/null || true
umask 022

readonly NAME=hardened_arch-services
readonly VERSION="1.1 (2026-12-23)"

# --- Values you may want to change ---------------------------------------------------------------

readonly VPN_PORT=51820
readonly VPN_NET4=10.66.66        # the server is .1, the devices are .2, .3, ...
readonly VPN_NET6=fd66:66:66:
readonly SEARXNG_IMAGE=ghcr.io/searxng/searxng:latest
readonly AUTHELIA_IMAGE=ghcr.io/authelia/authelia:4

# --- Paths and state -----------------------------------------------------------------------------

readonly CONF_DIR=/etc/server-hardening           # created by hardened_arch-server
readonly ANSWERS=$CONF_DIR/services.conf          # your answers for the next run, without passwords
readonly LOG_FILE=/var/log/server-services.log
readonly RECORDS_FILE=/root/dns-records-services.txt
readonly LOGIN_IP=10.89.0.2                       # the containers, reachable only from this server
readonly SEARCH_IP=10.89.1.2
BACKUP_DIR=/var/lib/server-hardening/services-backup/$(date +%Y%m%d-%H%M%S)
readonly BACKUP_DIR

DRY_RUN=0
CURRENT_STEP="Start"
LAST_COMMAND=""
WARNINGS=()

DOMAIN=""
WEB=1 WWW=0
SEARCH=1 SEARCH_HOST="" LOGIN_HOST="" LOGIN_USER="" LOGIN_PASSWORD="" TOTP=1 TOTP_URI=""
VPN=1 DEVICES="phone laptop"
NEW_DEVICES=()

USED_NAMES=()
IP4="" IP6="" HAS_IPV6=0
RECORDS=()
UNREACHABLE=" "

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
    local before
    step "Questions (Enter accepts the value in brackets)"
    if [[ $(known services.conf MAIL) == 1 && ! -e $CONF_DIR/mail.conf ]]; then
        die "Version 1.0 of this script has set up a mail server here. Run hardened_arch-mail first, it
        takes over the mail server. Then run this script again."
    fi
    if [[ -e $ANSWERS ]]; then
        # shellcheck source=/dev/null
        . "$ANSWERS"
        info "The answers of the last run are in brackets. What you answer with n now is not reachable"
        info "afterwards, even if it was installed before."
    else
        DOMAIN=$(known mail.conf DOMAIN)
    fi
    if (( DRY_RUN )); then info "Dry run: passwords are not asked."; fi
    USED_NAMES=("$(known mail.conf MAIL_HOST)")

    before=$DOMAIN
    ask_domain
    if [[ $DOMAIN != "$before" ]]; then SEARCH_HOST="" LOGIN_HOST=""; fi

    if ask_yn "Website on $DOMAIN?" "$WEB"; then WEB=1; else WEB=0; fi

    if ask_yn "SearXNG search engine behind a login?" "$SEARCH"; then
        SEARCH=1
        if ! command -v podman >/dev/null || [[ ! -e /etc/containers/containers.conf.d/50-hardening.conf ]]; then
            die "SearXNG runs in a container, but Podman was not set up.
        Run hardened_arch-server again and answer the question about Podman with yes."
        fi
        ask_host "  Name of the search engine" "${SEARCH_HOST:-search.$DOMAIN}" "$DOMAIN"
        SEARCH_HOST=$REPLY_HOST
        ask_host "  Name of the login page" "${LOGIN_HOST:-auth.$DOMAIN}" "$DOMAIN"
        LOGIN_HOST=$REPLY_HOST
        ask_word "  User name for the login" "${LOGIN_USER:-$(admin_name)}" '[a-z0-9][a-z0-9._-]{0,30}' "Use lowercase letters, digits, dots, - and _."
        LOGIN_USER=$REPLY_WORD
        if (( ! DRY_RUN )); then
            if grep -qs "^  $LOGIN_USER:" /var/lib/authelia/users.yml; then
                ask_password "  New password for the login (empty keeps the current one)" 1
            else
                ask_password "  Password for the login" 0
            fi
            LOGIN_PASSWORD=$REPLY_PASSWORD
        fi
        if ask_yn "  Also ask for a code from an app on your phone at the login?" "$TOTP"; then TOTP=1; else TOTP=0; fi
    else
        SEARCH=0
    fi

    if ask_yn "WireGuard VPN?" "$VPN"; then
        VPN=1
        ask_word "  Names of your devices" "$DEVICES" '[a-z0-9][a-z0-9-]{0,20}( +[a-z0-9][a-z0-9-]{0,20})*' "Use lowercase letters, digits and -, with spaces between the names."
        DEVICES=$REPLY_WORD
    else
        VPN=0
    fi
    if (( ! WEB && ! SEARCH && ! VPN )); then echo "  Nothing to install."; exit 0; fi

    echo
    echo "  Domain:         $DOMAIN"
    if (( WEB )); then echo "  Website:        https://$DOMAIN, files in /srv/www/$DOMAIN"; fi
    if (( SEARCH )); then echo "  Search engine:  https://$SEARCH_HOST, login on https://$LOGIN_HOST"; fi
    if (( VPN )); then echo "  VPN:            $DEVICES"; fi
    echo "  Open ports:     $(open_ports)"
    echo
    echo "  The system is updated first."
    if needs_web; then
        echo "  The certificates come from Let's Encrypt. By starting you accept its terms of service:"
        echo "  https://letsencrypt.org/repository/"
    fi
    confirm DOMAIN WEB SEARCH SEARCH_HOST LOGIN_HOST LOGIN_USER TOTP VPN DEVICES
}

needs_web() { (( WEB || SEARCH )); }

open_ports() {
    local ports=()
    if needs_web; then ports+=(80 443); fi
    if (( VPN )); then ports+=("$VPN_PORT/udp"); fi
    printf '%s' "${ports[0]}"
    if (( ${#ports[@]} > 1 )); then printf ', %s' "${ports[@]:1}"; fi
    echo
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

# Each entry: need|type|name|value. The certificates need the "first" records, "extra" records can be
# left out.
plan_records() {
    local host hosts=()
    if (( WEB )); then hosts+=("$DOMAIN"); fi
    if (( SEARCH )); then hosts+=("$SEARCH_HOST" "$LOGIN_HOST"); fi
    RECORDS=()
    for host in "${hosts[@]}"; do RECORDS+=("first|A|$host|$IP4"); done
    if (( WEB )); then
        RECORDS+=("extra|A|www.$DOMAIN|$IP4")
        hosts+=("www.$DOMAIN")
    fi
    if [[ -z $IP6 ]]; then return 0; fi
    for host in "${hosts[@]}"; do RECORDS+=("extra|AAAA|$host|$IP6"); done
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

add_packages() {
    local module modules=(wireguard nft_chain_nat nft_masq) packages=()
    step "Updating the system and installing packages"
    if needs_web; then packages+=(nginx certbot); fi
    if (( SEARCH )); then packages+=(argon2 qrencode); fi
    if (( VPN )); then
        packages+=(wireguard-tools qrencode)
        # Before the update: a new kernel deletes the modules of the running one. This server also loads
        # no modules on its own, so they are listed for the next boot.
        for module in "${modules[@]}"; do run modprobe "$module"; done
        printf '%s\n' "${modules[@]}" | write_file /etc/modules-load.d/60-services.conf
    fi
    mapfile -t packages < <(printf '%s\n' "${packages[@]}" | sort -u)
    install_packages "${packages[@]}"
}

configure_firewall() {
    step "Opening the ports in the firewall"
    {
        if needs_web; then cat <<'EOF'

# Web server. Let's Encrypt checks port 80 before it renews a certificate.
add element inet filter tcp_open { 80, 443 }
EOF
        fi
        if (( VPN )); then cat <<EOF

# VPN. WireGuard has already checked who sent a packet that comes out of "wg0".
add element inet filter udp_open { $VPN_PORT }
insert rule inet filter prerouting iifname "wg0" accept
# IPv6 goes into the tunnel too, so that nothing passes by it, but it ends here. The devices hear that
# at once and use IPv4.
insert rule inet filter prerouting iifname "wg0" ip6 daddr != $VPN_NET6:/64 reject with icmpv6 no-route
# The devices can ask the DNS server on this machine, and ping it.
add rule inet filter input iifname "wg0" meta l4proto { tcp, udp } th dport 53 accept
add rule inet filter input iifname "wg0" icmp type echo-request accept
# They reach the internet like the containers do: no private networks, no port 25.
add rule inet filter forward iifname "wg0" goto containers_out

# On the internet they appear with the address of this server.
table inet vpn_nat
delete table inet vpn_nat
table inet vpn_nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "wg0" masquerade
    }
}
EOF
        fi
    } | load_firewall services
    ok "Open: $(open_ports)"
}

configure_dns_server() {
    if (( ! VPN )); then return 0; fi
    step "Extending the DNS server"
    extend_dns_server services <<EOF
server:
    # The devices in the VPN.
    interface: $VPN_NET4.1
    ip-freebind: yes
    access-control: $VPN_NET4.0/24 allow
EOF
}

# --- Web server and certificates -----------------------------------------------------------------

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

certificate_exists() { [[ -e /etc/letsencrypt/live/$1/fullchain.pem ]]; }

# tls_server CERTIFICATE NAMES <content : prints a server block, once the certificate exists.
tls_server() {
    local certificate=$1 names=$2 content
    content=$(sed 's/^\(.\)/        \1/')
    if ! certificate_exists "$certificate"; then return 0; fi
    printf '\n    server {\n'
    listen_on "443 ssl"
    printf '        server_name %s;\n' "$names"
    printf '        ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;\n' "$certificate"
    printf '        ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;\n\n%s\n    }\n' "$certificate" "$content"
}

nginx_config() {
    local names=()
    if (( WEB )); then names+=("$DOMAIN"); fi
    if (( WWW )); then names+=("www.$DOMAIN"); fi
    if (( SEARCH )); then names+=("$SEARCH_HOST" "$LOGIN_HOST"); fi
    cat <<EOF
# Web server. Check a change with "nginx -t" and apply it with "systemctl reload nginx".

user http;
worker_processes auto;
pid /run/nginx/nginx.pid;
error_log syslog:server=unix:/dev/log,nohostname;

events {
    worker_connections 1024;
}

http {
    include mime.types;
    default_type application/octet-stream;
    types_hash_max_size 4096;
    server_names_hash_bucket_size 128;
    charset utf-8;
    server_tokens off;
    access_log off;
    sendfile on;
    tcp_nopush on;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256;
    ssl_session_cache shared:tls:2m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    http2 on;
    add_header Strict-Transport-Security "max-age=63072000" always;

    # Requests that do not use one of the names below get no answer. Only Let's Encrypt gets one, because
    # the certificate of the mail server has another name.
    server {
$(listen_on "80 default_server")
        location /.well-known/acme-challenge/ {
            root /srv/certbot;
        }

        location / {
            return 444;
        }
    }

    server {
$(listen_on "443 ssl default_server")
        ssl_reject_handshake on;
    }

    # Port 80 only proves to Let's Encrypt that this is the right server, and leads to https.
    server {
$(listen_on 80)
        server_name ${names[*]};

        location /.well-known/acme-challenge/ {
            root /srv/certbot;
        }

        location / {
            return 301 https://\$host\$request_uri;
        }
    }
EOF
    if (( WEB )); then
        tls_server "$DOMAIN" "$DOMAIN" <<EOF
root /srv/www/$DOMAIN;
index index.html;
gzip on;
gzip_types text/css text/javascript application/javascript application/json image/svg+xml;
access_log syslog:server=unix:/dev/log,nohostname combined;

add_header Strict-Transport-Security "max-age=63072000" always;
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
add_header X-Frame-Options SAMEORIGIN always;

location / {
    try_files \$uri \$uri/ \$uri.html =404;
}

# Hidden files such as .git are never sent.
location ~ /\.(?!well-known/) {
    return 404;
}
EOF
    fi
    if (( WWW )); then
        tls_server "$DOMAIN" "www.$DOMAIN" <<<"return 301 https://$DOMAIN\$request_uri;"
    fi
    if (( SEARCH )); then
        cat <<EOF

    # What the containers are told about a visitor.
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host \$host;
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_set_header X-Forwarded-Proto \$scheme;
    proxy_set_header X-Forwarded-Host \$host;
    proxy_set_header X-Forwarded-URI \$request_uri;
EOF
        tls_server "$SEARCH_HOST" "$LOGIN_HOST" <<EOF
location / {
    proxy_pass http://$LOGIN_IP:9091;
}
EOF
        tls_server "$SEARCH_HOST" "$SEARCH_HOST" <<EOF
location / {
    # Every request first asks Authelia. Without a login it leads to the login page.
    auth_request /authelia;
    auth_request_set \$login_page \$upstream_http_location;
    error_page 401 =302 \$login_page;

    proxy_pass http://$SEARCH_IP:8080;
}

location = /authelia {
    internal;
    proxy_pass http://$LOGIN_IP:9091/api/authz/auth-request;
    proxy_pass_request_body off;
    proxy_set_header Connection "";
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-Method \$request_method;
    proxy_set_header X-Original-URL \$scheme://\$host\$request_uri;
    proxy_set_header X-Forwarded-For \$remote_addr;
}
EOF
    fi
    echo "}"
}

configure_web_server() {
    local site=/srv/www/$DOMAIN owner
    if ! needs_web; then return 0; fi
    step "Setting up the web server and getting certificates"
    # The name with www is optional, so it is only used if its records are right.
    if (( WEB )) && [[ $UNREACHABLE != *" www.$DOMAIN "* ]]; then WWW=1; fi
    sandbox_web_server
    if (( WEB )) && [[ ! -e $site ]]; then
        owner=$(admin_name)
        run install -d -m 0755 /srv/www
        run install -d -m 0755 -o "$owner" -g "$owner" "$site"
        write_file "$site/index.html" 0644 "$owner:$owner" <<EOF
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>$DOMAIN</title>
<p>This website is new.
</html>
EOF
    fi

    nginx_config | write_file /etc/nginx/nginx.conf
    start_service nginx.service

    if (( WEB && WWW )); then get_certificate nginx "$DOMAIN" "www.$DOMAIN"; elif (( WEB )); then get_certificate nginx "$DOMAIN"; fi
    if (( SEARCH )); then get_certificate nginx "$SEARCH_HOST" "$LOGIN_HOST"; fi

    nginx_config | write_file /etc/nginx/nginx.conf
    run systemctl reload nginx.service
    start_service certbot-renew.timer
    ok "Web server and certificates, renewed on their own"
}

# --- Search engine -------------------------------------------------------------------------------
#
# Both programs run in containers, as users that own nothing on this server. nginx is their only
# visitor: it asks Authelia about every request before SearXNG sees it.
#
# NoNewPrivileges is left out on purpose: together with AppArmor it blocks the signals inside of a
# container, and a container without any capabilities gains almost nothing from it.

configure_searxng() {
    local settings=/etc/searxng/settings.yml key
    key=$(sed -n 's/^  secret_key: "\(.*\)"$/\1/p' "$settings" 2>/dev/null) || true
    write_file /etc/containers/systemd/search.network <<'EOF'
[Network]
Subnet=10.89.1.0/24
EOF
    write_file /etc/containers/systemd/searxng.container <<EOF
[Unit]
Description=SearXNG, a private search engine

[Container]
Image=$SEARXNG_IMAGE
ContainerName=searxng
AutoUpdate=registry
Network=search.network
IP=$SEARCH_IP
User=977
Group=977
Volume=/etc/searxng:/etc/searxng:ro,U
Tmpfs=/var/cache/searxng:rw,size=64m,U
Environment=GRANIAN_HOST=0.0.0.0
ReadOnly=true
DropCapability=all

[Service]
Restart=always
RestartSec=5s
MemoryMax=1G
TasksMax=200

[Install]
WantedBy=multi-user.target
EOF
    write_file "$settings" 0600 <<EOF
# SearXNG. Everything that is not set here has its default value:
# https://docs.searxng.org/admin/settings/
use_default_settings: true

general:
  enable_metrics: false

server:
  base_url: https://$SEARCH_HOST/
  secret_key: "${key:-$(openssl rand -hex 32)}"
  # This server loads the pictures of the results, so other websites do not see your address.
  image_proxy: true
EOF
}

configure_authelia() {
    local secret users=/var/lib/authelia/users.yml policy=one_factor
    if (( TOTP )); then policy=two_factor; fi
    write_file /etc/containers/systemd/login.network <<'EOF'
[Network]
Subnet=10.89.0.0/24
# No way to the internet from here, only to this server.
Options=no_default_route=true
DisableDNS=true
EOF
    write_file /etc/containers/systemd/authelia.container <<EOF
[Unit]
Description=Authelia, the login page

[Container]
Image=$AUTHELIA_IMAGE
ContainerName=authelia
AutoUpdate=registry
Network=login.network
IP=$LOGIN_IP
User=1000
Group=1000
Volume=/etc/authelia:/config:ro,U
Volume=/var/lib/authelia:/data:U
Environment=AUTHELIA_SESSION_SECRET_FILE=/config/secrets/session
Environment=AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/config/secrets/storage
HealthCmd=none
ReadOnly=true
DropCapability=all

[Service]
Restart=always
RestartSec=5s
MemoryMax=600M
TasksMax=200

[Install]
WantedBy=multi-user.target
EOF
    write_file /etc/authelia/configuration.yml 0600 <<EOF
# Authelia. All settings: https://www.authelia.com/configuration/
# After a change: systemctl restart authelia
theme: auto

server:
  address: tcp://0.0.0.0:9091/
  disable_healthcheck: true

log:
  # From "info" on, the log would also contain what you search for.
  level: warn

authentication_backend:
  file:
    path: /data/users.yml
  # Forgotten passwords would need a mail. You can change the password on the login page.
  password_reset:
    disable: true

access_control:
  default_policy: deny
  rules:
    - domain: $SEARCH_HOST
      # one_factor: only the password, two_factor: also a code or a passkey
      policy: $policy

session:
  cookies:
    - domain: $DOMAIN
      authelia_url: https://$LOGIN_HOST
      default_redirection_url: https://$SEARCH_HOST
      inactivity: 1 day
      expiration: 1 week
      # With "remember me" at the login.
      remember_me: 3 months

regulation:
  # Locks out the address that guesses passwords, not your account.
  modes: [ip]
  max_retries: 5
  find_time: 5 minutes
  ban_time: 15 minutes

totp:
  issuer: $LOGIN_HOST

webauthn:
  display_name: $LOGIN_HOST

identity_validation:
  elevated_session:
    # Who logged in with a code can add another device or change the password without more questions.
    skip_second_factor: true

storage:
  local:
    path: /data/db.sqlite3

notifier:
  # Without such a code, Authelia asks for one from this file before it changes a device:
  # /var/lib/authelia/notification.txt
  filesystem:
    filename: /data/notification.txt

ntp:
  # The container has no internet, and chrony already keeps the clock right.
  disable_startup_check: true
EOF
    for secret in session storage; do
        if (( ! DRY_RUN )) && [[ ! -s /etc/authelia/secrets/$secret ]]; then
            openssl rand -hex 32 | write_file "/etc/authelia/secrets/$secret" 0600
        fi
    done
    if [[ -n $LOGIN_PASSWORD ]]; then
        write_file "$users" 0600 <<EOF
users:
  $LOGIN_USER:
    displayname: "$LOGIN_USER"
    password: "$(hash_password "$LOGIN_PASSWORD")"
    email: "$LOGIN_USER@$DOMAIN"
EOF
    fi
}

configure_search() {
    local attempt image
    if (( ! SEARCH )); then return 0; fi
    step "Setting up the search engine and its login"
    run install -d -m 0700 /etc/authelia /etc/authelia/secrets /etc/searxng /var/lib/authelia
    configure_searxng
    configure_authelia
    run systemctl daemon-reload
    for image in "$AUTHELIA_IMAGE" "$SEARXNG_IMAGE"; do
        info "Downloading $image"
        run podman pull --quiet "$image" >/dev/null
    done
    run systemctl restart authelia.service searxng.service
    if (( DRY_RUN )); then return 0; fi
    for (( attempt = 0; ; attempt++ )); do
        if curl -fsS --max-time 5 -o /dev/null "http://$LOGIN_IP:9091/api/health" 2>/dev/null &&
           curl -fsS --max-time 5 -o /dev/null "http://$SEARCH_IP:8080/healthz" 2>/dev/null; then break; fi
        if (( attempt == 60 )); then
            die "The containers do not answer. Look at: journalctl -u authelia -u searxng"
        fi
        sleep 2
    done
    if (( TOTP )); then
        # Fails if this login already has a code. Then the old one stays valid.
        TOTP_URI=$(podman exec authelia authelia storage user totp generate "$LOGIN_USER" \
            --config /config/configuration.yml --issuer "$LOGIN_HOST" 2>/dev/null | grep -o "otpauth://[^']*") || true
    fi
    ok "Search engine and login"
}

# --- VPN -----------------------------------------------------------------------------------------

configure_vpn() {
    local netdev=/etc/systemd/network/60-wg0.netdev clients=/etc/wireguard/clients
    local server_key peers="" device number key shared mtu attempt
    if (( ! VPN )); then return 0; fi
    step "Setting up the VPN"
    if (( DRY_RUN )); then info "would write: $netdev and one file for each device in $clients"; return 0; fi

    # Existing devices keep their keys.
    if [[ -e $netdev ]]; then
        server_key=$(sed -n 's/^PrivateKey=//p' "$netdev")
        peers=$(sed -n '/^\[WireGuardPeer\]/,$p' "$netdev")$'\n'
    else
        server_key=$(wg genkey)
    fi
    install -d -m 0700 /etc/wireguard "$clients"
    for device in $DEVICES; do
        if [[ $'\n'$peers == *$'\n'"# $device"$'\n'* ]]; then continue; fi
        number=2
        while [[ $peers == *"AllowedIPs=$VPN_NET4.$number/32"* ]]; do number=$(( number + 1 )); done
        key=$(wg genkey)
        shared=$(wg genpsk)
        peers+="
[WireGuardPeer]
# $device
PublicKey=$(wg pubkey <<<"$key")
PresharedKey=$shared
AllowedIPs=$VPN_NET4.$number/32
AllowedIPs=$VPN_NET6:$number/128
"
        write_file "$clients/$device.conf" 0600 <<EOF
[Interface]
PrivateKey = $key
Address = $VPN_NET4.$number/32, $VPN_NET6:$number/128
DNS = $VPN_NET4.1

[Peer]
PublicKey = $(wg pubkey <<<"$server_key")
PresharedKey = $shared
Endpoint = $IP4:$VPN_PORT
# Everything goes through the VPN. For less, list only the networks that should.
AllowedIPs = 0.0.0.0/0, ::/0
EOF
        NEW_DEVICES+=("$device")
    done

    mtu=$(cat "/sys/class/net/$(ip -4 route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')/mtu")
    {
        cat <<EOF
[NetDev]
Name=wg0
Kind=wireguard
MTUBytes=$(( mtu - 80 ))

[WireGuard]
ListenPort=$VPN_PORT
PrivateKey=$server_key

# The devices. To remove one, delete its part and reboot.
EOF
        sed '/./,$!d' <<<"$peers"
    } | write_file "$netdev" 0640 root:systemd-network
    {
        cat <<EOF
[Match]
Name=wg0

[Link]
RequiredForOnline=no

[Network]
Address=$VPN_NET4.1/24
EOF
        if (( HAS_IPV6 )); then echo "Address=$VPN_NET6:1/64"; fi
    } | write_file /etc/systemd/network/60-wg0.network
    # The server passes on packets for the VPN. The firewall decides which ones.
    write_file /etc/sysctl.d/95-services.conf <<<"net.ipv4.ip_forward = 1"
    sysctl -q -p /etc/sysctl.d/95-services.conf
    if (( ${#NEW_DEVICES[@]} )) && [[ -e /sys/class/net/wg0 ]]; then ip link delete wg0; fi
    networkctl reload
    for (( attempt = 0; attempt < 20; attempt++ )); do
        if [[ $(ip -4 address show dev wg0 2>/dev/null) == *" $VPN_NET4.1/"* ]]; then ok "VPN: $DEVICES"; return 0; fi
        sleep 0.5
    done
    die "The VPN interface wg0 did not start. Look at: journalctl -u systemd-networkd"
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

check_services() {
    local unit units=(nginx certbot-renew.timer) broken=() answer
    if (( DRY_RUN )) || ! needs_web; then return 0; fi
    step "Checking the services"
    if (( SEARCH )); then units+=(authelia searxng); fi
    for unit in "${units[@]}"; do
        if ! systemctl is-active --quiet "$unit"; then broken+=("$unit"); fi
    done
    if (( ${#broken[@]} )); then
        warn "Not running: ${broken[*]}. Look at: systemctl status ${broken[*]}"
    else
        ok "All services are running"
    fi
    if (( WEB )); then
        if curl -fsS --max-time 20 -o /dev/null "https://$DOMAIN/"; then ok "https://$DOMAIN"
        else warn "The website https://$DOMAIN does not answer."; fi
    fi
    if (( SEARCH )); then
        answer=$(curl -sS --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' "https://$SEARCH_HOST/") || true
        if [[ $answer == "302 https://$LOGIN_HOST/"* ]]; then ok "https://$SEARCH_HOST asks for the login first"
        else warn "https://$SEARCH_HOST did not lead to the login page (answer: $answer)."; fi
    fi
}

# --- End -----------------------------------------------------------------------------------------

# Shows a QR code on the screen only. It contains a secret, so it must not get into the log.
show_qr() {
    {
        printf '\n    \033[1m%s\033[0m\n\n' "$1"
        qrencode -t ansiutf8 -m 2
        if [[ -n ${2:-} ]]; then printf '    %s\n' "$2"; fi
        echo
    } >/dev/tty
    read -r -p "  Press Enter when you are done: " </dev/tty || true
}

show_secrets() {
    local device
    if [[ -z $TOTP_URI ]] && (( ! ${#NEW_DEVICES[@]} )); then return 0; fi
    step "Codes for your phone"
    if [[ -n $TOTP_URI ]]; then
        printf '%s' "$TOTP_URI" | show_qr "Login of the search engine: scan this with an authenticator app, for example Aegis" \
            "Or type this key into the app: $(sed 's/.*[?&]secret=\([^&]*\).*/\1/' <<<"$TOTP_URI")"
    fi
    for device in "${NEW_DEVICES[@]}"; do
        if ask_yn "Show the QR code of the VPN for \"$device\"?" 1; then
            grep -vE '^(#|$)' "/etc/wireguard/clients/$device.conf" |
                show_qr "VPN for \"$device\": scan this with the WireGuard app"
        fi
    done
}

finish() {
    step "Finished"
    if (( DRY_RUN )); then info "Dry run: nothing was changed."; return 0; fi
    if (( WEB )); then cat <<EOF

    Website
      https://$DOMAIN
      Put your files into /srv/www/$DOMAIN
EOF
    fi
    if (( SEARCH )); then cat <<EOF

    Search engine
      https://$SEARCH_HOST, user name: $LOGIN_USER
      Install new versions of the containers with: sudo podman auto-update
EOF
    fi
    if (( VPN )); then cat <<EOF

    VPN
      A computer needs the file /etc/wireguard/clients/NAME.conf, for a phone the QR code is enough.
      Delete the files from the server when your devices have them.
EOF
    fi
    if needs_web; then remind_of_records; fi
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
    if needs_web; then wait_for_records; fi
    add_packages
    configure_firewall
    configure_dns_server
    configure_web_server
    configure_search
    configure_vpn
    if needs_web; then configure_report; fi
    check_services
    show_secrets
    finish
}

main "$@"
