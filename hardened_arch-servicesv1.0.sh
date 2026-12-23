#!/usr/bin/env bash
#
# hardened_arch-services v1.0
#
# Installs your services on a server that was set up with hardened_arch-server. Run it once, as root,
# after the reboot that finishes the hardening:
#
#   bash hardened_arch-servicesv1.0.sh             asks a few questions, then does the rest on its own
#   bash hardened_arch-servicesv1.0.sh --dry-run   changes nothing, only shows what it would do
#
# You choose which of these it installs:
#   - Mail server: Postfix, Dovecot, OpenDKIM and SpamAssassin
#   - Website: nginx with certificates from Let's Encrypt
#   - SearXNG, a private search engine in a container, behind a login page (Authelia)
#   - WireGuard VPN for your phone and your computer
#
# You need a domain and access to its DNS records. The script shows the records to create and waits
# until they are there.
#
# Good to know:
#   - Mail accounts and the login of the search engine are not accounts of this server. Their
#     passwords do not work for SSH, and SSH itself stays as it is.
#   - Passwords are never written to a file, only their Argon2 hashes.
#   - You can run the script again, for example after an error. Keys, mail and passwords stay.
#
# The mail and web settings follow GrapheneOS's own mail server, made smaller for one person:
# https://github.com/GrapheneOS/mail.grapheneos.org

set -Eeuo pipefail
export LC_ALL=C.UTF-8
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset TMOUT 2>/dev/null || true
umask 022

readonly VERSION="1.0 (2026-12-22)"

# --- Values you may want to change ---------------------------------------------------------------

readonly MAX_MAIL_MIB=50          # the largest mail that can be sent or received
readonly VPN_PORT=51820
readonly VPN_NET4=10.66.66        # the server is .1, the devices are .2, .3, ...
readonly VPN_NET6=fd66:66:66:
readonly SEARXNG_IMAGE=ghcr.io/searxng/searxng:latest
readonly AUTHELIA_IMAGE=ghcr.io/authelia/authelia:4

# --- Paths and state -----------------------------------------------------------------------------

readonly CONF_DIR=/etc/server-hardening           # created by hardened_arch-server
readonly ANSWERS=$CONF_DIR/services.conf          # your answers for the next run, without passwords
readonly LOG_FILE=/var/log/server-services.log
readonly RECORDS_FILE=/root/dns-records.txt
readonly DKIM_KEY=/etc/opendkim/mail.private
readonly LOGIN_IP=10.89.0.2                       # the containers, reachable only from this server
readonly SEARCH_IP=10.89.1.2
BACKUP_DIR=/var/lib/server-hardening/services-backup/$(date +%Y%m%d-%H%M%S)
readonly BACKUP_DIR

DRY_RUN=0
CURRENT_STEP="Start"
LAST_COMMAND=""
WARNINGS=()

DOMAIN=""
MAIL=1 MAIL_HOST="" MAIL_ADDRESS="" MAIL_PASSWORD=""
WEB=1 WWW=0
SEARCH=1 SEARCH_HOST="" LOGIN_HOST="" LOGIN_USER="" LOGIN_PASSWORD="" TOTP=1 TOTP_URI=""
VPN=1 DEVICES="phone laptop"
NEW_DEVICES=()

USED_NAMES=()
IP4="" IP6="" HAS_IPV6=0
DKIM_RECORD=""
RECORDS=()

# What every service below may not do: change the system, see other processes or load anything new.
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

usage() {
    sed -n '3,27p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

parse_arguments() {
    while (( $# )); do
        case $1 in
            --dry-run) DRY_RUN=1 ;;
            --version) echo "hardened_arch-services $VERSION"; exit 0 ;;
            -h | --help) usage; exit 0 ;;
            *) die "Unknown option: $1 (try --help)" ;;
        esac
        shift
    done
}

# --- 1. Checks: stop before touching anything if this server is not ready ------------------------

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
        die "The DNS server on this machine (unbound) does not work. Mail needs it. Look at: systemctl status unbound"
    fi
    ok "DNS"

    IP4=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p') || true
    IP6=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | sed -n 's/.* src \([23][0-9a-f:]*\).*/\1/p') || true
    if [[ $(ip -6 address show dev lo 2>/dev/null) == *::1/128* ]]; then HAS_IPV6=1; fi
    if [[ -z $IP4 ]]; then die "This server has no IPv4 address. Most mail servers and networks need one."; fi
    ok "Address: $IP4${IP6:+ and $IP6}"
}

# --- 2. Questions: everything is asked here ------------------------------------------------------

# The account that owns the website's files: the admin account from the first script.
admin_name() {
    local name=${SUDO_USER:-}
    if [[ -z $name || $name == root ]]; then name=$(getent group wheel | cut -d: -f4 | cut -d, -f1) || true; fi
    printf '%s' "${name:-root}"
}

ask_questions() {
    local hostname guess private='^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'
    step "Questions (Enter accepts the value in brackets)"
    if [[ -e $ANSWERS ]]; then
        # shellcheck source=/dev/null
        . "$ANSWERS"
        info "The answers of the last run are in brackets. What you answer with n now is not reachable"
        info "afterwards, even if it was installed before."
    fi
    if (( DRY_RUN )); then info "Dry run: passwords are not asked."; fi

    if [[ $IP4 =~ $private ]]; then
        ask_word "This server is behind a router. Its IPv4 address on the internet" "" '[0-9]+(\.[0-9]+){3}' "It looks like this: 45.9.148.10"
        IP4=$REPLY_WORD
    fi

    hostname=$(cat /etc/hostname 2>/dev/null) || true
    guess=$DOMAIN
    if [[ -z $guess && $hostname == *.*.* ]]; then guess=${hostname#*.}; fi
    if [[ -z $guess && $hostname == *.* ]]; then guess=$hostname; fi
    ask_host "Your domain" "$guess"
    if [[ $REPLY_HOST != "$DOMAIN" ]]; then MAIL_HOST="" SEARCH_HOST="" LOGIN_HOST="" MAIL_ADDRESS=""; fi
    DOMAIN=$REPLY_HOST
    USED_NAMES+=("www.$DOMAIN")

    if ask_yn "Mail server?" "$MAIL"; then
        MAIL=1
        guess=$MAIL_HOST
        if [[ -z $guess && $hostname == *".$DOMAIN" ]]; then guess=$hostname; fi
        ask_host "  Name of the mail server" "${guess:-mail.$DOMAIN}" "$DOMAIN"
        MAIL_HOST=$REPLY_HOST
        guess=${MAIL_ADDRESS%@*}
        ask_word "  Your mail address, the part before @$DOMAIN" "${guess:-$(admin_name)}" '[a-z0-9]([a-z0-9._-]{0,60}[a-z0-9])?' "Type only what comes before the @, with lowercase letters, digits, dots, - and _."
        MAIL_ADDRESS=$REPLY_WORD@$DOMAIN
        if (( ! DRY_RUN )); then
            if grep -qs "^$MAIL_ADDRESS:" /etc/dovecot/users; then
                ask_password "  New password for $MAIL_ADDRESS (empty keeps the current one)" 1
            else
                ask_password "  Password for $MAIL_ADDRESS" 0
            fi
            MAIL_PASSWORD=$REPLY_PASSWORD
        fi
    else
        MAIL=0
    fi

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
    if (( ! MAIL && ! WEB && ! SEARCH && ! VPN )); then echo "  Nothing to install."; exit 0; fi

    echo
    echo "  Domain:         $DOMAIN"
    if (( MAIL )); then echo "  Mail server:    $MAIL_HOST, address $MAIL_ADDRESS"; fi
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
    echo
    if ! ask_yn "Start?" 1; then echo "  Nothing was changed."; exit 0; fi
    declare -p DOMAIN MAIL MAIL_HOST MAIL_ADDRESS WEB SEARCH SEARCH_HOST LOGIN_HOST LOGIN_USER TOTP VPN DEVICES |
        sed 's/^declare -[^ ]* //' | write_file "$ANSWERS" 0600
}

needs_web() { (( MAIL || WEB || SEARCH )); }

open_ports() {
    local ports=()
    if (( MAIL )); then ports+=(25 465 993); fi
    if needs_web; then ports+=(80); fi
    if (( WEB || SEARCH )); then ports+=(443); fi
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
    printf '\n----- %s  hardened_arch-services %s -----\n' "$(date -u '+%F %T UTC')" "$VERSION"
}

# --- 3. DNS records ------------------------------------------------------------------------------

# Every mail that leaves this server is signed with this key. Its public half is a DNS record.
prepare_dkim_key() {
    if (( DRY_RUN )); then DKIM_RECORD="v=DKIM1; k=rsa; p=(the key is created in the real run)"; return 0; fi
    if [[ ! -s $DKIM_KEY ]]; then
        install -d -m 0700 "${DKIM_KEY%/*}"
        (umask 077; openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$DKIM_KEY")
    fi
    DKIM_RECORD="v=DKIM1; k=rsa; p=$(openssl pkey -in "$DKIM_KEY" -pubout -outform DER | base64 -w 0)"
}

# Each entry: need|type|name|value. "web" records are needed for the certificates, "mail" records for
# the mail server. "extra" records can be left out.
plan_records() {
    local host hosts=()
    if (( MAIL )); then hosts+=("$MAIL_HOST"); fi
    if (( WEB )); then hosts+=("$DOMAIN"); fi
    if (( SEARCH )); then hosts+=("$SEARCH_HOST" "$LOGIN_HOST"); fi
    RECORDS=()
    for host in "${hosts[@]}"; do RECORDS+=("web|A|$host|$IP4"); done
    if (( MAIL )); then
        prepare_dkim_key
        RECORDS+=("mail|MX|$DOMAIN|10 $MAIL_HOST"
                  "mail|TXT|$DOMAIN|v=spf1 mx -all"
                  "mail|TXT|_dmarc.$DOMAIN|v=DMARC1; p=reject"
                  "mail|TXT|mail._domainkey.$DOMAIN|$DKIM_RECORD"
                  "mail|PTR|$IP4|$MAIL_HOST")
    fi
    if (( WEB )); then
        RECORDS+=("extra|A|www.$DOMAIN|$IP4")
        hosts+=("www.$DOMAIN")
    fi
    if [[ -z $IP6 ]]; then return 0; fi
    for host in "${hosts[@]}"; do RECORDS+=("extra|AAAA|$host|$IP6"); done
    if (( MAIL )); then RECORDS+=("extra|PTR|$IP6|$MAIL_HOST"); fi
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

# Compares the plan with reality. Sets OPEN (what is missing) and BLOCKING (certificates need it).
check_records() {
    local record need type name value found
    OPEN=() BLOCKING=0 WWW=0
    # A restart makes unbound forget old answers.
    systemctl reset-failed unbound.service 2>/dev/null || true
    systemctl restart unbound.service
    for record in "${RECORDS[@]}"; do
        IFS='|' read -r need type name value <<<"$record"
        found=$(lookup "$type" "$name")
        # Other TXT records of the same name do not matter, for example the ones of search engines.
        if [[ $type == TXT ]]; then found=$(grep "^${value%%[; ]*}" <<<"$found") || true; else found=${found,,}; fi
        # The priority of the mail server does not matter if it is the only one.
        if [[ $type == MX ]]; then found=$(sed "s/^[0-9]* ${value#* }$/$value/" <<<"$found"); fi
        if [[ $found == "$value" ]]; then
            if [[ $type == A && $name == "www.$DOMAIN" ]]; then WWW=1; fi
            continue
        fi
        OPEN+=("$need|$type|$name|$value|${found//$'\n'/, }")
        if [[ $need == web ]]; then BLOCKING=1; fi
        if [[ $type == AAAA && -n $found ]]; then wrong_ipv6 "$name"; fi
    done
    if [[ -n $IP6 ]]; then return 0; fi
    for record in "${RECORDS[@]}"; do
        IFS='|' read -r need type name value <<<"$record"
        if [[ $type != A ]]; then continue; fi
        found=$(lookup AAAA "$name")
        if [[ -z $found ]]; then continue; fi
        OPEN+=("$need|AAAA|$name|(delete this record, the server has no IPv6)|$found")
        wrong_ipv6 "$name"
    done
}

# Let's Encrypt prefers IPv6, so a wrong AAAA record stops the certificate as well.
wrong_ipv6() {
    if [[ $1 == "www.$DOMAIN" ]]; then WWW=0; else BLOCKING=1; fi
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
    if ! needs_web; then return 0; fi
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

# --- 4. Packages ---------------------------------------------------------------------------------

install_packages() {
    local module modules=() packages=()
    step "Updating the system and installing packages"
    if needs_web; then packages+=(nginx certbot); fi
    if (( MAIL )); then packages+=(postfix dovecot pigeonhole opendkim spamassassin argon2); fi
    if (( SEARCH )); then packages+=(argon2 qrencode); fi
    if (( VPN )); then packages+=(wireguard-tools qrencode); modules+=(wireguard nft_chain_nat nft_masq); fi

    # Before the update: a new kernel deletes the modules of the running one. This server also loads
    # no modules on its own, so they are listed for the next boot.
    for module in "${modules[@]}"; do run modprobe "$module"; done
    if (( VPN )); then printf '%s\n' "${modules[@]}" | write_file /etc/modules-load.d/60-services.conf; fi

    run pacman -Sy --noconfirm --needed archlinux-keyring
    mapfile -t packages < <(printf '%s\n' "${packages[@]}" | sort -u)
    run pacman -Su --noconfirm --needed "${packages[@]}"
    ok "Packages"
}

# --- 5. Firewall ---------------------------------------------------------------------------------

configure_firewall() {
    local file=$CONF_DIR/firewall.d/services.nft
    step "Opening the ports in the firewall"
    {
        cat <<EOF
# Created by hardened_arch-services. /etc/nftables.conf includes this file.
# Apply a change with: nft -f /etc/nftables.conf
EOF
        if (( MAIL )); then cat <<EOF

# Mail. 25: mail from other servers, 465: your programs send mail, 993: your programs read mail.
add element inet filter tcp_open { 25, 465, 993 }
# Postfix delivers your mail to other servers, and the spam filter downloads its rules.
insert rule inet filter output meta skuid $(id -u postfix 2>/dev/null || echo postfix) tcp dport 25 accept
insert rule inet filter output meta skuid $(id -u spamd 2>/dev/null || echo spamd) tcp dport { 80, 443 } accept
EOF
        fi
        if needs_web; then cat <<EOF

# Web server. Let's Encrypt checks port 80 before it renews a certificate.
add element inet filter tcp_open { $( (( WEB || SEARCH )) && echo "80, 443" || echo 80) }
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
    } | write_file "$file"
    if (( DRY_RUN )); then return 0; fi
    if ! nft -c -f /etc/nftables.conf; then
        rm -f -- "$file"
        die "The new firewall rules do not load, so nothing was changed in the firewall."
    fi
    nft -f /etc/nftables.conf
    ok "Open: $(open_ports)"
}

# --- 6. DNS server -------------------------------------------------------------------------------

configure_dns_server() {
    local include='include: "/etc/unbound/services.conf"' config=/etc/unbound/unbound.conf name attempt
    if (( ! MAIL && ! VPN )); then return 0; fi
    step "Extending the DNS server"
    {
        echo "server:"
        if (( MAIL )); then
            echo "    # The spam filter asks these lists. They answer with addresses like 127.0.0.2, which"
            echo "    # unbound would throw away otherwise."
            for name in zen.spamhaus.org dbl.spamhaus.org dwl.spamhaus.org multi.surbl.org multi.uribl.com \
                        bl.spamcop.net psbl.surriel.com bl.mailspike.net wl.mailspike.net list.dnswl.org \
                        fresh.fmb.la iadb.isipp.com bl.score.senderscore.com sa-trusted.bondedsender.org \
                        sa-accredit.habeas.com bl.btcblack.it; do
                echo "    private-domain: $name"
            done
        fi
        if (( VPN )); then
            echo "    # The devices in the VPN."
            echo "    interface: $VPN_NET4.1"
            echo "    ip-freebind: yes"
            echo "    access-control: $VPN_NET4.0/24 allow"
        fi
    } | write_file /etc/unbound/services.conf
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

# --- 7. Web server and certificates --------------------------------------------------------------

certificate_exists() { [[ -e /etc/letsencrypt/live/$1/fullchain.pem ]]; }

listen_on() {
    printf '        listen %s;\n' "$1"
    if (( HAS_IPV6 )); then printf '        listen [::]:%s;\n' "$1"; fi
}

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
    if (( MAIL )); then names+=("$MAIL_HOST"); fi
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

    # Requests that do not use one of the names below get no answer.
    server {
$(listen_on "80 default_server")
        return 444;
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

get_certificate() {  # get_certificate NAME... : the first name is also the name of the certificate
    local name options=()
    for name in "$@"; do options+=(--domain "$name"); done
    info "Certificate for $*"
    if ! run certbot certonly --quiet --non-interactive --agree-tos --register-unsafely-without-email \
        --webroot --webroot-path /srv/certbot --key-type ecdsa --cert-name "$1" \
        --keep-until-expiring --renew-with-new-domains \
        --deploy-hook "systemctl try-reload-or-restart nginx postfix dovecot" "${options[@]}"; then
        die "There is no certificate for $*. The reason is above. Often it is a DNS record that is
        wrong or too new. Let's Encrypt allows only a few failed attempts per hour."
    fi
}

configure_web_server() {
    local site=/srv/www/$DOMAIN owner
    if ! needs_web; then return 0; fi
    step "Setting up the web server and getting certificates"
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

    if (( MAIL )); then get_certificate "$MAIL_HOST"; fi
    if (( WEB && WWW )); then get_certificate "$DOMAIN" "www.$DOMAIN"; elif (( WEB )); then get_certificate "$DOMAIN"; fi
    if (( SEARCH )); then get_certificate "$SEARCH_HOST" "$LOGIN_HOST"; fi

    nginx_config | write_file /etc/nginx/nginx.conf
    run systemctl reload nginx.service
    start_service certbot-renew.timer
    ok "Web server and certificates, renewed on their own"
}

# --- 8. Mail server ------------------------------------------------------------------------------
#
# The way of a mail that arrives:  port 25 -> Postfix -> Dovecot -> SpamAssassin -> INBOX or Junk
# The way of a mail that you send: port 465 -> Postfix -> OpenDKIM signs it -> the other server

configure_signing() {
    write_file /etc/opendkim/opendkim.conf <<EOF
# Signs the mail that leaves this server. SpamAssassin checks the signatures of mail that arrives.
Mode              s
Domain            $DOMAIN
Selector          mail
KeyFile           $DKIM_KEY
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

# Mail that claims to be from your domain but was not signed by this server.
header   __FROM_OWN_DOMAIN  From:addr =~ /\\@${DOMAIN//./\\.}\$/i
meta     FORGED_OWN_DOMAIN  __FROM_OWN_DOMAIN && !DKIM_VALID_AU && !NO_RELAYS && !ALL_TRUSTED
describe FORGED_OWN_DOMAIN  Claims to be from your domain, but this server did not sign it
score    FORGED_OWN_DOMAIN  10
EOF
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
    local addresses=/etc/postfix/addresses name protocols=all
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
# Only the addresses in the table "addresses". The accounts of this server get no mail.
virtual_mailbox_domains = \$mydomain
virtual_mailbox_maps = texthash:$addresses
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
    check_sender_access inline:{ { \$mydomain = REJECT Log in on port 465 to send mail from this domain } }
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
    if ! grep -qs "^${MAIL_ADDRESS}[[:space:]]" "$addresses"; then
        {
            if [[ -e $addresses ]]; then
                cat "$addresses"
            else
                cat <<EOF
# The addresses of this server, and the mail account that gets their mail. The account can also send
# from all of its addresses.
#
# To add an address, add a line and run: systemctl reload postfix
# This line would take the mail for every other address of the domain:
#   @$DOMAIN   $MAIL_ADDRESS

EOF
            fi
            printf '%-40s %s\n' "$MAIL_ADDRESS" "$MAIL_ADDRESS"
            for name in postmaster abuse root; do
                if [[ $name@$DOMAIN == "$MAIL_ADDRESS" ]]; then continue; fi
                if grep -qs "^$name@${DOMAIN}[[:space:]]" "$addresses"; then continue; fi
                printf '%-40s %s\n' "$name@$DOMAIN" "$MAIL_ADDRESS"
            done
        } | write_file "$addresses"
    fi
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
    for profile in /etc/apparmor.d/usr.*.dovecot*; do
        if [[ ! -e $profile || -L /etc/apparmor.d/disable/${profile##*/} ]]; then continue; fi
        run mkdir -p /etc/apparmor.d/disable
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
    if (( ! MAIL )); then return 0; fi
    step "Setting up the mail server"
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

# --- 9. Search engine ----------------------------------------------------------------------------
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

# --- 10. VPN -------------------------------------------------------------------------------------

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

# --- 11. Daily report ----------------------------------------------------------------------------

# The daily report of hardened_arch-server knows about packages, but not about these things.
configure_report() {
    if ! needs_web; then return 0; fi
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

# --- 12. Does everything work? -------------------------------------------------------------------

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
    local unit units=() broken=() answer
    if (( DRY_RUN )) || ! needs_web; then return 0; fi
    step "Checking the services"
    if needs_web; then units+=(nginx certbot-renew.timer); fi
    if (( MAIL )); then units+=(postfix dovecot opendkim spamassassin); fi
    if (( SEARCH )); then units+=(authelia searxng); fi
    for unit in "${units[@]}"; do
        if ! systemctl is-active --quiet "$unit"; then broken+=("$unit"); fi
    done
    if (( ${#broken[@]} )); then
        warn "Not running: ${broken[*]}. Look at: systemctl status ${broken[*]}"
    elif (( ${#units[@]} )); then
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
    if (( MAIL )); then
        if [[ -n $MAIL_PASSWORD ]]; then test_mail; fi
        test_delivery
    fi
}

# --- 13. End -------------------------------------------------------------------------------------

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
    local open
    step "Finished"
    if (( DRY_RUN )); then info "Dry run: nothing was changed."; return 0; fi
    if (( MAIL )); then cat <<EOF

    Mail program
      Address and user name:  $MAIL_ADDRESS
      Incoming (IMAP):        $MAIL_HOST, port 993, SSL/TLS
      Outgoing (SMTP):        $MAIL_HOST, port 465, SSL/TLS
      More addresses:         /etc/postfix/addresses
      More accounts:          /etc/dovecot/users
EOF
    fi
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
    if needs_web; then
        check_records
        open=$(show_group "These DNS records are still missing or different:" needed "${OPEN[@]}")
        if [[ -n $open ]]; then printf '%s\n' "$open"; fi
    fi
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
    install_packages
    configure_firewall
    configure_dns_server
    configure_web_server
    configure_mail
    configure_search
    configure_vpn
    configure_report
    check_services
    show_secrets
    finish
}

main "$@"
