#!/usr/bin/env bash
#
# adddomain.sh
#
# Adds another domain to the mail server from hardened_arch-mail. Run it on the server, as root:
#
#   bash adddomain.sh example.org
#
# Every address of your first domain then also exists in the new one, with the same mailbox: next to
# you@example.com you have you@example.org, and you can send from both.
#
# At the end it shows the DNS records that the new domain needs. Run it again when you have created
# them, and it tells you whether they are right.
#
# It is the counterpart of adddomain.sh in emailwiz: https://github.com/LukeSmithxyz/emailwiz

set -Eeuo pipefail
export LC_ALL=C.UTF-8
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022

# hardened_arch-mail has created these files.
readonly DOMAINS=/etc/postfix/domains
readonly ADDRESSES=/etc/postfix/addresses
readonly KEYS=/etc/opendkim/keys
readonly SENDERS=/etc/opendkim/senders

die() { printf '\n\033[31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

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

# The part of the spam filter that knows the domains of this server.
own_domains() {
    local list
    list=$(awk '/^[^#]/ { gsub(/\./, "\\."); print $1 }' "$DOMAINS" 2>/dev/null | paste -sd '|') || true
    echo "# Created from $DOMAINS by hardened_arch-mail and adddomain.sh."
    echo "header   __FROM_OWN_DOMAIN  From:addr =~ /\\@(${list:-$DOMAIN})\$/i"
}

# add_line TABLE KEY VALUE : adds "KEY VALUE", unless the table already has the key.
add_line() {
    if ! awk -v key="$2" '$1 == key { found = 1 } END { exit !found }' "$1"; then
        printf '%-40s %s\n' "$2" "$3" >>"$1"
    fi
}

# Every address of the first domain, written with the new one.
new_addresses() {
    awk -v old="@$FIRST_DOMAIN" -v new="@$DOMAIN" '
        /^[^#]/ && substr($1, length($1) - length(old) + 1) == old {
            name = substr($1, 1, length($1) - length(old))
            sub(/^[^ \t]+[ \t]+/, "")
            print name new, $0
        }' "$ADDRESSES"
}

add_domain() {
    local addresses address mailbox key=/etc/opendkim/$DOMAIN.private
    # The key that signs the mail of this domain. Its public half is a DNS record.
    if [[ ! -s $key ]]; then
        (umask 077; openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key")
    fi
    chown opendkim:opendkim "$key"
    chmod 0400 "$key"
    add_line "$KEYS" "$DOMAIN" "$DOMAIN:mail:$key"
    add_line "$SENDERS" "*@$DOMAIN" "$DOMAIN"

    printf '\n    %s is new on this server, with these addresses:\n\n' "$DOMAIN"
    addresses=$(new_addresses)
    while read -r address mailbox; do
        add_line "$ADDRESSES" "$address" "$mailbox"
        printf '      %-36s mailbox: %s\n' "$address" "$mailbox"
    done <<<"$addresses"
    add_line "$DOMAINS" "$DOMAIN" "REJECT Log in on port 465 to send mail from this domain"
    own_domains >/etc/mail/spamassassin/own-domains.cf

    systemctl restart opendkim.service spamassassin.service
    systemctl reload postfix.service
    printf '\n    Your mail program logs in as before. Add the new address there as another sender (identity).\n'
    printf '    More addresses: %s\n' "$ADDRESSES"
}

check_records() {
    local file=/root/dns-records-$DOMAIN.txt key record type name value missing=0 records
    key=$(awk -v domain="$DOMAIN" '$1 == domain { split($2, part, ":"); print part[3] }' "$KEYS")
    records=("MX|$DOMAIN|10 $MAIL_HOST"
             "TXT|$DOMAIN|v=spf1 mx -all"
             "TXT|_dmarc.$DOMAIN|v=DMARC1; p=reject"
             "TXT|mail._domainkey.$DOMAIN|v=DKIM1; k=rsa; p=$(openssl pkey -in "$key" -pubout -outform DER | base64 -w 0)")
    : >"$file"
    # A restart makes unbound forget old answers.
    systemctl reset-failed unbound.service 2>/dev/null || true
    systemctl restart unbound.service
    for record in "${records[@]}"; do
        IFS='|' read -r type name value <<<"$record"
        printf '\n    %-5s %s\n          %s\n' "$type" "$name" "$value" >>"$file"
        if record_is_right "$type" "$name" "$value"; then continue; fi
        if (( ! missing )); then
            printf '\n    These DNS records are missing or different. Create them where you manage %s:\n' "$DOMAIN"
        fi
        missing=1
        printf '\n    %-5s %s\n          %s\n' "$type" "$name" "$value"
        if [[ -n $FOUND ]]; then printf '          now it is: %s\n' "${FOUND//$'\n'/, }"; fi
    done
    if (( missing )); then
        printf '\n    Many providers want only the part before .%s as the name, and @ for %s itself.\n' "$DOMAIN" "$DOMAIN"
        printf '    The list is also in %s\n    Run this script again to check the records.\n\n' "$file"
    else
        printf '\n    \033[32m[ok]\033[0m The DNS records of %s are right.\n\n' "$DOMAIN"
    fi
}

if [[ $# -ne 1 || $1 == -* ]]; then
    awk 'NR > 2 && !/^#/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"
    exit 1
fi
DOMAIN=${1,,}
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
if [[ ! $DOMAIN =~ ^$label(\.$label)*\.[a-z][a-z0-9-]*[a-z0-9]$ ]] || (( ${#DOMAIN} > 200 )); then
    die "\"$1\" is not a valid domain. It looks like this: example.org"
fi
if [[ $EUID -ne 0 ]]; then die "Run this script as root."; fi
if [[ ! -s $DOMAINS || ! -s $KEYS ]]; then die "There is no mail server from hardened_arch-mail here. Run that script first."; fi
trap 'die "Line $LINENO failed: $BASH_COMMAND. Fix the cause and run the script again."' ERR

FIRST_DOMAIN=$(postconf -h mydomain)
MAIL_HOST=$(postconf -h myhostname)
if awk -v domain="$DOMAIN" '$1 == domain { found = 1 } END { exit !found }' "$DOMAINS"; then
    printf '\n    %s is already set up on this server.\n' "$DOMAIN"
else
    add_domain
fi
check_records
