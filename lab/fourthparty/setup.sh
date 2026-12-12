#!/bin/sh
# Fourth-party DNS lab (Stage 7 plan, "Signals and rules"), for
# fourthparty's TestDNSLab: one authoritative BIND on 127.0.0.1:5311 serving a
# supplier zone whose names point into two CDN zones, a DNS provider's zone
# and a mail provider's zone. Recursion is on for 127.0.0.1 only, so the
# server follows a CNAME from one of its zones into another, as a resolver
# would. Usage: setup.sh DIR ; stop with: kill $(cat DIR/named.pid)
set -e
D=${1:-/tmp/fplab}
rm -rf "$D"; mkdir -p "$D"; cd "$D"
soa() { printf '$TTL 300\n@ IN SOA ns1.dns-x.test. host.%s. 1 3600 600 86400 300\n@ IN NS ns1.dns-x.test.\n' "$1"; }
{ soa supplier-one.test; cat <<Z
@   IN MX 10 mx1.mail-y.test.
www IN CNAME d123.cdn-a.test.
api IN CNAME e9.cdn-b.test.
sso IN A 192.0.2.77
legacy IN CNAME www
deep IN CNAME hop1.cdn-a.test.
Z
} > supplier-one.test.db
{ soa cdn-a.test; echo "d123 IN A 192.0.2.80"; echo "d123 IN AAAA 2001:db8::80"; echo "hop1 IN CNAME hop2"; echo "hop2 IN CNAME e9.cdn-b.test."; } > cdn-a.test.db
{ soa cdn-b.test; echo "e9 IN A 192.0.2.81"; } > cdn-b.test.db
{ soa dns-x.test; echo "ns1 IN A 127.0.0.1"; } > dns-x.test.db
{ soa mail-y.test; echo "mx1 IN A 192.0.2.90"; } > mail-y.test.db
{
  echo "options { directory \"$D\"; listen-on port 5311 { 127.0.0.1; }; listen-on-v6 { none; }; pid-file \"$D/named.pid\"; recursion yes; allow-recursion { 127.0.0.1; }; dnssec-validation no; allow-query { any; }; };"
  for z in *.db; do n=${z%.db}; echo "zone \"$n\" { type primary; file \"$D/$z\"; };"; done
} > named.conf
named-checkconf named.conf
chown -R bind "$D" 2>/dev/null || true
N=${NAMED:-named}
"$N" -c "$D/named.conf" -u bind -L "$D/log" 2>/dev/null || "$N" -c "$D/named.conf" -L "$D/log"
sleep 1; echo "lab ready in $D"
