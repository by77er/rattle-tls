#!/bin/bash
# Makes test authorities and certificates in the folder $1. Their keys protect nothing.
set -e
mkdir -p "$1"; cd "$1"
curve="-newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -sha384"
for name in servers clients strangers; do
    openssl req -x509 $curve -keyout $name.key -out $name.pem -days 30 -subj "/CN=test $name" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
done 2>/dev/null
issue() { # name, authority, purpose, more extensions, more options
    openssl req $curve -keyout $1.key -out $1.csr -subj "/CN=$1" 2>/dev/null
    printf "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=$3\n$4\n" > $1.ext
    openssl x509 -req -in $1.csr -CA $2.pem -CAkey $2.key -sha384 -extfile $1.ext -out $1.pem ${5:--days 30} 2>/dev/null
}
issue localhost servers serverAuth subjectAltName=DNS:localhost
issue tiles.example servers serverAuth subjectAltName=DNS:tiles.example
issue alice clients clientAuth
issue mallory clients clientAuth
issue stranger strangers clientAuth
issue shop clients serverAuth subjectAltName=DNS:shop
issue late clients clientAuth "" "-not_before 20250101000000Z -not_after 20250201000000Z"
# Two authorities below `clients`, and a client of each, who shows both certificates.
for name in middle gone; do
    openssl req $curve -keyout $name.key -out $name.csr -subj "/CN=test $name" 2>/dev/null
    printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > $name.ext
    openssl x509 -req -in $name.csr -CA clients.pem -CAkey clients.key -sha384 -extfile $name.ext -out $name.pem -days 30 2>/dev/null
done
issue deep middle clientAuth; cat middle.pem >> deep.pem
issue lost gone clientAuth; cat gone.pem >> lost.pem
# A client who also shows a certificate that has no part in its chain.
cat alice.pem strangers.pem > extra.pem; cp alice.key extra.key

# `clients` takes back the certificates of mallory and `gone`.
list() { # authority, what it takes back
    mkdir -p ca-$1; : > ca-$1/index.txt; echo 01 > ca-$1/number
    printf "[ca]\ndefault_ca=c\n[c]\ndatabase=ca-$1/index.txt\ncrlnumber=ca-$1/number\ndefault_md=sha384\ndefault_crl_days=30\n" > ca-$1/cnf
    for it in $2; do openssl ca -config ca-$1/cnf -cert $1.pem -keyfile $1.key -revoke $it.pem 2>/dev/null; done
    openssl ca -config ca-$1/cnf -cert $1.pem -keyfile $1.key -gencrl -out $1.crl 2>/dev/null
}
list clients "mallory gone"; list middle; list gone
cat clients.crl middle.crl gone.crl > revoked.pem
openssl crl -in clients.crl -outform DER -out revoked.der
openssl ca -config ca-clients/cnf -cert clients.pem -keyfile clients.key -gencrl -crl_lastupdate 20250101000000Z -crl_nextupdate 20250201000000Z -out old.crl 2>/dev/null
# A key whose line breaks were lost.
tr -d '\n' < localhost.key > flat.key
