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
issue alice clients clientAuth
issue mallory clients clientAuth
issue stranger strangers clientAuth
issue shop clients serverAuth subjectAltName=DNS:shop
issue late clients clientAuth "" "-not_before 20250101000000Z -not_after 20250201000000Z"
# The authority takes mallory's certificate back.
printf '[ca]\ndefault_ca=c\n[c]\ndatabase=index.txt\ncrlnumber=crlnumber\ndefault_md=sha384\ndefault_crl_days=30\n' > ca.cnf
: > index.txt; echo 01 > crlnumber
openssl ca -config ca.cnf -cert clients.pem -keyfile clients.key -revoke mallory.pem 2>/dev/null
openssl ca -config ca.cnf -cert clients.pem -keyfile clients.key -gencrl -out revoked.pem 2>/dev/null
