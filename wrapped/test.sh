#!/bin/bash
# Handshakes with the server in `wrapped`: ./wrapped/test.sh [PROGRAM]
program=${1:-bazel-bin/wrapped/wrapped.run}
cd "$(dirname "$0")/.."
here=/tmp/tls-test
mkdir -p $here
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout $here/key.pem -out $here/cert.pem \
    -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost -sha384 2>/dev/null
openssl x509 -in $here/cert.pem -outform DER -out $here/cert.der
openssl pkcs8 -topk8 -nocrypt -in $here/key.pem -outform DER -out $here/key.der
$program > $here/out 2>&1 &
server=$!
for _ in $(seq 50); do grep -q ready $here/out && break; sleep 0.1; done
echo "== curl"
curl -sS --max-time 5 --http1.1 --cacert $here/cert.pem https://localhost:18443/ --resolve localhost:18443:127.0.0.1
for groups in X25519MLKEM768 X25519; do
    echo "== openssl, $groups"
    (printf 'GET / HTTP/1.1\r\n\r\n'; sleep 1) | timeout 5 openssl s_client -connect 127.0.0.1:18443 -servername localhost \
        -CAfile $here/cert.pem -groups $groups -alpn h2 2>&1 |
        grep -i "protocol *:\|ALPN\|Verify return\|group\|signature type\|New, \|hello"
done
echo "== bytes that are not TLS"
(head -c 3000 /dev/urandom; sleep 0.5) | timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18443; cat >&3; head -c 100 <&3 | od -An -tx1 | head -2'
wait $server
echo "== server, exit code $?"
cat $here/out
