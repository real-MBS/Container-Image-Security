#!/bin/sh
# Summarises the tshark captures. Run inside nicolaka/netshoot with results mounted at /r.
for f in cap-v1-nginx cap-v1-web cap-v2-nginx cap-v2-web; do
  p=/r/$f.pcap
  echo "=== $f"
  echo "packets: $(tshark -r $p 2>/dev/null | wc -l)"
  echo "-- protocol hierarchy:"
  tshark -r $p -q -z io,phs 2>/dev/null | grep -E 'frames' | sed 's/^ */  /' | head -16
  echo "-- HTTP requests:"
  tshark -r $p -Y http.request -T fields -e ip.src -e ip.dst -e http.request.method -e http.request.uri 2>/dev/null | sort | uniq -c | head -10
  echo "-- form values in clear:"
  tshark -r $p -Y urlencoded-form -T fields -e urlencoded-form.key -e urlencoded-form.value 2>/dev/null | sort | uniq -c | head -6
  echo "-- packets with cookies in clear: $(tshark -r $p -Y 'http.cookie || http.set_cookie' 2>/dev/null | wc -l)"
  echo "-- TLS packets: $(tshark -r $p -Y tls 2>/dev/null | wc -l)"
  tshark -r $p -Y 'tls.handshake.type==2' -T fields -e tls.handshake.version -e tls.handshake.ciphersuite -e tls.handshake.extensions.supported_version 2>/dev/null | sort | uniq -c | head -3
  echo "-- port 6379 packets with payload: $(tshark -r $p -Y 'tcp.port==6379 && tcp.len>0' 2>/dev/null | wc -l)"
  echo "-- redis commands seen:"
  tshark -r $p -Y 'tcp.dstport==6379 && tcp.len>0' -T fields -e tcp.payload 2>/dev/null | tr -d '\n,' | xxd -r -p | tr -d '\r' | grep -E '^[A-Za-z]{3,}$' | sort | uniq -c | sort -rn | head -10
  echo "-- AUTH command and argument:"
  tshark -r $p -Y 'tcp.dstport==6379 && tcp.len>0' -T fields -e tcp.payload 2>/dev/null | tr -d '\n,' | xxd -r -p | tr -d '\r' | grep -i -A2 '^auth$' | head -3
done
