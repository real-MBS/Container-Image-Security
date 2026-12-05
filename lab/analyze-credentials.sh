#!/bin/sh
# Counts where the login password and session cookie can be read in plaintext.
# Port 80/443 = client <-> proxy, port 5000/8000 = proxy <-> application.
for f in cap-v1-nginx cap-v1-web cap-v2-nginx cap-v2-web; do
  p=/r/$f.pcap
  echo "=== $f"
  for port in 80 443 5000 8000; do
    n=$(tshark -r $p -Y "tcp.port==$port" 2>/dev/null | wc -l)
    [ "$n" -eq 0 ] && continue
    pw=$(tshark -r $p -Y "tcp.port==$port && urlencoded-form.key==\"password\"" -T fields -e urlencoded-form.value 2>/dev/null | grep -c .)
    pwv=$(tshark -r $p -Y "tcp.port==$port && urlencoded-form.key==\"password\"" -T fields -e urlencoded-form.value 2>/dev/null | head -1)
    ck=$(tshark -r $p -Y "tcp.port==$port && (http.cookie || http.set_cookie)" 2>/dev/null | wc -l)
    tls=$(tshark -r $p -Y "tcp.port==$port && tls" 2>/dev/null | wc -l)
    echo "port $port: packets=$n tls=$tls password_in_clear=$pw (value: $pwv) cookie_packets=$ck"
  done
  r=$(tshark -r $p -Y 'tcp.port==6379 && tcp.len>0' 2>/dev/null | wc -l)
  [ "$r" -gt 0 ] && echo "port 6379: payload packets=$r (RESP, plaintext)"
done
