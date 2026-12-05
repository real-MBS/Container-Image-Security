# Runs the full multi-layer assessment (Trivy, Nmap, tshark) on the baseline (v1)
# and hardened (v2) deployments. Results are written to .\results.
# Usage: powershell -ExecutionPolicy Bypass -File run-experiments.ps1
$ErrorActionPreference = 'Continue'
$L = $PSScriptRoot
$R = Join-Path $L 'results'
New-Item -ItemType Directory -Force $R, (Join-Path $L 'certs') | Out-Null
Set-Location $L
$timing = New-Object System.Collections.Generic.List[object]
function Time-Step([string]$name, [scriptblock]$block) {
  $t = Measure-Command { & $block | Out-Host }
  $timing.Add([pscustomobject]@{ step = $name; seconds = [math]::Round($t.TotalSeconds, 1) })
  Write-Host ("[{0}] {1:N1}s" -f $name, $t.TotalSeconds)
}
$trivy = @('run', '--rm', '-v', '/var/run/docker.sock:/var/run/docker.sock', '-v', 'trivy-cache:/root/.cache', '-v', "${R}:/out", 'aquasec/trivy:latest')

# ---------- 0. Preparation ----------
if (-not (Test-Path "$L\certs\lab.crt")) {
  docker run --rm -v "${L}\certs:/c" nicolaka/netshoot openssl req -x509 -newkey rsa:2048 -nodes -keyout /c/lab.key -out /c/lab.crt -days 30 -subj "/CN=lab.local"
}
$rand = { -join ((48..57) + (97..102) | Get-Random -Count 32 | ForEach-Object { [char]$_ }) }
"SECRET_KEY=$(& $rand)`nREDIS_PASSWORD=$(& $rand)" | Set-Content -Encoding ascii "$L\runtime.env"
Time-Step 'build-v1' { docker compose -f compose-v1.yml build }
Time-Step 'build-v2' { docker compose -f compose-v2.yml --env-file runtime.env build }
Time-Step 'trivy-db-download' { docker @trivy image --download-db-only }

# ---------- 1. Image layer: Trivy ----------
$images = [ordered]@{ 'nginx-v1' = 'nginx:1.21'; 'web-v1' = 'lab-web:v1'; 'redis-v1' = 'redis:6.0';
                      'nginx-v2' = 'nginx:1.27-alpine'; 'web-v2' = 'lab-web:v2'; 'redis-v2' = 'redis:7-alpine' }
foreach ($k in $images.Keys) {
  Time-Step "trivy-$k" { docker @trivy image --skip-db-update --scanners vuln,secret,misconfig --format json -o "/out/trivy-$k.json" $images[$k] }
}
Time-Step 'trivy-config' {
  docker run --rm -v trivy-cache:/root/.cache -v "${L}:/src:ro" -v "${R}:/out" aquasec/trivy:latest config --skip-check-update --format json -o /out/trivy-config.json /src
}

# ---------- 2/3. Network and runtime layers, per deployment ----------
$gw = docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'
function Run-Workload([string]$scheme, [string]$port) {
  $base = "${scheme}://${gw}:${port}"
  $cmd = "for i in 1 2 3; do curl -sk -o /dev/null $base/; " +
         "curl -sk -c /tmp/j -b /tmp/j -o /dev/null -d 'username=alice&password=Wonderland2026!' $base/login; " +
         "for n in 1 2 3 4 5; do curl -sk -c /tmp/j -b /tmp/j -o /dev/null -d text=note-`$i-`$n $base/notes; done; " +
         "curl -sk -b /tmp/j -o /dev/null $base/notes; done"
  docker run --rm nicolaka/netshoot sh -c $cmd
}

foreach ($v in 'v1', 'v2') {
  $envArgs = @(); if ($v -eq 'v2') { $envArgs = @('--env-file', 'runtime.env') }
  docker compose -f "compose-$v.yml" @envArgs up -d
  Start-Sleep -Seconds 8
  docker ps --filter "name=lab-$v" --format '{{.Names}}|{{.Image}}|{{.Ports}}' | Set-Content "$R\ps-$v.txt"

  # Nmap from outside the application networks (host exposure)
  Time-Step "nmap-external-$v" { docker run --rm -v "${R}:/out" nicolaka/netshoot nmap -sT -sV -Pn -p 1-10000 --open -oX "/out/nmap-external-$v.xml" $gw }
  # Nmap from a container attached to the front-end network (neighbour view)
  $net = if ($v -eq 'v1') { 'lab-v1_default' } else { 'lab-v2_frontend' }
  Time-Step "nmap-internal-$v" {
    docker run --rm --network $net -v "${R}:/out" nicolaka/netshoot nmap -sT -sV -Pn -p- --open --script "redis-info,http-title,http-server-header,ssl-cert" -oX "/out/nmap-internal-$v.xml" nginx web redis
  }

  # Wireshark (tshark) captures in the proxy and application network namespaces
  foreach ($svc in 'nginx', 'web') {
    docker rm -f "cap-$v-$svc" 2>$null | Out-Null
    docker run -d --name "cap-$v-$svc" --net "container:lab-$v-$svc-1" -v "${R}:/out" nicolaka/netshoot tshark -i any -a duration:35 -w "/out/cap-$v-$svc.pcap" | Out-Null
  }
  Start-Sleep -Seconds 4
  $scheme = if ($v -eq 'v1') { 'http' } else { 'https' }; $port = if ($v -eq 'v1') { '80' } else { '443' }
  Time-Step "workload-$v" { Run-Workload $scheme $port }
  docker wait "cap-$v-nginx" "cap-$v-web" | Out-Null
  docker rm "cap-$v-nginx" "cap-$v-web" | Out-Null
  docker compose -f "compose-$v.yml" @envArgs down
}
$timing | Export-Csv -NoTypeInformation "$R\timing.csv"
Write-Host 'done'
