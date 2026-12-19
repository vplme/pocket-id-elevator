#!/bin/bash
set -eu
exec 3<>/dev/tcp/127.0.0.1/9090
printf 'GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
read -r proto status rest <&3
test "$status" = 200
