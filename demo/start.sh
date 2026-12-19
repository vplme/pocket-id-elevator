#!/bin/sh
set -eu
CLIENT_SECRET=$(cat /config/interactive)
SERVICE_SECRET=$(cat /config/elevator)
export CLIENT_SECRET SERVICE_SECRET
exec pocket-id-elevator
