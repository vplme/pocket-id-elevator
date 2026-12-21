#!/bin/sh
set -eu
CLIENT_SECRET=$(cat "/config/$CLIENT_ID")
SERVICE_SECRET=$(cat "/config/$SERVICE_ID")
export CLIENT_SECRET SERVICE_SECRET
exec pocket-id-elevator
