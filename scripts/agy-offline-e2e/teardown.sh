#!/bin/bash
set -u
# Removes the containers and the network of setup.sh (the work directory
# stays; delete it yourself).
docker rm -f aitp-agy-e2e-mock aitp-agy-e2e-mitm >/dev/null 2>&1 || true
docker network rm aitp-agy-e2e >/dev/null 2>&1 || true
