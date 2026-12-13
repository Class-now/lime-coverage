#!/bin/bash
exec ssh -q -i /root/limevm/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p 2222 analyst@127.0.0.1 "$@"
