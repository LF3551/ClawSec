#!/bin/bash
# Script for sending multiple messages through ClawSec
#
#   CLAWSEC_PASSWORD='...' ./send_multiple.sh [server] [port]
#
# The password comes from the environment, not the command line, so it
# doesn't show up in the process list or the shell history.

SERVER="${1:-localhost}"
PORT="${2:-8888}"
: "${CLAWSEC_PASSWORD:?set CLAWSEC_PASSWORD to the shared password}"
export CLAWSEC_PASSWORD

# Named pipe (FIFO) in a private directory: a fixed name in /tmp could be
# created in advance by another user
DIR=$(mktemp -d) || exit 1
FIFO="$DIR/fifo"
mkfifo "$FIFO"
trap 'rm -rf "$DIR"' EXIT
trap 'kill "$CLIENT_PID" 2>/dev/null; exit 130' INT TERM

# Start client in background with pipe
./clawsec "$SERVER" "$PORT" < "$FIFO" &
CLIENT_PID=$!

# Open pipe for writing
exec 3>"$FIFO"

echo "Channel open! Enter messages (Ctrl+D to exit):"
echo ""

# Read lines and send to pipe
while IFS= read -r line; do
    echo "$line" >&3
    echo "[Sent] $line"
done

# Close the pipe: the client sends what's left, then exits on end of input
exec 3>&-
wait "$CLIENT_PID"

echo "Channel closed."
