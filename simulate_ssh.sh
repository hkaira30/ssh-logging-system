#!/bin/bash

# Simulates SSH login attempts by writing fake lines to auth.log
# Run this while ssh_logger is running in another terminal
#
# Usage:
#   sudo bash simulate_ssh.sh -> runs 1000 attempts (by default)
#   sudo bash simulate_ssh.sh 500 -> runs 500 attempts

TOTAL=${1:-1000}
LOG="/var/log/auth.log"
HOST=$(hostname)

USERS=("himani" "helen" "rajesh" "nidhi" "roselin" "user1" "user2" "user3" "user4" "user5")
IPS=()
N_IPs=$((TOTAL * 50 / 100))
for ((i=0; i<N_IPs; i++)); do
    IPS+=("$((RANDOM % 256)).$((RANDOM % 256)).$((RANDOM % 256)).$((RANDOM % 256))")
done

PORT=22222
BRUTE_THRESHOLD=10

PROGRESS=$((TOTAL / 10))
[ "$PROGRESS" -lt 1 ] && PROGRESS=1

# figure out how many of each type to generate
n_attacks=$(( 2 * BRUTE_THRESHOLD ))
n_success=$(( TOTAL * 75 / 100 ))
n_failure=$(( TOTAL - n_success - n_attacks ))

echo "Writing $TOTAL attempts to $LOG ..."
echo ""

# build a shuffled mix of success and failure events
base_events=()
for ((i=0; i<n_success; i++)); do base_events+=("SUCCESS"); done
for ((i=0; i<n_failure; i++)); do base_events+=("FAILURE"); done

n=${#base_events[@]}
for ((i=n-1; i>0; i--)); do
    j=$((RANDOM % (i+1)))
    tmp=${base_events[$i]}
    base_events[$i]=${base_events[$j]}
    base_events[$j]=$tmp
done

# drop two ATTACK markers at 40% and 80% through the list
pos_40=$(( ${#base_events[@]} * 40 / 100 ))
pos_80=$(( ${#base_events[@]} * 80 / 100 ))

final_events=()
for ((i=0; i<${#base_events[@]}; i++)); do
    if [ $i -eq $pos_40 ]; then
        final_events+=("ATTACK")
    fi
    if [ $i -eq $pos_80 ]; then
        final_events+=("ATTACK")
    fi
    final_events+=("${base_events[$i]}")
done

# write each event to the log
count=0
for event_type in "${final_events[@]}"; do

    user=${USERS[$((RANDOM % ${#USERS[@]}))]}
    ip=${IPS[$((RANDOM % ${#IPS[@]}))]}
    PORT=$((PORT + 1))
    pid=$((RANDOM + 10000))
    ts=$(date -u +"%Y-%m-%dT%H:%M:%S.%6N+00:00")

    if [ "$event_type" == "SUCCESS" ]; then
        echo "$ts $HOST sshd[$pid]: Accepted password for $user from $ip port $PORT ssh2" >> "$LOG"
        count=$((count + 1))

    elif [ "$event_type" == "FAILURE" ]; then
        echo "$ts $HOST sshd[$pid]: Failed password for $user from $ip port $PORT ssh2" >> "$LOG"
        count=$((count + 1))

    elif [ "$event_type" == "ATTACK" ]; then
        attacker=${IPS[$((RANDOM % ${#IPS[@]}))]}
        echo ">> Simulating brute-force attack from $attacker ..."

        for ((b=0; b<BRUTE_THRESHOLD; b++)); do
            PORT=$((PORT + 1))
            pid=$((RANDOM + 10000))
            ts=$(date -u +"%Y-%m-%dT%H:%M:%S.%6N+00:00")
            echo "$ts $HOST sshd[$pid]: Failed password for $user from $attacker port $PORT ssh2" >> "$LOG"
            count=$((count + 1))
        done
    fi

    if [ $((count % PROGRESS)) -eq 0 ] && [ $count -gt 0 ]; then
        echo "$count / $TOTAL"
    fi

done

echo ""
echo "Done. $count events written to $LOG"