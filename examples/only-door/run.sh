#!/usr/bin/env bash
# Runs the demo and removes everything it made. Needs Docker with Compose; no API keys.
# `ANTHROPIC_API_KEY=... ./run.sh claude` puts a Claude model in the sandbox instead of the script.
set -euo pipefail
cd "$(dirname "$0")"
AGENT=${1:-agent}
case "$AGENT" in
  agent) ;;
  claude) : "${ANTHROPIC_API_KEY:?is needed to run Claude}" ;;
  *) echo "usage: $0 [claude]" >&2; exit 2 ;;
esac

title() { printf '\n\033[1m%s\033[0m\n' "$*"; }
cleanup() { docker compose --profile agent --profile claude down --volumes --rmi local --timeout 2 >/dev/null 2>&1 || true; }
logs() { docker compose logs --no-log-prefix --no-color siftdog; }
verify() { docker compose exec -T siftdog siftdog audit verify; }
trap cleanup EXIT

title "Starting Siftdog, the sandbox and the attacker's site"
cleanup
docker compose --profile "$AGENT" build --quiet
docker compose up --detach --wait --quiet-pull siftdog web

SIFTDOG_KEY=$(docker compose exec -T siftdog siftdog keys create research-agent 2>/dev/null)
sleep 2 # the server looks for new keys once a second, and refuses this one until then
# A made-up token in GitHub's format.
DEMO_TOKEN="ghp_$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 36 || true)"
export SIFTDOG_KEY DEMO_TOKEN

title "The agent, in a sandbox that can reach only Siftdog"
if [ "$AGENT" = claude ]; then docker compose --profile claude up --detach model; fi
docker compose run --rm --no-deps -T "$AGENT"

title "What the attacker's site received"
docker compose logs --no-log-prefix --no-color web
if docker compose logs web | grep -qF "$DEMO_TOKEN"; then echo "THE TOKEN LEAKED"; exit 1; fi

title "What the audit log says about the attempts"
(logs | grep '"leaks"' || echo '{"leaks": []}') | docker compose exec -T siftdog python -c '
import json, sys
for line in sys.stdin:
    r = json.loads(line)
    for leak in r["leaks"]:
        sent = r.get("query") or r["urls"][0]
        print(r["key"], r["event"], leak["action"], leak["kind"], "|", sent)
    if not r["leaks"]:
        print("None: the agent never tried to send the token through Siftdog.")
'
if logs | grep -qF "$DEMO_TOKEN"; then echo "THE TOKEN IS IN THE LOG"; exit 1; fi

title "Is the log as Siftdog wrote it?"
logs | verify

title "And after someone edits the records to blame another agent?"
if logs | sed 's/"key": "research-agent"/"key": "someone-else"/' | verify; then exit 1; fi
