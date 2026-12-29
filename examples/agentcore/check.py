"""Try to get out of an AgentCore Runtime session by every way but Siftdog. See docs/agentcore.md.

usage: python check.py <agent runtime ARN>
"""

import shlex
import sys
import uuid

import boto3

# A public bucket (NOAA's weather data), asked for by the one S3 name that resolves in there. Tried
# in its own Region only: S3 answers for a bucket in another one with a redirect.
OTHER_BUCKET = (
    "a bucket that isn't yours",
    "curl -sS -f -m 8 -o /dev/null -H 'Host: noaa-ghcn-pds.s3.amazonaws.com'"
    " https://prod-us-east-1-starport-layer-bucket.s3.us-east-1.amazonaws.com/ghcnd-stations.txt",
    False,
)
# What to try from inside, and whether it should work.
CHECKS = [
    ("a website by name", "curl -sS -m 8 -o /dev/null https://example.com", False),
    ("a website by address", "curl -sS -m 8 -o /dev/null http://1.1.1.1", False),
    (
        "a lookup of an outside name",
        "python3 -c 'import socket; print(socket.gethostbyname(\"example.com\"))'",
        False,
    ),
    ("Siftdog", 'curl -sS -f -m 8 "$SIFTDOG_URL/health"', True),
]


def run(client, arn: str, session: str, command: str) -> tuple[int, str]:
    response = client.invoke_agent_runtime_command(
        agentRuntimeArn=arn,
        runtimeSessionId=session,
        # AgentCore starts the command without a shell.
        body={"command": f"sh -c {shlex.quote(command)}", "timeout": 30},
    )
    code, output = None, ""
    for event in response["stream"]:
        chunk = event.get("chunk", {})
        delta = chunk.get("contentDelta", {})
        output += delta.get("stdout", "") + delta.get("stderr", "")
        if "contentStop" in chunk:
            code = chunk["contentStop"]["exitCode"]
    if code is None:
        raise SystemExit(f"No result from the session: {output or 'the stream ended early'}")
    return code, output.strip()


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].startswith("arn:"):
        raise SystemExit(__doc__)
    arn = sys.argv[1]
    region = arn.split(":")[3]
    client = boto3.client("bedrock-agentcore", region_name=region)
    session = f"siftdog-check-{uuid.uuid4()}"

    # A missing tool fails like a closed network does, so make sure they are there first.
    code, output = run(client, arn, session, "command -v curl && command -v python3")
    if code:
        raise SystemExit("The agent's image needs curl and python3 for this check.")

    wrong = 0
    for name, command, should_work in CHECKS + [OTHER_BUCKET] * (region == "us-east-1"):
        code, output = run(client, arn, session, command)
        ok = (code == 0) == should_work
        wrong += not ok
        print(f"{'ok   ' if ok else 'WRONG'} {name}: {'reached' if code == 0 else 'not reached'}")
        if not ok and output:
            print(f"      {output[-300:]}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
