# Siftdog as an AgentCore agent's only door to the web

Run your agent on [Amazon Bedrock AgentCore Runtime](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/what-is-bedrock-agentcore.html)
in a network with no way to the internet, and let it reach Siftdog, which searches and reads pages
for it under your rules.

> Tried on AWS in `us-east-1` on 28 December 2026, with one small agent: `check.py` found no way out
> but Siftdog, and did find the ways out of the same agent in `PUBLIC` mode. Other Regions and the
> [other ways](#other-ways-on-aws) are from AWS's documentation, not tried.

```
agent on AgentCore  ──►  Siftdog, in a second VPC  ──►  the web
  VPC with no internet      (NAT or public address)
        │
        └──►  AWS endpoints: your model on Bedrock, ECR, S3 image layers, CloudWatch Logs
```

By default a Runtime is in `PUBLIC` mode, where the agent's shell can reach any website. In `VPC` mode
it has the network you give it, so the template below builds one with a single route out of AWS's
own services: to Siftdog's address. There are two VPCs because the agent's DNS has to be cut down and
Siftdog's can't be, and because an agent
[can't use the NAT gateway of a peered VPC](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-basics.html).

You need the AWS CLI, your agent's image in ECR in the same Region, and a VPC with internet access
in the same account and Region. The endpoints, the DNS rules and the instance cost money for as long
as they exist: see [cleaning up](#clean-up).

## 1. Run Siftdog

On a Linux instance in the VPC that has internet access, with Docker Engine 28 or later and Docker
Compose (Amazon Linux's Docker package comes without Compose, and may be older: check
`docker version`). Before Engine 28, Docker can't keep the browser that renders pages away from
services on the instance itself.

```bash
mkdir siftdog && cd siftdog
curl -fsSLO https://github.com/siftdog/siftdog/releases/latest/download/compose.yml
IP=$(hostname -I | awk '{print $1}')      # the instance's private address: check it
printf 'SIFTDOG_ADDRESS=%s\nMCP_ALLOWED_HOSTS=%s,%s:*\n' "$IP" "$IP" "$IP" > .env
docker compose up -d --wait api
docker compose exec -T api siftdog keys create my-agent      # prints the agent's key, once
curl "http://$IP:8000/health"
```

Don't open port 8000 to anything in the instance's security group: the template lets the agent in, and
nobody else. Siftdog speaks plain HTTP, so the agent's key crosses your two VPCs unencrypted. If
your rules don't allow that, put a TLS proxy in front, and change the port in the template.

## 2. Build the closed network

[`closed-vpc.yaml`](../examples/agentcore/closed-vpc.yaml) makes the agent's VPC, the route to
Siftdog, the AWS endpoints, the DNS rules and a role for the agent. Fill in your own values:

```bash
export AWS_REGION=us-east-1
curl -fsSLO https://raw.githubusercontent.com/siftdog/siftdog/main/examples/agentcore/closed-vpc.yaml
S3_LIST=$(aws ec2 describe-managed-prefix-lists --query 'PrefixLists[0].PrefixListId' --output text \
  --filters "Name=prefix-list-name,Values=com.amazonaws.$AWS_REGION.s3")

aws cloudformation deploy --stack-name siftdog-agent --template-file closed-vpc.yaml \
  --capabilities CAPABILITY_IAM --parameter-overrides \
  SiftdogVpcId=vpc-0123456789abcdef0 \
  SiftdogRouteTableId=rtb-0123456789abcdef0 \
  SiftdogSecurityGroupId=sg-0123456789abcdef0 \
  SiftdogPrivateIp=10.0.1.25 \
  S3PrefixListId="$S3_LIST" \
  ZoneA=us-east-1a ZoneB=us-east-1b \
  EcrRepository=my-agent \
  ModelArns=arn:aws:bedrock:us-east-1::foundation-model/MODEL_ID
```

- **Route table**: the one Siftdog's subnet uses.
- **Zones**: AgentCore supports
  [some zones only](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-vpc.html),
  listed by zone ID, and `us-east-1a` is a different zone in each account. To see yours:
  `aws ec2 describe-availability-zones --query 'AvailabilityZones[].[ZoneName,ZoneId]' --output text`
- **Models**: for a cross-Region inference profile, give its ARN and those of the models behind it,
  separated by commas.
- **Addresses**: the agent's VPC is `10.90.0.0/24`. If Siftdog's VPC overlaps with that, add
  `AgentVpcCidr=`.

## 3. Start the agent in it

```bash
out() { aws cloudformation describe-stacks --stack-name siftdog-agent --output text \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue"; }
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
read -rs SIFTDOG_KEY      # paste the key from step 1

aws bedrock-agentcore-control create-agent-runtime \
  --agent-runtime-name my_agent \
  --role-arn "$(out RoleArn)" \
  --agent-runtime-artifact "containerConfiguration={containerUri=$ACCOUNT.dkr.ecr.$AWS_REGION.amazonaws.com/my-agent:latest}" \
  --network-configuration "networkMode=VPC,networkModeConfig={subnets=[$(out Subnets)],securityGroups=[$(out SecurityGroup)]}" \
  --environment-variables "SIFTDOG_URL=http://10.0.1.25:8000,SIFTDOG_KEY=$SIFTDOG_KEY"
```

The first start can take about 10 minutes. If it fails, AWS may only say "An internal error
occurred": the reason is in the CloudWatch log group
`/aws/bedrock-agentcore/runtimes/<runtime ID>-DEFAULT`.

The key is readable by the agent, and by anyone in your account who can read the runtime's settings.
All it opens is Siftdog, under that key's rules.

**If you move a runtime made before May 2026** into this network, AWS may have given it its own route
to S3, outside your VPC. Update it with
[`requireServiceS3Endpoint=false`](https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-agentcore-control/client/update_agent_runtime.html)
in `networkModeConfig` to turn that off. New runtimes don't have it.

## 4. Give the agent Siftdog's tools

Point the agent at `$SIFTDOG_URL/mcp`, or at the REST API (`/search`, `/extract`, `/crawl`, `/map`),
with the header `Authorization: Bearer $SIFTDOG_KEY`. With the Strands Agents SDK (tried with
version 1.71):

```python
import os

from strands import Agent
from strands.models import BedrockModel
from strands.tools.mcp import MCPClient

siftdog = MCPClient(
    url=os.environ["SIFTDOG_URL"] + "/mcp",
    headers={"Authorization": f"Bearer {os.environ['SIFTDOG_KEY']}"},
)
with siftdog:
    agent = Agent(model=BedrockModel(model_id="MODEL_ID"), tools=siftdog.list_tools_sync())
```

Name the model: the SDK's default is refused unless it's in `ModelArns`.

## 5. Check that the door is the only one

[`check.py`](../examples/agentcore/check.py) runs commands inside a session of your runtime, with
`InvokeAgentRuntimeCommand`. The agent's image needs `curl` and `python3`, and you need `boto3`:

```bash
curl -fsSLO https://raw.githubusercontent.com/siftdog/siftdog/main/examples/agentcore/check.py
python check.py "$(aws bedrock-agentcore-control list-agent-runtimes --output text \
  --query "agentRuntimes[?agentRuntimeName=='my_agent'].agentRuntimeArn")"
```

Every line should start with `ok`: no website by name, none by address, no lookup of an outside name,
an answer from Siftdog and, in `us-east-1`, no S3 bucket but ECR's.

## What is still open

- **The model.** Bedrock can search the web and open pages itself
  ([web search](https://docs.aws.amazon.com/bedrock/latest/userguide/web-search.html),
  [Nova's grounding](https://docs.aws.amazon.com/nova/latest/nova2-userguide/web-grounding.html)),
  from AWS's side, where this network has no say. The template's role denies both. If you use your
  own role, deny `bedrock-websearch:*` and `bedrock:InvokeTool` in it: `AmazonBedrockFullAccess`
  allows them. A model outside Bedrock needs its own way out: see
  [the second door](sandboxes.md#make-siftdog-the-only-door-to-the-web).
- **The agent's role.** Any code in the sandbox
  [can use its credentials](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-security-best-practices.html).
  Every permission and endpoint you add is something a hijacked agent can use, S3 and Lambda
  above all.
- **Requests signed with someone else's AWS keys.** The endpoint policies limit what a request
  can reach: your image, your log groups, your models, ECR's layer bucket. Except at the model's
  endpoint, they don't limit whose credentials sign it. An agent that was handed another
  account's keys could make a request the endpoint lets through or refuses, such as
  `ecr:GetAuthorizationToken`, and that account's own CloudTrail may record it, with whatever the
  agent put in the request's name or headers. We haven't tried this on AWS. A condition on
  `aws:PrincipalAccount` would close it for ECR and the logs, but not for the layer bucket, which
  ECR's own links sign; we left it out because the template was tested without it.
- **AgentCore's other tools.** Browser and Code Interpreter run in networks of their own, not in
  this one. The agent can't reach them from here. If you add an endpoint for them, or call them
  from outside, close their networks too.
- **The logs and the answer.** What the agent prints goes to CloudWatch, and what it answers goes to
  whoever called it.
- **Siftdog's own limits**: see [Leak checks](../README.md#leak-checks) and the
  [threat model](threat-model.md).

## Other ways on AWS

**Strands Box** (preview) is AWS's own closed sandbox for Strands agents on AgentCore: it refuses
every host you don't list. Siftdog then needs a public hostname with HTTPS. In
`.box/agent/local/profile.toml`:

```toml
[egress.siftdog]
destinations = ["search.example.com"]
secret.ref = "env://SIFTDOG_KEY"
```

The agent sees a placeholder, and Box puts the real key in the request. For production AWS recommends
creating the project with `--containment private-vpc`. Docs:
[Box on AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-get-started-box.html),
[credentials](https://strandsagents.com/docs/user-guide/box/guides/network-and-credentials/).

**AgentCore Gateway** can offer Siftdog's tools to many agents and hold the key: add Siftdog's `/mcp`
address as an
[MCP server target](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-api-target-config.html).
That adds tools and closes nothing: an agent in `PUBLIC` mode still has `curl`.

## Clean up

```bash
aws bedrock-agentcore-control delete-agent-runtime --agent-runtime-id ID     # from list-agent-runtimes
aws cloudformation delete-stack --stack-name siftdog-agent
```

Wait for the runtime to be gone before you delete the stack: its network interfaces are in the
stack's subnets, which can't be deleted until AgentCore releases them. Siftdog's instance is yours to
stop. AWS keeps two roles it made for AgentCore, `AWSServiceRoleForBedrockAgentCoreNetwork` and
`AWSServiceRoleForBedrockAgentCoreRuntimeIdentity`. They cost nothing.
