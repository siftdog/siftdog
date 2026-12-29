# Make Siftdog the only door to the web

Let the sandbox your agent runs in reach one host, Siftdog, and let Siftdog reach the web. The
agent can still search and read pages, under its key's rules, with
[leak checks](../README.md#leak-checks) and an [audit record](../README.md#audit-log) of each call.

Three things are the same everywhere:

- **Siftdog runs outside the sandbox.** Hosted sandboxes (E2B, Vercel, Cloudflare, GitHub) need it
  at a public hostname with HTTPS: put a TLS proxy in front, give every agent its own key, and set
  `MCP_ALLOWED_HOSTS=search.example.com` if agents use `/mcp`.
- **The model's API is a second door** when the agent itself runs inside the sandbox. Allowing that
  host and no other isn't enough to close it: with web search, web fetch or code execution tools,
  MCP servers, or images and documents given as links, the provider's servers open addresses for
  whoever sends the request. Turn those off for the API key where the provider lets you, or put a
  gateway in front that refuses them and holds the key, like
  [`model_relay.py`](../examples/only-door/model_relay.py).
- **Check it from inside.** The first command should fail, the second should work:

  ```bash
  curl -m 5 https://example.com
  curl https://search.example.com/health
  ```

  Try the machine the sandbox runs on as well: services there are often within reach.

Settings below are from each product's documentation in December 2026. The Docker Compose setup is
the one we run ourselves, in [`examples/only-door`](../examples/only-door/README.md); tell us in an
issue if another has changed.

## Docker Compose

An `internal` network has no route out. Put the agent on it, and Siftdog on it and the default
network: see the README's
[example](../README.md#make-it-the-only-door), or run the
[demo](../examples/only-door/README.md).

`internal` alone leaves one thing open: the Docker host has an address on the network, so the agent
can reach whatever listens on the host, such as a database or another container's published port.
`gateway_mode_ipv4: isolated` (and `ipv6`), as in the example, takes that address away. It needs
Docker Engine 28 or later. Docs:
[gateway modes](https://docs.docker.com/engine/network/port-publishing/).

[`siftdog run`](../README.md#or-start-the-agent-with-one-command) makes such a network for one
agent, checks from inside that nothing but Siftdog is within reach, and removes it afterwards.

### With gVisor

`siftdog run --isolation gvisor` starts the agent under [gVisor](https://gvisor.dev/) (Linux only),
so its code talks to gVisor's kernel and not the machine's. The network is closed the same way.
One thing differs if you set this up yourself: Docker's DNS doesn't answer inside gVisor, so the
agent can't find Siftdog by its service name. Give Siftdog a fixed address on the closed network
and the agent an `extra_hosts` line for it, which is what `siftdog run` does.

## Claude Code

The sandbox covers shell commands only. Claude's own WebFetch and WebSearch, and MCP servers, run
outside it, so deny those two and add Siftdog's tools instead. In your own
`~/.claude/settings.json`, or a file given with `--settings`:

```json
{
  "permissions": { "deny": ["WebFetch", "WebSearch"] },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": { "allowedDomains": ["search.example.com"], "strictAllowlist": true }
  }
}
```

```bash
claude mcp add --transport http siftdog https://search.example.com/mcp \
  --header "Authorization: Bearer $SIFTDOG_KEY"
```

`strictAllowlist` refuses other hosts instead of asking. **In a repository's `.claude/settings.json`
it does nothing**: Claude Code reads it only from user settings, managed settings and `--settings`.
To keep a repository or user from loosening this, put the settings in managed settings with
`"allowManagedDomainsOnly": true`. Any other MCP
server you add is another door: it isn't sandboxed. Docs:
[setup](https://code.claude.com/docs/en/sandbox-setup),
[what is covered](https://code.claude.com/docs/en/sandbox-reference),
[managed settings](https://code.claude.com/docs/en/sandbox-admin-config).

## Docker Sandboxes

```bash
sbx policy init deny-all                           # `sbx policy reset` first if one is set
sbx policy allow network search.example.com
sbx policy allow network api.anthropic.com         # the model your agent uses
sbx policy log my-sandbox                          # what was refused
```

The policy covers the sandbox's network, not MCP servers registered with Docker. The docs don't say
how a sandbox reaches a service on the host machine, so use a hostname. Docs:
[network rules](https://docs.docker.com/ai-governance/local/network-rules/).

## E2B

```python
sandbox = Sandbox.create(
    network={
        "allow_out": ["search.example.com"],
        "deny_out": lambda ctx: [ctx.all_traffic],
    }
)
```

Allowing a domain also opens **all traffic to `8.8.8.8`**, for DNS, which leaves a way to send data
out in DNS lookups. In JavaScript, `dnsServers: []` closes it; then put Siftdog's address in the
sandbox's `/etc/hosts`. Domains are matched by TLS server name, so on a shared CDN address other
sites may be reachable too: give Siftdog its own address. Docs:
[internet access](https://docs.e2b.dev/sandbox/internet-access).

## Vercel Sandbox

Vercel can add the key on the way out, so code in the sandbox never sees it:

```ts
const sandbox = await Sandbox.create({
  networkPolicy: {
    allow: {
      "search.example.com": [
        { transform: [{ headers: { Authorization: `Bearer ${process.env.SIFTDOG_KEY}` } }] },
      ],
    },
  },
});
```

The default is to allow everything, so set the policy at creation. Siftdog must be on HTTPS: plain
HTTP can't be allowed by name. Requests pass through Vercel's own certificate authority, which is
how the header is added. Docs: [firewall](https://vercel.com/docs/sandbox/concepts/firewall).

## Cloudflare Containers and Sandboxes

Start the container with `enableInternet: false` and intercept only Siftdog's host. The handler
checks the address again, because the request's `Host` header is under the container's control, and
adds the key:

```ts
export class ToSiftdog extends WorkerEntrypoint<Env> {
  async fetch(request: Request) {
    const url = new URL(request.url);
    if (url.hostname !== "search.example.com" || url.protocol !== "https:") {
      return new Response("blocked", { status: 403 });
    }
    const headers = new Headers(request.headers);
    headers.set("Authorization", `Bearer ${this.env.SIFTDOG_KEY}`);
    return fetch(new Request(request, { headers, redirect: "manual" }));
  }
}

// where the container is started
await container.interceptOutboundHttps("search.example.com", this.ctx.exports.ToSiftdog);
container.start({ image, enableInternet: false });
```

The container must trust `/etc/cloudflare/certs/cloudflare-containers-ca.crt`. Docs:
[outbound traffic](https://developers.cloudflare.com/containers/configuration/outbound-traffic/).

## Amazon Bedrock AgentCore

By default an AgentCore Runtime can reach the whole internet. [agentcore.md](agentcore.md) puts it in
a VPC with no internet, where Siftdog is the only way to the web, with a CloudFormation template and
a check to run from inside. Docs:
[VPC mode](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-vpc.html).

## GitHub Copilot cloud agent

1. Settings → Copilot → Internet access: turn the recommended allowlist off, keep the firewall on,
   and add `search.example.com` to the custom allowlist.
2. Settings → Secrets and variables → Agents: add `COPILOT_MCP_SIFTDOG_AUTH` with the value
   `Bearer siftdog_...` (the `COPILOT_MCP_` prefix is required).
3. Settings → Copilot → MCP servers:

   ```json
   {
     "mcpServers": {
       "siftdog": {
         "type": "http",
         "url": "https://search.example.com/mcp",
         "tools": ["*"],
         "headers": { "Authorization": "$COPILOT_MCP_SIFTDOG_AUTH" }
       }
     }
   }
   ```

The firewall applies to what the agent runs in its shell, not to other MCP servers or setup steps,
so don't add an MCP server that can reach the web. Docs:
[firewall](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/cloud-agent/customize-the-agent-firewall),
[MCP servers](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/configure-mcp-servers).
