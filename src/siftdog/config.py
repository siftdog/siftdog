from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from . import __version__

AUDIT_OFF = "off"


class Settings(BaseSettings):
    """All runtime configuration, read from environment variables (or a .env file)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Comma-separated list of accepted API keys. Empty = auth disabled, which `siftdog` only
    # allows when it listens on localhost (see __main__.py) or with allow_no_auth.
    api_keys: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Serve without API keys on a non-local address, for when a proxy in front authenticates.
    allow_no_auth: bool = False
    # TOML file of per-key policies (domains, endpoints, rate limits); see policy.py.
    policy_file: str = ""
    # The same TOML given inline, for a single-file Docker Compose setup. Set one or the other.
    policy: str = ""
    # JSON file of the keys `siftdog keys create <agent-name>` makes, one per agent, kept as
    # SHA-256 hashes (see keys.py). Read again when it changes. When set, the server requires a
    # key even with none made yet ("locked") rather than refusing to start. The Docker image
    # sets it to /data/keys.json.
    key_store: str = ""
    # Audit log of every operation (JSON lines): "-" (stdout, the default), "stderr", a file
    # path, or "off".
    audit_log: str = "-"
    audit_log_queries: bool = True  # false = leave search query text out of audit records
    # Ed25519 private key (PEM) that signs audit records, made if the file doesn't exist. Empty =
    # unsigned. The Docker image sets it to /data/audit-signing-key.pem; see signing.py.
    audit_signing_key: str = ""

    # Search backends in fallback order: searxng (no key), brave, exa, mojeek, parallel,
    # tavily. Keyed backends use the operator's own API key below.
    search_providers: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["searxng"])
    searxng_url: str = "http://localhost:8080"
    brave_api_key: str = ""
    exa_api_key: str = ""
    mojeek_api_key: str = ""
    parallel_api_key: str = ""
    tavily_api_key: str = ""

    # Answer generation (include_answer). Credentials come from the standard
    # ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN / `ant auth login` resolution.
    answer_enabled: bool = True
    answer_model: str = "claude-opus-5"
    answer_effort: str = "low"

    fetch_timeout: float = 15.0
    fetch_max_bytes: int = 5_000_000
    # Seconds to turn one page into text, in a process that is killed after them (extractor.py).
    extract_timeout: float = Field(default=30.0, gt=0)
    # What chooses a page's main content: "htmlsift", a small model on the CPU, with trafilatura
    # for the pages it finds little on (mainlines.py), or "trafilatura" alone.
    page_reader: Literal["htmlsift", "trafilatura"] = "htmlsift"
    fetch_concurrency: int = 10  # pages one agent fetches at once; all agents, 4 times as many
    user_agent: str = f"siftdog/{__version__} (+https://siftdog.com/)"
    # Sent with page fetches, as browsers send one: some sites refuse a client without it. It can
    # change which language a site answers in. Empty sends none.
    accept_language: str = "en-US,en;q=0.9"
    # Sign every request to a site in this server's name (Web Bot Auth; see botauth.py): the path
    # of an Ed25519 private key (PEM), and the https address where its public key is published,
    # which can be this server's own. Set both or neither.
    web_bot_auth_key: str = ""
    web_bot_auth_agent: str = ""
    # Allow fetching private/loopback addresses. Keep off for any public deployment (SSRF).
    allow_private_networks: bool = False

    crawl_max_limit: int = 200

    # Chromium, for pages that build their text with JavaScript (/extract and /crawl; see
    # render.py): the address of its DevTools endpoint, such as http://browser:9222 (the Compose
    # files' browser service), or "launch" to start one here (pip install 'siftdog[browser]',
    # then `playwright install chromium`). Empty = pages are read from their HTML only.
    browser_url: str = ""
    render_timeout: float = 15.0  # seconds for one page, its scripts and data included
    render_concurrency: int = 2  # pages rendered at once
    render_max_requests: int = 100  # files one page may load
    # Seconds one request may spend rendering, waiting for a free slot included; the rest of its
    # pages are read from their HTML.
    render_budget: float = 120.0

    # Remove hidden elements and invisible characters from page text and search snippets
    # before they reach the caller (prompt-injection defence); see sanitize.py.
    sanitize_content: bool = True
    # Put a note in place of passages that command an AI agent in so many words ("ignore all
    # previous instructions"), and of sentences that ask for private information to be sent to an
    # email address. Only while sanitize_content is on.
    withhold_commands: bool = True

    # For a page that is gone (404 or 410), let /extract return the Internet Archive's latest
    # copy, marked as one (see archive.py). Off by default: the copy is old, and asking for it
    # tells the Internet Archive which page was asked for.
    archive_fallback: bool = False

    # A directory with a prompt-injection classifier, to give each page /extract and /crawl
    # return an attack score (see detector.py). Empty: no scores, and pages fail for a key whose
    # policy withholds by score. Only while sanitize_content is on.
    attack_detector: str = ""

    # Extra Host headers the MCP endpoint (/mcp) accepts besides localhost, e.g.
    # "search.example.com,search.example.com:*". Others get 421 (DNS-rebinding protection).
    mcp_allowed_hosts: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # Keep no MCP sessions, so that each request can go to a different server. For several
    # replicas without sticky sessions, and for serverless hosting.
    mcp_stateless: bool = False

    @field_validator("api_keys", "mcp_allowed_hosts", "search_providers", mode="before")
    @classmethod
    def _split_keys(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    @field_validator("search_providers", mode="after")
    @classmethod
    def _lower(cls, value: list[str]) -> list[str]:
        return [v.lower() for v in value]

    @field_validator("audit_log", mode="before")
    @classmethod
    def _audit_destination(cls, value: str | None) -> str:
        """Blank means the default (stdout), so an `AUDIT_LOG=` line left empty in an older
        .env doesn't turn the log off; only an explicit "off" (or "false") does."""
        value = (value or "").strip()
        lowered = value.lower()
        if lowered in ("", "-", "stdout"):
            return "-"
        if lowered == "stderr":
            return "stderr"
        if lowered in (AUDIT_OFF, "false"):
            return AUDIT_OFF
        return value

    def provider_keys(self) -> dict[str, str]:
        return {
            "brave": self.brave_api_key,
            "exa": self.exa_api_key,
            "mojeek": self.mojeek_api_key,
            "parallel": self.parallel_api_key,
            "tavily": self.tavily_api_key,
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
