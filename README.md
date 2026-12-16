# Palimpsest Retail -- Build Five: Integrations Push

![banner](banner.jpeg)

**Difficulty: Expert tier.** The fifth box of **Palimpsest Retail**,
an 8-tier web-vulnerability game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security audit of a fictional
e-commerce platform that's been relaunched eight times in eight years
and never once decommissioned the previous build.

This box: Palimpsest opens itself up to third-party supplier
integrations. A "verify this supplier webhook" feature with no
URL allowlist at all (SSRF against an internal-only control-plane), a
bulk supplier-catalog XML importer that never disables external
entity resolution (XXE), and a "ping this supplier endpoint"
diagnostic tool that shells out with unsanitized input (OS command
injection) -- leaking credentials, an SSH foothold, and a
sudo/GTFOBins (`tar`) privilege escalation. 10 real flags, no decoys.

> "Every time they open a door for a partner, Marisol finds three more
> nobody remembered to close." — see [`STORY.md`](STORY.md) for the
> full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/palimpsest-expert-integrationspush/`.

To build and run it standalone for testing (run from this repo's root):
```bash
docker build -t ctf-boxes/palimpsest-expert-integrationspush:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 -p 22:22 \
    ctf-boxes/palimpsest-expert-integrationspush:latest
```

It's also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
