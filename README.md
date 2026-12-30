# fwac — Firewall-as-Code

Declarative firewall policies for nftables: validate a YAML policy, generate the
ruleset, apply it with automatic rollback, and prove it works in a disposable
network-namespace lab.

> **Status:** early development (`v0.2.0`). Policy validation, nftables JSON
> generation, the network-namespace lab and policy testing work today.
> `apply` and `confirm` are being built phase by phase.

## The problem

Hand-written firewall rules are easy to get subtly wrong and hard to verify
before they cut you off. A policy that looks correct in a diff can still drop
your SSH session, and there is usually no test that proves port 443 is still
reachable.

`fwac` treats the firewall like code:

- the policy is a small YAML file that can be reviewed and versioned;
- a validator rejects bad ports, protocols, CIDRs and actions before anything
  touches the system;
- the nftables ruleset is generated reproducibly in `nft -j` JSON format;
- `apply` snapshots the table first and rolls back automatically unless you
  confirm, so a bad rule cannot lock you out;
- `test` builds a real client/firewall/server topology in Linux network
  namespaces and checks that every rule does what it says.

`fwac` only ever manages its own `inet fwac` table. It never flushes the global
ruleset.

## Commands

| Command | Purpose | Status |
| --- | --- | --- |
| `fwac validate <policy.yaml>` | Check a policy and print clear errors | available |
| `fwac generate <policy.yaml>` | Print nftables JSON to stdout | available |
| `fwac apply <policy.yaml> --confirm-timeout 30` | Apply with automatic rollback | planned |
| `fwac confirm` | Confirm a pending apply | planned |
| `fwac test <policy.yaml>` | Verify the policy in a namespace lab | available |

Example policy:

```yaml
hook: forward
default: drop
rules:
  - name: ssh-from-admin
    from: 10.0.1.0/24
    to_port: 22
    proto: tcp
    action: accept
  - name: web-public
    to_port: 443
    proto: tcp
    action: accept
```

## Lab

`fwac` ships a disposable client/firewall/server topology built from Linux
network namespaces. It is used by the integration tests and can be exercised on
its own:

```bash
sudo .venv/bin/python -m fwac.lab
```

The command builds the lab, echoes a payload from the client namespace to a
server in the third namespace, and tears everything down again. See
[docs/lab.md](docs/lab.md) for the API and the equivalent manual `ip netns`
commands.

## Testing a policy

`fwac test` loads the generated ruleset into the firewall namespace of a fresh
lab, starts echo services for the ports that should be reachable, and probes
every rule plus the chain's default action from the client namespace:

```bash
sudo .venv/bin/fwac test policies/example.yaml
```

```text
SKIP  ssh-from-admin (tcp/22): source 10.0.1.0/24 does not include lab client 10.200.0.2
PASS  web-public (tcp/443): expected accepted, observed accepted
PASS  default action (tcp/65000): expected timed_out, observed timed_out

2 passed, 0 failed, 1 skipped
```

- `accept` must complete a request/response echo.
- `drop` must time out with no reply.
- `reject` must be refused (TCP reset or ICMP port unreachable).
- TCP and UDP rules are both supported, and `--timeout` controls how long a
  dropped probe waits (default: 2 seconds).
- The default action is checked on a TCP port no rule mentions.
- Rules with a `from` CIDR that does not contain the lab client (`10.200.0.2`)
  are reported as `SKIP` because the client cannot exercise them.
- `hook: input` policies are probed against the firewall itself
  (`10.200.0.1`), with echo services running in the firewall namespace.
- The exit status is `0` when no probe fails and `1` when a probe or the lab
  setup fails.

Policy tests need Linux, root, `iproute2`, `pyroute2` and the system
`python3-nftables` package (set `FWAC_NFT_PYTHON` if that module lives in a
different interpreter). On the repository itself, the integration tests are
marked `integration` and skip cleanly without Linux root:

```bash
sudo .venv/bin/python -m pytest -m integration
```

The integration suite covers allowed TCP/UDP traffic, dropped traffic timing
out, rejected traffic being refused, the default action, the input hook and
the `fwac test` CLI.

## Requirements

- Python 3.11+
- Linux with nftables and root privileges for `apply` and `test`
- `python3-nftables` (system package, e.g. `apt install python3-nftables`) for
  loading rules in the lab
- `iproute2` for the namespace lab
- `validate` and `generate` are pure Python and run anywhere

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check .
pytest
```

The CLI is installed as `fwac`:

```bash
fwac --version
```

## License

MIT — see [LICENSE](LICENSE).
