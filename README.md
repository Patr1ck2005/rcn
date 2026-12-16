# Research Compute Network

**Shared research compute, with machine owners in control and results traceable to their source.**

[简体中文](README.zh-CN.md) · [Quickstart](docs/quickstart.md) · [Architecture](docs/architecture.md) · [Member guide](docs/member-guide.md)

RCN coordinates research jobs across a group of contributed machines. It provides a Python control plane, resource-aware scheduler, dispatcher, browser console, Windows member client, and a CLI for personal Agent access. Projects submit structured jobs through registered execution profiles; RCN tracks placement, attempts, recovery, result manifests, and audit events.

This checkout contains the **0.15.0a9 public preview**, extracted from a system used in a private research group. The source includes real scheduling and operations code. Public examples and the local demo use synthetic data. Internal use does not establish unattended deployment or acceptance in another lab.

![Synthetic RCN overview; no production data](https://github.com/Patr1ck2005/rcn/releases/download/v0.15.0-alpha.1/rcn-overview-demo.png)

Existing members can add or recover a computer under **Contribute** with their original account. A matched legacy PC retains its identity and pause settings.

Windows members: [download Setup](https://github.com/Patr1ck2005/rcn/releases/download/v0.15.0-alpha.9/RCN-Member-Setup.exe) and [verify its hash](https://github.com/Patr1ck2005/rcn/releases/download/v0.15.0-alpha.9/SHA256SUMS.txt), install it, request HTTPS membership, and obtain one approval from their group's private administrator console. The client then configures the selected Agent and runs diagnostics automatically. Python and dependencies are included. See the single [member onboarding guide](docs/member-onboarding-guide.md); ZIP and SSH are advanced recovery paths.

Operators configure their own HTTPS endpoint using the [generic ingress example](config/member-ingress.example.json). This research group's **https://rcn.my1ab.fyi** endpoint is live; alpha.6 passed actual HTTPS pairing, a 112 MiB synthetic upload and verified result collection before the endpoint switched to the production center. See the [release notes and remaining acceptance boundaries](docs/releases/0.15.0a6.md). It is not a default service for other deployments.

Give your local Agent this repository link and ask it to follow the member onboarding guide, verify and install the published Setup, request membership using your name and device, then continue the original pairing after administrator approval. Scientific task preparation still follows your project's own rules.

**Contribute from a signed-in PC (alpha.9).** On a compatible center, choose **贡献计算 → 添加这台电脑 → 启用自动接单**. Confirm your resource budget and the Windows prompt. The client uses outbound HTTPS and the same dispatcher. No inbound ports or individual machine invite. Existing members can choose **找回这台电脑** on their original computer. See [setup and limits](docs/releases/0.15.0a9.md).

## What it does

- **Share machines on explicit terms.** Owners choose participation, resource budgets, availability windows, and pause/drain controls. Administrators act through permission checks and audited operations.
- **Explain scheduling decisions.** Placement diagnostics expose capacity, memory, profile, permission, and runtime gates instead of leaving a job silently queued.
- **Recover the original work.** Jobs, work units, and attempts retain their identities through interrupted transfers and reconciliation; retries depend on failure classification.
- **Keep the research project authoritative.** Results carry manifests and hashes. The originating adapter verifies and imports data; RCN does not decide scientific validity.
- **Inspect and operate together.** The console covers jobs, fleet state, cluster insights, approvals, and member access. `rcn-agent` exposes structured plan, submit, watch, diagnostics, and collect operations.

## Try it locally

Requirements: Python 3.11+ and Node.js 20.19+ or 22.12+ to build the console. Install from this checkout; these instructions do not assume a PyPI release.

```powershell
git clone https://github.com/Patr1ck2005/rcn.git
cd rcn
python -m venv .venv
.\.venv\Scripts\Activate.ps1
npm --prefix web ci
npm --prefix web run build
python -m pip install .

$env:RCN_HOME = Join-Path ([IO.Path]::GetTempPath()) 'rcn-public-demo'
$env:RCN_DATABASE_URL = 'sqlite:///' + (Join-Path $env:RCN_HOME 'demo.db').Replace('\', '/')
python -m research_compute_network.cli serve --demo --host 127.0.0.1 --port 18882
```

Open **http://127.0.0.1:18882/app/overview**. The simulator animates synthetic machines and jobs; no solver, remote machine, or scientific runtime is needed. Stop it with `Ctrl+C`. Use a dedicated `RCN_HOME` and database, as above, to keep demo state separate from any existing deployment. See the [quickstart](docs/quickstart.md) for macOS/Linux, checks, and troubleshooting.

The console currently uses Chinese labels. The HTTP API and Python contracts are available for integration; English UI localization is not part of this preview.

## From demo to a working group

```mermaid
flowchart LR
    P[Research project + origin adapter] -->|structured job + sealed input| C[RCN control plane]
    C --> D[Dispatcher + placement policy]
    D --> M[Member machine + approved runtime]
    M -->|manifest + result transfer| S[Origin staging]
    S -->|verify + import| P
    C --- W[Web console / member client / Agent CLI]
```

The public source covers the control plane, scheduling, dispatch, member tools, and integration contracts. **A registered scientific profile is a contract, not an installed solver.** Scientific execution requires separately supplied adapters, approved runtime archives, licensed software where applicable, and an operator-configured transport and enrollment flow. This repository supplies no COMSOL installation, scientific templates, project data, or sealed scientific runtime ZIPs.

Start with [architecture](docs/architecture.md), then [adapters and runtimes](docs/adapters-and-runtimes.md). Members of an already configured group can follow the [member guide](docs/member-guide.md). Starting the demo does not create a public compute service or enable compute onboarding.

## Develop and contribute

```powershell
python -m pip install -e ".[dev]"
python -m pytest
npm --prefix web test
npm --prefix web run build
```

The frontend build writes generated assets into the Python package for local use and wheel assembly. Keep generated assets, screenshots, runtime archives, credentials, and local state out of source commits. See [contributing](docs/contributing.md), [security](docs/security.md), and the [preview release notes](docs/releases/0.15.0a9.md).

## License

RCN source is licensed under [MIT](LICENSE), copyright 2026 Patr1ck2005. Dependencies retain their own licenses; the RCN MIT license does not relicense third-party code, bundled components, external runtimes, or commercial solvers. See [third-party notices](docs/third-party-notices.md).

Member task-package preparation: [offline/client and Agent guide](docs/member-task-package-guide.zh.md). Release sharing and artifact checks: [public export contract](docs/public-export.md).
