# RedPosture-Auto

Security auditing toolkit built on RedPosture with Nmap-based automatic service discovery and module routing.

RedPosture-Auto is based on the RedPosture framework and extends it with an automatic workflow that discovers TCP services, identifies products using Nmap service/version information, routes discovered endpoints to matching audit modules, and reports services that cannot be resolved automatically.

The project is intended for authorized security audits and controlled laboratory environments.

## Features

- Full TCP port discovery with Nmap
- Nmap service and version detection
- Automatic service-to-module routing
- Product-specific service identification
- Default-port fallback for unresolved services
- Grouped execution of discovered endpoints
- Reporting of unresolved services
- Existing RedPosture audit modules remain available
- JSON and text output
- Local execution without requiring an external cloud service

## Automatic Discovery

The `auto` command performs discovery and module selection automatically.

Example:

    python redposture.py auto -t TARGET

The workflow is:

1. Run full TCP port discovery with Nmap.
2. Run service and version detection on discovered ports.
3. Identify services and products from Nmap results.
4. Route discovered endpoints to matching audit modules.
5. Use module default-port information as a fallback when necessary.
6. Group endpoints by selected module.
7. Run the selected audit module.
8. Report services that could not be mapped automatically.

RedPosture-Auto does not blindly execute every audit module against every open port.

### Routing

The router uses both Nmap service names and product information.

This is important when Nmap reports a generic service name but provides a more specific product description.

For example, Docker Registry can be identified from product information even when the Nmap service name is too generic to select the correct module directly.

## Validated Automatic Routing

The automatic discovery and routing workflow has been validated against controlled local services including:

- Grafana
- PostgreSQL
- MongoDB
- Redis
- Jenkins
- MinIO-compatible Silo
- Docker Registry

These services are validation examples only. They are not a claim that every supported module has been tested against every product or version.

ClickHouse native-protocol testing currently requires the optional `clickhouse-driver` dependency.

## Installation

Clone the repository:

    git clone https://github.com/revguene/RedPosture-Auto.git
    cd RedPosture-Auto

Create a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Activate the virtual environment before running the commands below. All usage and testing examples assume it is active.

Install the project:

    python -m pip install -e .

For development dependencies:

    python -m pip install -e '.[dev]'

Check the installation:

    python redposture.py --help

## Usage

### Automatic discovery

    python redposture.py auto -t TARGET

Example:

    python redposture.py auto -t TARGET

### Direct module execution

Existing RedPosture modules can still be executed directly:

    python redposture.py MODULE -t TARGET

Show module-specific options:

    python redposture.py MODULE -h

The target format depends on the selected module and can include a host, `host:port`, URL, CIDR/range, comma-separated targets, or a file.

## Architecture

The automatic discovery implementation is located mainly in:

    redposture_core/
    ├── cli_modules/
    │   └── auto.py
    ├── stage_auto.py
    └── module_registry.py

### auto.py

Provides the command-line entry point for the automatic workflow.

### stage_auto.py

Implements the automatic discovery and routing pipeline:

- TCP port discovery
- Service/version detection
- Service and product resolution
- Module routing
- Default-port fallback
- Endpoint grouping
- Module execution
- Unresolved-service reporting

### module_registry.py

Provides module metadata used by the automatic router, including service mappings and default-port candidates.

## Supported Audit Modules

RedPosture-Auto retains the audit modules provided by the RedPosture framework.

The available commands are listed below, grouped by their primary functionality.

### Protocol and Callback Checks

| Module | Supported operations |
|---|---|
| `exporters` | Collect and trigger exporter workflows |
| `grpc` | Authentication, reflection, health |
| `kafka` | Broker authentication and topics |
| `keeper` | Quorum and znodes |
| `zookeeper` | Authentication and znodes |

### Management and Permissions

| Module | Supported operations |
|---|---|
| `airflow` | DAG access, credentials, logs |
| `consul` | KV, services, agent access |
| `docker` | Engine API and containers |
| `etcd` | KV access and authentication |
| `gitlab` | Projects, tokens, registry |
| `grafana` | Login and datasources |
| `jenkins` | Jobs, builds, plugins |
| `keycloak` | Realms, tokens, clients |
| `vault` | Seal state, tokens, secret engines |
| `nomad` | ACL, tokens, jobs and nodes |
| `spark` | Standalone Master, workers, apps and REST |
| `yarn` | ResourceManager, apps, nodes and metrics |
| `portainer` | Panel credentials and Docker environments |
| `jupyter` | Notebooks, sessions and kernels |
| `kubeapi` | Namespaces and workloads |
| `proxmox` | Nodes, VMs, storage |
| `rabbitmq` | Users, queues, permissions |

### Data and Secrets

| Module | Supported operations |
|---|---|
| `clickhouse` | Databases, tables, secrets |
| `elastic` | Indices, documents, secrets |
| `minio` | Buckets, objects, secrets |
| `mongodb` | Databases and documents |
| `oracle` | Listener, schemas, roles |
| `postgres` | Roles, databases, privileges |
| `qdrant` | Collections and snapshots |
| `redis` | ACL and keys |

### Images and Packages

| Module | Supported operations |
|---|---|
| `docker-registry` | Images and tags |
| `harbor` | Projects and artifacts |
| `nexus` | Repositories and components |

### Additional Commands

- `spray` — credential verification across services.
- `auto` — automatic TCP discovery, service identification and routing to matching audit modules.

Use the built-in help to see the current command list and module-specific options:

    python redposture.py --help
    python redposture.py MODULE -h

The operations listed above describe the command capabilities. Actual access and available results depend on the target service, its configuration and the permissions of the supplied account.

## Testing

Run the test suite:

    python -m pytest

The automatic discovery and routing functionality is covered by tests in the `tests/` directory.

## Development

Create the development environment:

    python3 -m venv .venv
    source .venv/bin/activate

    python -m pip install -e '.[dev]'

Run tests:

    python -m pytest

Run the repository checks:

    bash scripts/check_before_push.sh --reuse-venvs

## Project Structure

    RedPosture-Auto/
    ├── redposture.py
    ├── redposture_core/
    ├── requirements/
    ├── scripts/
    ├── tests/
    ├── .github/
    ├── pyproject.toml
    ├── LICENSE
    └── README.md

## Project Status

The main development focus of RedPosture-Auto is automatic network service discovery and deterministic routing of discovered endpoints to existing audit modules.

Current work includes:

- improving service and product identification
- expanding automatic routing coverage
- improving fallback handling
- adding regression tests
- validating automatic routing against controlled services

## Security and Authorized Use

This project is intended for systems that you own or are explicitly authorized to assess.

Do not use the auditing functionality against systems without permission.

## License

MIT License.

See [LICENSE](LICENSE) for the full license text.

## Acknowledgements

RedPosture-Auto is based on the RedPosture framework and retains its existing audit modules while adding the automatic Nmap-based discovery and routing workflow. The original framework is available at https://github.com/MelForze/Redposture.
