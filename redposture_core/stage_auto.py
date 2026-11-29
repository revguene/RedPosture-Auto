"""Automatic Nmap discovery and RedPosture module routing."""

from __future__ import annotations

import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .module_registry import AUDIT_MODULE_NAMES, COMMAND_SPECS_BY_NAME, resolve_command_runner
from .cli_args import parse_args


@dataclass(frozen=True)
class DiscoveredEndpoint:
    host: str
    port: int
    protocol: str
    nmap_service: str
    product: str
    version: str
    extrainfo: str
    first_state: str
    probe_state: str
    module: str | None
    status: str
    fallback_modules: tuple[str, ...] = ()

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def service_text(self) -> str:
        parts = [self.nmap_service or "not identified"]
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        if self.extrainfo:
            parts.append(f"({self.extrainfo})")
        return " ".join(parts)


_SERVICE_MODULE_MAP: dict[str, str] = {
    "redis": "redis",
    "redis-server": "redis",
    "postgresql": "postgres",
    "postgres": "postgres",
    "mongodb": "mongodb",
    "mongod": "mongodb",
    "oracle-tns": "oracle",
    "docker": "docker",
    "docker-s": "docker",
    "etcd-client": "etcd",
    "etcd-server": "etcd",
    "consul": "consul",
    "rabbitmq": "rabbitmq",
    "amqp": "rabbitmq",
    "kafka": "kafka",
    "zookeeper": "zookeeper",
    "clickhouse": "clickhouse",
    "grpc": "grpc",
    "proxmox": "proxmox",
    "grafana": "grafana",
    "jenkins": "jenkins",
    "gitlab": "gitlab",
    "minio": "minio",
    "kubernetes": "kubeapi",
    "kube-api": "kubeapi",
    "vault": "vault",
    "nomad": "nomad",
    "airflow": "airflow",
    "jupyter": "jupyter",
    "spark": "spark",
    "yarn": "yarn",
    "portainer": "portainer",
    "nexus": "nexus",
    "harbor": "harbor",
}


_PRODUCT_MODULE_HINTS: tuple[tuple[str, str], ...] = (
    ("redis", "redis"),
    ("postgresql", "postgres"),
    ("postgres", "postgres"),
    ("mongodb", "mongodb"),
    ("mongo", "mongodb"),
    ("oracle", "oracle"),
    ("docker", "docker"),
    ("etcd", "etcd"),
    ("consul", "consul"),
    ("rabbitmq", "rabbitmq"),
    ("kafka", "kafka"),
    ("zookeeper", "zookeeper"),
    ("clickhouse", "clickhouse"),
    ("keeper", "keeper"),
    ("grafana", "grafana"),
    ("jenkins", "jenkins"),
    ("gitlab", "gitlab"),
    ("minio", "minio"),
    ("kubernetes", "kubeapi"),
    ("vault", "vault"),
    ("nomad", "nomad"),
    ("airflow", "airflow"),
    ("jupyter", "jupyter"),
    ("spark", "spark"),
    ("yarn", "yarn"),
    ("portainer", "portainer"),
    ("nexus", "nexus"),
    ("harbor", "harbor"),
    ("proxmox", "proxmox"),
    ("qdrant", "qdrant"),
    ("elasticsearch", "elastic"),
    ("opensearch", "elastic"),
)


# Static fallback metadata for the second auto-routing pass.
# These are the modules' declared default ports, not service fingerprints.
# A matching port only makes a module a candidate; the module must verify
# the application itself.
_MODULE_DEFAULT_PORTS: dict[str, tuple[int, ...]] = {
    "redis": (6379, 16379, 26379, 5540),
    "docker-registry": (5000, 15000, 25000),
    "harbor": (80, 443),
    "nexus": (8081,),
    "postgres": (5432, 6432, 15432, 16432, 25432, 26432, 80, 443, 3000),
    "clickhouse": (9000, 19000, 29000, 8123, 18123, 9440, 8443),
    "etcd": (2379, 12379, 22379),
    "proxmox": (8006, 18006, 28006),
    "grafana": (3000, 13000, 23000),
    "keycloak": (8080, 8443, 18080),
    "jenkins": (8080, 8443, 18080),
    "nomad": (4646,),
    "portainer": (9443, 9000),
    "spark": (8080, 6066),
    "yarn": (8088,),
    "jupyter": (8888,),
    "vault": (8200,),
    "gitlab": (80, 443),
    "consul": (8500, 8501, 18500, 18501, 28500, 28501),
    "qdrant": (6333, 16333, 26333),
    "kubeapi": (6443, 16443, 26443, 8443, 9090),
    "minio": (9000, 9001, 80, 443, 10080, 10443, 19000, 19001, 20080, 20443, 29000, 29001),
    "rabbitmq": (15672, 15671),
    "airflow": (8080, 8081, 18080, 28080, 8443),
    "kafka": (9092, 9093, 19092, 19093, 29092, 29093, 8080, 8081, 8082, 8083, 8088, 8443, 80, 443),
    "zookeeper": (2181, 12181, 22181),
    "keeper": (9181, 19181, 29181),
    "elastic": (9200, 19200, 29200, 5601),
    "grpc": (50051,),
    "mongodb": (27017, 27018, 27019, 8081),
    "docker": (2375, 2376, 4243, 12375, 12376),
    "oracle": (1521, 2484, 11521),
}


def _resolve_modules_by_port(port: int) -> tuple[str, ...]:
    """Return registered modules whose declared defaults include this port."""
    return tuple(
        module
        for module, default_ports in _MODULE_DEFAULT_PORTS.items()
        if module in AUDIT_MODULE_NAMES and port in default_ports
    )


def _run_nmap(executable: str, arguments: list[str]) -> ET.Element:
    command = [executable, *arguments]

    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"failed to execute Nmap: {exc}") from exc

    if completed.returncode != 0:
        stderr = completed.stderr.strip()
        raise RuntimeError(
            f"Nmap exited with status {completed.returncode}"
            + (f": {stderr}" if stderr else "")
        )

    try:
        return ET.fromstring(completed.stdout)
    except ET.ParseError as exc:
        raise RuntimeError(f"Nmap returned invalid XML: {exc}") from exc


def _host_value(host_node: ET.Element) -> str:
    for address in host_node.findall("address"):
        value = address.get("addr")
        if value:
            return value
    return ""


def _ports_from_xml(root: ET.Element) -> list[tuple[str, int, str]]:
    result: list[tuple[str, int, str]] = []

    for host_node in root.findall(".//host"):
        host = _host_value(host_node)
        if not host:
            continue

        for port_node in host_node.findall("./ports/port"):
            protocol = port_node.get("protocol", "tcp")

            try:
                port = int(port_node.get("portid", "0"))
            except ValueError:
                continue

            state = port_node.find("state")
            state_value = state.get("state", "") if state is not None else ""

            result.append((host, port, state_value))

    return result


def _service_from_port(
    port_node: ET.Element,
) -> tuple[str, str, str, str]:
    service = port_node.find("service")
    if service is None:
        return "", "", "", ""

    return (
        str(service.get("name", "") or "").lower(),
        str(service.get("product", "") or ""),
        str(service.get("version", "") or ""),
        str(service.get("extrainfo", "") or ""),
    )


def _service_records(
    root: ET.Element,
) -> dict[tuple[str, int], tuple[str, str, str, str, str, str]]:
    records: dict[tuple[str, int], tuple[str, str, str, str, str, str]] = {}

    for host_node in root.findall(".//host"):
        host = _host_value(host_node)
        if not host:
            continue

        for port_node in host_node.findall("./ports/port"):
            protocol = port_node.get("protocol", "tcp")

            try:
                port = int(port_node.get("portid", "0"))
            except ValueError:
                continue

            state = port_node.find("state")
            state_value = state.get("state", "") if state is not None else ""

            service, product, version, extrainfo = _service_from_port(port_node)

            records[(host, port)] = (
                protocol,
                state_value,
                service,
                product,
                version,
                extrainfo,
            )

    return records


def _resolve_by_service(service: str, product: str) -> str | None:
    service_key = service.lower().strip()
    product_text = product.lower().strip()

    # Nmap may report Docker Registry as service="docker".
    # Product-level identification is more specific in this case.
    if "docker registry" in product_text:
        return "docker-registry"

    if service_key in _SERVICE_MODULE_MAP:
        return _SERVICE_MODULE_MAP[service_key]

    for marker, module in _PRODUCT_MODULE_HINTS:
        if marker in product_text:
            return module

    return None


def _resolve_module(
    *,
    service: str,
    product: str,
) -> str | None:
    """Resolve an endpoint only by identified service or product.

    Port numbers are deliberately not used for module selection:
    a standard port does not prove which application is listening.
    """
    module = _resolve_by_service(service, product)

    if module is not None and module in AUDIT_MODULE_NAMES:
        return module

    return None


def _print_discovery(endpoints: list[DiscoveredEndpoint]) -> None:
    print()
    print("[+] Discovered TCP ports and services")
    print()
    print(
        f"    {'PORT':<10} "
        f"{'STATE':<10} "
        f"{'SERVICE':<16} "
        f"{'PRODUCT / VERSION':<38} "
        f"REDPOSTURE"
    )
    print("    " + "-" * 100)

    for item in endpoints:
        port_text = f"{item.port}/{item.protocol}"
        service = (
            item.nmap_service
            if item.nmap_service and item.nmap_service != "unknown"
            else "not identified"
        )

        product_version = " ".join(
            part for part in (item.product, item.version) if part
        )

        if item.extrainfo:
            product_version += f" ({item.extrainfo})"

        if item.module:
            routing = item.module
        elif item.fallback_modules:
            routing = "Port candidates: " + ", ".join(item.fallback_modules)
        else:
            routing = "Manual processing"

        print(
            f"    {port_text:<10} "
            f"{item.first_state:<10} "
            f"{service:<16} "
            f"{product_version:<38} "
            f"{routing}"
        )

    print()


def _print_manual(endpoints: list[DiscoveredEndpoint]) -> None:
    manual = [
        item for item in endpoints
        if item.module is None and not item.fallback_modules
    ]

    if not manual:
        return

    print("[!] Manual processing required")
    print("[!] These services are not checked by RedPosture:")
    print()

    for item in manual:
        service = (
            item.nmap_service
            if item.nmap_service and item.nmap_service != "unknown"
            else "service not identified"
        )

        details = " ".join(
            part for part in (item.product, item.version) if part
        )

        print(
            f"    {item.endpoint:<22} "
            f"{item.port}/{item.protocol}  "
            f"{service}"
            + (f" — {details}" if details else "")
        )

    print()


def _parse_single_target(raw: str) -> str:
    value = str(raw or "").strip()

    if not value:
        raise ValueError("auto requires -t/--targets")

    if "," in value:
        raise ValueError("auto currently accepts one target per invocation")

    if value.startswith(("http://", "https://")):
        raise ValueError("auto expects a host/IP, not an HTTP URL")

    if "/" in value:
        raise ValueError("auto currently expects a single host/IP, not CIDR")

    if ":" in value and value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        if port.isdigit():
            return host

    return value


def _module_args(module: str, endpoints: list[DiscoveredEndpoint]) -> Any:
    targets = ",".join(item.endpoint for item in endpoints)

    return parse_args(
        [
            module,
            "-t",
            targets,
        ]
    )


def run_auto_stage(args: Any, logger: Any) -> int:
    del logger

    nmap_path = str(getattr(args, "nmap_path", "nmap") or "nmap")

    if shutil.which(nmap_path) is None:
        print(f"[error] Nmap executable not found: {nmap_path}", file=sys.stderr)
        return 2

    try:
        target = _parse_single_target(getattr(args, "targets", None))
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2

    min_rate = int(getattr(args, "nmap_min_rate", 3000) or 3000)

    print(f"[+] Auto discovery target: {target}")
    print("[+] Nmap #1: full TCP port discovery")

    discovery_root = _run_nmap(
        nmap_path,
        [
            "-Pn",
            "-n",
            "-p-",
            "--open",
            "--min-rate",
            str(min_rate),
            "-oX",
            "-",
            target,
        ],
    )

    discovered = [
        item
        for item in _ports_from_xml(discovery_root)
        if item[2] == "open"
    ]

    if not discovered:
        print("[!] No open TCP ports detected")
        return 0

    ports = sorted({port for _host, port, _state in discovered})

    print(
        f"[+] Nmap #1 found {len(ports)} open TCP port(s): "
        + ", ".join(str(port) for port in ports)
    )

    print("[+] Nmap #2: service detection on discovered ports")

    service_root = _run_nmap(
        nmap_path,
        [
            "-Pn",
            "-n",
            "-sV",
            "--version-all",
            "-p",
            ",".join(str(port) for port in ports),
            "-oX",
            "-",
            target,
        ],
    )

    ET.ElementTree(service_root).write(
        "/tmp/redposture-nmap-auto.xml",
        encoding="utf-8",
        xml_declaration=True,
    )

    # Keep both scans: discovery supplies the original port/service
    # information; the second scan enriches it with product/version.
    discovery_records = _service_records(discovery_root)
    service_records = _service_records(service_root)

    endpoints: list[DiscoveredEndpoint] = []

    for host, port, first_state in discovered:
        discovery_record = discovery_records.get((host, port))
        probe_record = service_records.get((host, port))

        record = None

        if probe_record is not None:
            # Prefer the probe when it provides useful identification.
            if probe_record[3] or probe_record[4]:
                record = probe_record
            elif probe_record[2] and probe_record[2] != "unknown":
                record = probe_record

        # Preserve the initial Nmap service name if the probe
        # did not return useful service information.
        if record is None:
            record = discovery_record

        if record is None:
            protocol = "tcp"
            probe_state = ""
            service = ""
            product = ""
            version = ""
            extrainfo = ""
        else:
            (
                protocol,
                probe_state,
                service,
                product,
                version,
                extrainfo,
            ) = record

        # Pass 1: route by Nmap service/product identification.
        module = _resolve_module(
            service=service,
            product=product,
        )

        # Pass 2: only unresolved endpoints are matched against module
        # default ports. The matching modules perform the real verification.
        fallback_modules = (
            _resolve_modules_by_port(port)
            if module is None and protocol == "tcp"
            else ()
        )

        endpoints.append(
            DiscoveredEndpoint(
                host=host,
                port=port,
                protocol=protocol,
                nmap_service=service or "unknown",
                product=product,
                version=version,
                extrainfo=extrainfo,
                first_state=first_state,
                probe_state=probe_state,
                module=module,
                status=(
                    "SUPPORTED"
                    if module
                    else "PORT_CANDIDATE"
                    if fallback_modules
                    else "MANUAL"
                ),
                fallback_modules=fallback_modules,
            )
        )

    _print_discovery(endpoints)

    grouped: dict[str, list[DiscoveredEndpoint]] = defaultdict(list)

    for endpoint in endpoints:
        if endpoint.module is not None:
            # First-pass match: run only the identified module.
            grouped[endpoint.module].append(endpoint)
        else:
            # Second-pass match: run every module whose default port matches.
            for module_name in endpoint.fallback_modules:
                grouped[module_name].append(endpoint)

    _print_manual(endpoints)

    if not grouped:
        print("[+] No supported RedPosture modules to run")
        return 0

    print("[+] Starting matched RedPosture modules")
    print()

    exit_code = 0

    for module_name, module_endpoints in sorted(grouped.items()):
        route_types = {
            "service match" if item.module == module_name else "port candidate"
            for item in module_endpoints
        }
        route_label = ", ".join(sorted(route_types))
        print(
            f"[+] {module_name} ({route_label}): "
            + ", ".join(item.endpoint for item in module_endpoints)
        )

        try:
            module_args = _module_args(module_name, module_endpoints)
            spec = COMMAND_SPECS_BY_NAME.get(module_name)

            if spec is None:
                print(
                    f"[error] module {module_name!r} is not registered",
                    file=sys.stderr,
                )
                exit_code = 2
                continue

            runner = resolve_command_runner(spec)
            rc = int(runner(module_args, None))

            if rc != 0:
                exit_code = rc

        except Exception as exc:
            print(
                f"[error] {module_name} failed: {exc}",
                file=sys.stderr,
            )
            exit_code = 2

    return exit_code


__all__ = ["run_auto_stage"]
