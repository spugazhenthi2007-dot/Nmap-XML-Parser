#!/usr/bin/env python3
"""
Parse Nmap XML output and print open ports, services, versions, and optional NSE data.

Generate XML with:
    nmap -oX nmap_output.xml <authorized-target>

Usage:
    python parse_nmap_xml.py nmap_output.xml
    python parse_nmap_xml.py nmap_output.xml --show-scripts
    python parse_nmap_xml.py nmap_output.xml --json results.json

Optional safer XML parsing:
    pip install defusedxml
"""

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from defusedxml import ElementTree as SafeET
    from defusedxml.common import DefusedXmlException
except ImportError:
    SafeET = ET

    class DefusedXmlException(Exception):
        """Fallback when defusedxml is not installed."""


class NmapParser:
    """Parse Nmap XML files and extract hosts that have open ports."""

    def __init__(self) -> None:
        self.hosts: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.fatal_error: Optional[str] = None

    @property
    def failed(self) -> bool:
        return self.fatal_error is not None

    @staticmethod
    def _host_is_up(host: ET.Element) -> bool:
        status = host.find("./status")
        return status is None or status.get("state", "up") == "up"

    @staticmethod
    def _host_address(host: ET.Element) -> Optional[str]:
        addresses = host.findall("./address")
        for preferred in ("ipv4", "ipv6"):
            for address in addresses:
                if address.get("addrtype") == preferred:
                    return address.get("addr")
        for address in addresses:
            if address.get("addrtype") != "mac":
                return address.get("addr")
        return addresses[0].get("addr") if addresses else None

    @staticmethod
    def _mac_address(host: ET.Element) -> Dict[str, str]:
        for address in host.findall("./address"):
            if address.get("addrtype") == "mac":
                return {
                    "mac": address.get("addr", ""),
                    "mac_vendor": address.get("vendor", ""),
                }
        return {"mac": "", "mac_vendor": ""}

    @staticmethod
    def _hostnames(host: ET.Element) -> List[Dict[str, str]]:
        result = []
        for node in host.findall("./hostnames/hostname"):
            name = node.get("name")
            if name:
                result.append({"name": name, "type": node.get("type", "")})
        return result

    @staticmethod
    def _primary_hostname(hostnames: List[Dict[str, str]]) -> str:
        for preferred in ("user", "PTR"):
            for item in hostnames:
                if item["type"] == preferred:
                    return item["name"]
        return hostnames[0]["name"] if hostnames else "Unknown"

    @staticmethod
    def _os_matches(host: ET.Element) -> List[Dict[str, Any]]:
        matches: List[Dict[str, Any]] = []
        for node in host.findall("./os/osmatch"):
            name = node.get("name")
            if not name:
                continue
            try:
                accuracy: Optional[int] = int(node.get("accuracy", ""))
            except ValueError:
                accuracy = None
            matches.append({"name": name, "accuracy": accuracy})
        matches.sort(
            key=lambda item: (
                item["accuracy"] if item["accuracy"] is not None else -1
            ),
            reverse=True,
        )
        return matches

    @staticmethod
    def _scripts(element: Optional[ET.Element]) -> List[Dict[str, str]]:
        if element is None:
            return []
        return [
            {"id": node.get("id", ""), "output": node.get("output", "")}
            for node in element.findall("./script")
        ]

    @staticmethod
    def _service_details(port: ET.Element) -> Dict[str, Any]:
        service = port.find("./service")
        if service is None:
            return {
                "service": "unknown",
                "tunnel": "",
                "product": "",
                "version": "",
                "extrainfo": "",
                "version_string": "Unknown",
                "cpe": [],
            }

        name = service.get("name", "unknown")
        tunnel = service.get("tunnel", "")
        product = service.get("product", "")
        version = service.get("version", "")
        extrainfo = service.get("extrainfo", "")
        cpe = [
            node.text.strip()
            for node in service.findall("./cpe")
            if node.text and node.text.strip()
        ]
        parts = [part for part in (product, version, extrainfo) if part]

        return {
            "service": name,
            "tunnel": tunnel,
            "product": product,
            "version": version,
            "extrainfo": extrainfo,
            "version_string": " ".join(parts) if parts else "Unknown",
            "cpe": cpe,
        }

    def parse(self, xml_file: str) -> List[Dict[str, Any]]:
        """Parse XML; clear prior results on every call."""
        self.hosts = []
        self.warnings = []
        self.fatal_error = None

        path = Path(xml_file)
        if not path.is_file():
            self.fatal_error = f"File not found: {xml_file}"
            return self.hosts

        try:
            root = SafeET.parse(path).getroot()
        except ET.ParseError as exc:
            self.fatal_error = f"XML parse error: {exc}"
            return self.hosts
        except DefusedXmlException as exc:
            self.fatal_error = f"Refused unsafe XML constructs: {exc}"
            return self.hosts
        except (OSError, ValueError) as exc:
            self.fatal_error = f"Could not read or parse file: {exc}"
            return self.hosts

        if root.tag != "nmaprun":
            self.fatal_error = (
                f"Unexpected XML root <{root.tag}>; expected <nmaprun>."
            )
            return self.hosts

        for host in root.findall("./host"):
            if not self._host_is_up(host):
                continue

            ip = self._host_address(host)
            label = ip or "unknown host"
            hostnames = self._hostnames(host)
            open_ports: List[Dict[str, Any]] = []

            for port in host.findall("./ports/port"):
                state_node = port.find("./state")
                state = (
                    state_node.get("state", "unknown")
                    if state_node is not None
                    else "unknown"
                )
                if state != "open":
                    continue

                protocol = port.get("protocol", "unknown")
                port_id = port.get("portid")
                if port_id is None:
                    self.warnings.append(
                        f"Skipped port for {label}: missing portid."
                    )
                    continue
                try:
                    port_number = int(port_id)
                except ValueError:
                    self.warnings.append(
                        f"Skipped invalid port {port_id!r} for {label}."
                    )
                    continue

                open_ports.append({
                    "port": port_number,
                    "protocol": protocol,
                    # Backward-compatible alias retained for older JSON consumers.
                    "transport": protocol.upper(),
                    "state": state,
                    **self._service_details(port),
                    "scripts": self._scripts(port),
                })

            if open_ports:
                self.hosts.append({
                    "ip": ip or "Unknown",
                    "hostname": self._primary_hostname(hostnames),
                    "hostnames": hostnames,
                    **self._mac_address(host),
                    "os_matches": self._os_matches(host),
                    "host_scripts": self._scripts(host.find("./hostscript")),
                    "ports": open_ports,
                })

        return self.hosts


def _print_scripts(scripts: List[Dict[str, str]], indent: str) -> None:
    for script in scripts:
        print(f"{indent}[{script['id']}]")
        for line in script["output"].strip().splitlines():
            print(f"{indent}  {line}")


def print_results(hosts: List[Dict[str, Any]], show_scripts: bool = False) -> None:
    if not hosts:
        print("No open ports found.")
        return

    print("=== Nmap XML Parsing Results ===")
    for host in hosts:
        print(f"\nTarget: {host['ip']} ({host['hostname']})")
        if host["mac"]:
            vendor = f" ({host['mac_vendor']})" if host["mac_vendor"] else ""
            print(f"MAC: {host['mac']}{vendor}")

        if host["os_matches"]:
            best = host["os_matches"][0]
            accuracy = (
                f" ({best['accuracy']}% accuracy)"
                if best["accuracy"] is not None
                else ""
            )
            print(f"OS guess: {best['name']}{accuracy}")

        print("Open ports:")
        for port in host["ports"]:
            service = (
                f"{port['tunnel']}/{port['service']}"
                if port["tunnel"]
                else port["service"]
            )
            print(
                f"  {port['port']}/{port['protocol']} - "
                f"{service} - {port['version_string']}"
            )
            if port["cpe"]:
                print(f"      CPE: {', '.join(port['cpe'])}")
            if show_scripts:
                _print_scripts(port["scripts"], "      ")

        if show_scripts and host["host_scripts"]:
            print("Host scripts:")
            _print_scripts(host["host_scripts"], "  ")


def main() -> int:
    cli = argparse.ArgumentParser(
        description="Extract open ports, services, and versions from Nmap XML."
    )
    cli.add_argument("xml_file", help="Nmap XML file generated with -oX.")
    cli.add_argument("--json", dest="json_file", help="Optional JSON output path.")
    cli.add_argument(
        "--show-scripts",
        action="store_true",
        help="Print NSE script output (also included in JSON).",
    )
    args = cli.parse_args()

    nmap_parser = NmapParser()
    results = nmap_parser.parse(args.xml_file)

    for warning in nmap_parser.warnings:
        print(f"Warning: {warning}", file=sys.stderr)
    if nmap_parser.failed:
        print(f"Error: {nmap_parser.fatal_error}", file=sys.stderr)
        return 1

    print_results(results, show_scripts=args.show_scripts)

    if args.json_file:
        try:
            output = Path(args.json_file)
            output.write_text(json.dumps(results, indent=2), encoding="utf-8")
            print(f"\nJSON results written to: {output}")
        except OSError as exc:
            print(f"Error writing JSON file: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
