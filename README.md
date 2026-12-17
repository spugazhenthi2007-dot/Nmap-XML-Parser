# Nmap XML Parser

A lightweight Python command-line utility that reads Nmap XML scan output and extracts hosts with open ports, service fingerprints, version details, and selected host-level metadata.

It converts Nmap's structured XML into readable terminal output and optional JSON, making scan results easier to inspect or pass into other reconnaissance and reporting tools.

> **Important:** This project parses an existing Nmap XML file. It does not launch Nmap scans, discover targets, or test services itself.

## Table of contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Generate Nmap XML](#generate-nmap-xml)
- [Usage](#usage)
- [Example output](#example-output)
- [JSON output structure](#json-output-structure)
- [Use as a Python module](#use-as-a-python-module)
- [Project structure](#project-structure)
- [Error handling](#error-handling)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Security and responsible use](#security-and-responsible-use)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Open-port extraction:** Includes ports whose Nmap state is open; skips closed, filtered, and other states.
- **TCP and UDP support:** Reads the protocol recorded by Nmap and exposes both protocol and the backward-compatible transport field.
- **Service detection data:** Extracts service name, tunnel information, product, version, extra information, and CPE identifiers when present.
- **Host identification:** Extracts IPv4 or IPv6 addresses, hostnames, and MAC address/vendor data when Nmap provides them.
- **OS detection results:** Reads OS match guesses and orders them by reported accuracy. Nmap must have performed OS detection for these fields to be populated.
- **NSE script results:** Reads script output attached to ports and hosts. Use --show-scripts to display it in the terminal; script results are also included in JSON.
- **JSON export:** Writes structured results to a JSON file for use by other tools.
- **Input validation:** Handles missing files, unreadable files, malformed XML, unexpected XML roots, missing port identifiers, and invalid port numbers.
- **Repeatable parser use:** Clears previous results and warnings each time parse() is called.
- **Optional hardened XML parsing:** Uses defusedxml automatically when installed.

## How it works

The workflow has two parts: Nmap creates the scan file, then this utility reads it.

1. **Run Nmap** against a system you are authorised to assess. Save results in XML format with Nmap's -oX option.
2. **Load and validate the XML.** The parser checks that the file exists, can be read, is valid XML, and has an nmaprun root element.
3. **Inspect each host.** Hosts explicitly marked as down are skipped. The parser identifies the best available IP address and reads hostnames and optional MAC and OS metadata.
4. **Inspect each port.** Only entries with an open state are included. The protocol and port number are read from the port element.
5. **Read service metadata.** If Nmap included service information, the parser extracts its name, tunnel, product, version, extra information, and CPE values.
6. **Collect script output.** NSE script elements attached to ports or the host are collected when present in the XML.
7. **Present or export results.** The parser prints a summary and can optionally write the structured data to JSON.

Service and version fields depend on what Nmap detected. If the XML does not contain service fingerprint information, the parser reports the service as unknown and the version as Unknown.

## Requirements

- Python 3.8 or newer.
- Nmap installed separately, only if you need to generate your own scan XML.
- No third-party Python packages are required for normal use.
- Optional: defusedxml for hardened parsing of XML input that you do not fully trust.

## Installation

### 1. Clone the repository

~~~bash
git clone https://github.com/spugazhenthi2007-dot/Nmap-XML-Parser.git
cd Nmap-XML-Parser
~~~

You can also download the repository as a ZIP from GitHub and extract it.

### 2. (Optional) Create a virtual environment

**Windows PowerShell**

~~~powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
~~~

If PowerShell blocks script activation, run the program through the virtual environment's Python executable without activating it:

~~~powershell
.venv\Scripts\python.exe parse_nmap_xml.py --help
~~~

**Linux / macOS**

~~~bash
python3 -m venv .venv
source .venv/bin/activate
~~~

### 3. (Optional) Install the safer XML parser

~~~bash
python -m pip install defusedxml
~~~

When defusedxml is installed, the script uses it automatically. Otherwise it falls back to Python's standard-library xml.etree.ElementTree.

There is no mandatory requirements.txt because the core parser uses only Python's standard library.

## Generate Nmap XML

Install Nmap using the instructions for your operating system on the [official Nmap download page](https://nmap.org/download.html).

For a basic service and version scan of an authorised target:

~~~bash
nmap -sV -oX nmap_output.xml <authorized-target>
~~~

For example, against a lab machine you own:

~~~bash
nmap -sV -oX nmap_output.xml 192.0.2.10
~~~

The address 192.0.2.10 is reserved for documentation examples; replace it with an in-scope lab target you are authorised to scan.

Useful optional scan flags:

| Option | Purpose |
| --- | --- |
| -sV | Ask Nmap to identify service and version information. |
| -O | Attempt OS detection; may require elevated privileges and suitable network conditions. |
| -oX <file> | Write results in XML format to the specified file. |
| -p <ports> | Select ports to scan, such as -p 22,80,443. |

Example with selected ports and OS detection:

~~~bash
nmap -sV -O -p 22,80,443 -oX nmap_output.xml <authorized-target>
~~~

NSE script results appear in the XML only when the scan runs scripts that produce them. This parser does not choose or execute Nmap scripts.

See the [Nmap XML output documentation](https://nmap.org/book/man-output.html#man-output-xml) for details about the source format.

## Usage

Run commands from the directory containing parse_nmap_xml.py, or provide the full path to the script and XML file.

### Print parsed results

~~~bash
python parse_nmap_xml.py nmap_output.xml
~~~

On systems where the Python 3 command is named python3:

~~~bash
python3 parse_nmap_xml.py nmap_output.xml
~~~

### Export JSON

~~~bash
python parse_nmap_xml.py nmap_output.xml --json results.json
~~~

The JSON file is written to the path supplied to --json. An existing file at that path is overwritten.

### Display NSE script output

~~~bash
python parse_nmap_xml.py nmap_output.xml --show-scripts
~~~

Script results are collected into the parsed data whether or not this option is used. The flag controls whether they are printed in the terminal.

### Show help

~~~bash
python parse_nmap_xml.py --help
~~~

## Example output

The exact output depends on the scan and what Nmap detected. A typical summary can look like this:

~~~text
=== Nmap XML Parsing Results ===

Target: 192.0.2.10 (lab.example)
Open ports:
  22/tcp - ssh - OpenSSH 9.0
  80/tcp - http - Apache httpd 2.4.58
  443/tcp - ssl/https - nginx 1.24.0
~~~

This is an illustrative example, not the result of a scan included in this repository.

## JSON output structure

The top-level JSON value is a list. Each item represents a host that was not explicitly marked down and had at least one open port.

A shortened illustrative example:

~~~json
[
  {
    "ip": "192.0.2.10",
    "hostname": "lab.example",
    "hostnames": [
      {
        "name": "lab.example",
        "type": "PTR"
      }
    ],
    "mac": "",
    "mac_vendor": "",
    "os_matches": [],
    "host_scripts": [],
    "ports": [
      {
        "port": 443,
        "protocol": "tcp",
        "transport": "TCP",
        "state": "open",
        "service": "https",
        "tunnel": "ssl",
        "product": "Example Server",
        "version": "1.2.3",
        "extrainfo": "",
        "version_string": "Example Server 1.2.3",
        "cpe": [],
        "scripts": []
      }
    ]
  }
]
~~~

### Host fields

| Field | Type | Description |
| --- | --- | --- |
| ip | string | Preferred IPv4 or IPv6 address, or Unknown if none is present. |
| hostname | string | Selected hostname: user-supplied name first, then PTR, then the first available name. |
| hostnames | array | All hostnames Nmap reported, each with its type. |
| mac | string | MAC address, or an empty string if unavailable. |
| mac_vendor | string | MAC vendor reported by Nmap, or an empty string. |
| os_matches | array | OS guesses ordered by accuracy; empty if absent. |
| host_scripts | array | NSE script results attached to the host. |
| ports | array | Open ports found for this host. |

### Port fields

| Field | Type | Description |
| --- | --- | --- |
| port | integer | Port number. |
| protocol | string | Protocol value from Nmap, commonly tcp or udp. |
| transport | string | Uppercase protocol alias (for example, TCP); retained for compatibility with earlier output. |
| state | string | Always open for entries emitted by this parser. |
| service | string | Service name, or unknown if Nmap did not provide one. |
| tunnel | string | Tunnel type when Nmap reports one, otherwise an empty string. |
| product | string | Detected product name, when available. |
| version | string | Detected version, when available. |
| extrainfo | string | Additional service fingerprint information, when available. |
| version_string | string | Combined product, version, and extra information, or Unknown. |
| cpe | array | CPE identifiers reported for the service. |
| scripts | array | NSE script IDs and output attached to the port. |

### Backward compatibility

The transport key is intentionally retained. Earlier versions returned it, and existing scripts may rely on expressions such as:

~~~python
transport = port["transport"]
~~~

The newer protocol key is also provided. Keeping both avoids breaking consumers that still expect transport.

## Use as a Python module

You can import the class from another Python file:

~~~python
from parse_nmap_xml import NmapParser

parser = NmapParser()
hosts = parser.parse("nmap_output.xml")

if parser.failed:
    print(f"Parsing failed: {parser.fatal_error}")
else:
    for host in hosts:
        print(host["ip"], host["hostname"])
        for port in host["ports"]:
            print(
                port["port"],
                port["protocol"],
                port["transport"],
                port["service"],
                port["version_string"],
            )
~~~

The parse() method returns a list of host dictionaries. It also resets hosts, warnings, and fatal_error on each call.

## Project structure

~~~text
Nmap-XML-Parser/
├── parse_nmap_xml.py   # XML parser and command-line interface
└── README.md           # Project documentation
~~~

The project intentionally keeps the implementation small and dependency-light. The parser, output formatting, and command-line interface currently live in one Python file.

## Error handling

When used as a Python class, fatal input problems are exposed through parser.failed and parser.fatal_error. The command-line interface prints fatal errors to standard error and exits with status code 1.

Fatal problems include:

- The XML file does not exist.
- The file cannot be read.
- The XML is malformed.
- The root element is not nmaprun.
- The optional hardened parser rejects unsafe XML constructs.

Non-fatal port-entry problems are added to parser.warnings and skipped, such as a missing or invalid port number.

If parsing succeeds but no qualifying hosts with open ports are found, the program prints No open ports found. and exits with status code 0.

## Limitations

- The tool does not run scans; it only parses XML generated by Nmap.
- It includes only ports whose state is exactly open. Closed, filtered, and other states are not included.
- It includes only hosts that are not explicitly marked down and that have at least one open port.
- Service names, product versions, CPE values, OS matches, MAC details, and script output are available only when the scan XML contains them.
- OS detection results require an Nmap scan that requested OS detection.
- NSE output is not generated by this program; it only reads script results already present in the XML.
- The parser targets standard Nmap XML output. It does not parse Nmap grepable output (-oG) or normal text output.
- Terminal output is a summary; use JSON export when you need the complete structured result.

## Troubleshooting

**python is not recognised**

Install Python 3 and ensure it is on your PATH. On Windows, try:

~~~powershell
py parse_nmap_xml.py nmap_output.xml
~~~

**File not found**

Check that the XML file exists and the path is correct. You can pass an absolute path:

~~~powershell
py parse_nmap_xml.py C:\scans\nmap_output.xml
~~~

**No open ports found**

Check that the scan completed, the XML contains hosts and ports, and Nmap reported the state as open. This parser intentionally excludes other port states.

**Service or version appears as unknown / Unknown**

Generate XML with service detection enabled:

~~~bash
nmap -sV -oX nmap_output.xml <authorized-target>
~~~

Nmap may still be unable to identify a service or version.

**OS or NSE fields are empty**

Those are optional scan results. Use suitable Nmap options and ensure the XML contains OS match or script output elements. The parser cannot infer information absent from the file.

**PowerShell will not activate the virtual environment**

Call the environment's interpreter directly:

~~~powershell
.venv\Scripts\python.exe parse_nmap_xml.py nmap_output.xml
~~~

## Security and responsible use

Nmap is a security auditing and network discovery tool. Only scan systems and networks that you own or have explicit permission to assess. Follow the applicable program scope, rules, rate limits, and testing restrictions.

This project does not bypass authentication, exploit vulnerabilities, or attack hosts. It processes a scan file supplied by the user. Treat scan output as potentially sensitive: it may contain internal IP addresses, hostnames, service banners, MAC addresses, and network details. Review JSON exports before sharing them publicly.

## Contributing

Contributions, bug reports, and suggestions are welcome.

1. Fork the repository.
2. Create a feature branch.
3. Make a focused change.
4. Test with representative Nmap XML files, including missing optional elements and both TCP and UDP ports.
5. Open a pull request describing the change and its tests.

When changing the JSON structure, consider backward compatibility. In particular, do not remove or rename existing fields such as transport without a migration plan.

## License

No license file is currently included in this repository. Until a license is added, the repository is publicly viewable on GitHub, but reuse and redistribution are not automatically granted. Add a license if you want to clearly permit others to use, modify, and distribute the project.
