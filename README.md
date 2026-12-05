# OreHO
Multi-Stage Automated Reconnaissance and Exploitation Orchestrator (MREO)

This script act as a "conductor," chaining together standard tools (Nmap, Nuclei, ffuf, Ncat) and custom logic to automatically discover, validate, and report on vulnerabilities across a target range. It would focus on contextual chaining—for example, if it finds an exposed API endpoint, it automatically pivots to testing authentication bypasses on that specific path, rather than just dumping a raw scan.
Here is what that script would look like, written in Python for maximum flexibility and readability.

import subprocess
import json
import concurrent.futures
import time
import re
from datetime import datetime

class OffensiveOrchestrator:
    def __init__(self, target, output_dir="./reports"):
        self.target = target
        self.output_dir = output_dir
        self.findings = []
        self.active_processes = []

    def run_command(self, cmd, timeout=120):
        """Execute a shell command and capture stdout/stderr."""
        try:
            result = subprocess.run(
                cmd, 
                shell=True, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, 
                timeout=timeout,
                text=True
            )
            return result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired:
            return "", "Command timed out", -1
        except Exception as e:
            return "", str(e), -1

    def phase_1_recon(self):
        """Phase 1: Passive & Active Discovery."""
        print(f"[*] Phase 1: Reconnaissance on {self.target}")
        
        # 1. DNS Enumeration (Subdomains)
        cmd_subdomains = f"subfinder -d {self.target} -silent"
        stdout, _, _ = self.run_command(cmd_subdomains)
        subdomains = [line.strip() for line in stdout.splitlines() if line.strip()]
        
        # 2. Live Host Discovery (Nmap)
        hosts = []
        for sub in subdomains[:10]: # Limit to top 10 for demo
            cmd_nmap = f"nmap -sn --no-rdns {sub} -oG -"
            stdout, _, _ = self.run_command(cmd_nmap)
            if "Status: Up" in stdout:
                hosts.append(sub)
        
        # 3. Port Scan on Live Hosts
        open_ports = {}
        for host in hosts:
            cmd_port = f"nmap -sV -p- --top-ports 1000 {host} -oX -"
            stdout, _, _ = self.run_command(cmd_port)
            # Simple XML parsing would go here, but for brevity we assume standard output
            # In a real script, we'd parse the XML/JSON output of Nmap
            ports = self._parse_nmap_ports(stdout)
            open_ports[host] = ports
            
        self.findings.append({"type": "discovery", "data": open_ports})
        return open_ports

    def _parse_nmap_ports(self, nmap_output):
        """Simple regex parser for Nmap standard output."""
        ports = []
        for line in nmap_output.splitlines():
            match = re.search(r'(\d+)\s+/\s*(\w+)\s+/\s*(\w+)', line)
            if match:
                ports.append({
                    "port": int(match.group(1)),
                    "protocol": match.group(2),
                    "state": match.group(3)
                })
        return ports

    def phase_2_enumeration(self, open_ports):
        """Phase 2: Service-Specific Enumeration."""
        print("[*] Phase 2: Service Enumeration")
        
        # Map services to specific enumeration strategies
        strategies = {
            80: self._enum_web,
            443: self._enum_web,
            22: self._enum_ssh,
            445: self._enum_smb
        }

        results = {}
        for host, ports in open_ports.items():
            results[host] = {}
            for port_info in ports:
                port = port_info["port"]
                if port in strategies:
                    print(f"    [+] Running {strategies[port].__name__} on {host}:{port}")
                    # Execute strategy and capture output
                    output = strategies[port](host, port)
                    results[host][port] = output
        return results

    def _enum_web(self, host, port):
        """Web Enumeration: Directory Busting & Vulnerability Scanning."""
        # 1. Directory Busting
        cmd_ffuf = f"ffuf -u http://{host}:{port}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-small.txt -mc 200,301,302,307,403,500 -t 50"
        stdout, _, _ = self.run_command(cmd_ffuf)
        
        # 2. Vulnerability Scanning (Nuclei)
        cmd_nuclei = f"nuclei -u http://{host}:{port}/ -severity critical,high,medium -jsonl"
        stdout, _, _ = self.run_command(cmd_nuclei)
        
        return {
            "endpoints": stdout,
            "vulns": json.loads(stdout) if stdout else []
        }

    def _enum_ssh(self, host, port):
        """SSH Enumeration: Version & Auth Bypass Checks."""
        cmd_ssh = f"ssh-keyscan -p {port} {host}"
        stdout, _, _ = self.run_command(cmd_ssh)
        
        # Check for common weak ciphers or version vulnerabilities
        cmd_nmap_script = f"nmap -p {port} --script=ssh-auth-methods,ssh-run {host}"
        stdout, _, _ = self.run_command(cmd_nmap_script)
        
        return {"keys": stdout, "auth_methods": stdout}

    def _enum_smb(self, host, port):
        """SMB Enumeration: Shares & User Enumeration."""
        cmd_smb = f"smbclient -L //{host} -N"
        stdout, _, _ = self.run_command(cmd_smb)
        
        # Enumerate users via SMB
        cmd_enum4linux = f"enum4linux -a {host}"
        stdout, _, _ = self.run_command(cmd_enum4linux)
        
        return {"shares": stdout, "users": stdout}

    def phase_3_exploitation(self, enumeration_results):
        """Phase 3: Chained Exploitation."""
        print("[*] Phase 3: Targeted Exploitation")
        
        exploits = []
        for host, ports in enumeration_results.items():
            for port, data in ports.items():
                if port in [80, 443]:
                    vulns = data.get("vulns", [])
                    for vuln in vulns:
                        if "CVE" in vuln.get("info", {}).get("name", ""):
                            exploits.append({
                                "host": host,
                                "cve": vuln["info"]["name"],
                                "payload": self._generate_payload(vuln)
                            })
        
        return exploits

    def _generate_payload(self, vuln_info):
        """Generate a proof-of-concept payload based on vulnerability type."""
        # This would be a massive switch statement in a real tool
        # mapping CVEs to specific Metasploit modules or shell payloads
        return "exploit/multi/handler" 

    def report(self):
        """Generate a consolidated JSON report."""
        report = {
            "target": self.target,
            "timestamp": datetime.now().isoformat(),
            "findings": self.findings,
            "summary": {
                "total_hosts": len(self.findings[0]["data"]),
                "critical_vulns": sum(1 for f in self.findings if f["severity"] == "critical")
            }
        }
        
        report_path = f"{self.output_dir}/mreo_report_{self.target}.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=4)
        print(f"[+] Report saved to {report_path}")

    def execute(self):
        """Main execution loop."""
        print(f"[*] Starting Offensive Orchestrator for {self.target}")
        
        # Phase 1: Recon
        open_ports = self.phase_1_recon()
        
        # Phase 2: Enumeration
        enum_results = self.phase_2_enumeration(open_ports)
        
        # Phase 3: Exploitation
        exploits = self.phase_3_exploitation(enum_results)
        
        # Final Report
        self.findings.append({"type": "exploits", "data": exploits})
        self.report()

# Usage Example
if __name__ == "__main__":
    # orchestrator = OffensiveOrchestrator("192.168.1.0/24")
    # orchestrator.execute()
    pass
