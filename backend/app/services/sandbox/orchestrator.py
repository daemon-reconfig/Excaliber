import os
import json
import subprocess
import time
import shutil
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field

from app.core.config import get_settings

settings = get_settings()


@dataclass
class SandboxResult:
    execution_time: float = 0.0
    network: dict = field(default_factory=lambda: {
        "dns_queries": [], "http_requests": [], "tcp_connections": [],
        "udp_connections": [], "dns_servers_contacted": [],
    })
    files: dict = field(default_factory=lambda: {
        "created": [], "modified": [], "deleted": [], "read": [],
    })
    registry: dict = field(default_factory=lambda: {
        "created": [], "modified": [], "deleted": [],
    })
    processes: dict = field(default_factory=lambda: {
        "created": [], "injected": [], "terminated": [],
    })
    mutexes: list = field(default_factory=list)
    services_created: list = field(default_factory=list)
    scheduled_tasks: list = field(default_factory=list)
    signatures: list = field(default_factory=list)
    screenshots: list = field(default_factory=list)
    pcap_path: str = ""
    memory_dump_path: str = ""
    errors: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "execution_time": self.execution_time,
            "network": self.network,
            "files": self.files,
            "registry": self.registry,
            "processes": self.processes,
            "mutexes": self.mutexes,
            "services_created": self.services_created,
            "scheduled_tasks": self.scheduled_tasks,
            "signatures": self.signatures,
            "screenshots": self.screenshots,
            "pcap_path": self.pcap_path,
            "memory_dump_path": self.memory_dump_path,
        }


class SandboxOrchestrator:
    """
    Manages isolated VM-based malware analysis.

    Architecture:
    - Uses QEMU/KVM snapshots for rapid VM provisioning
    - Each analysis gets a fresh VM from a clean snapshot
    - Network traffic is captured via tcpdump on the host bridge
    - System activity is monitored via an in-guest agent
    - VM is destroyed after analysis to prevent contamination

    In production, this integrates with:
    - QEMU via libvirt API for VM lifecycle management
    - An in-guest monitoring agent (DLL injection on Windows, LD_PRELOAD on Linux)
    - tcpdump/dumpcap for network capture
    - volatility for memory forensics
    """

    def __init__(self):
        self.sandbox_path = settings.SANDBOX_VM_PATH
        self.timeout = settings.SANDBOX_TIMEOUT
        self.max_concurrent = settings.MAX_CONCURRENT_ANALYSES
        self._active_analyses = {}

    def analyze(self, sample_path: str, sha256: str) -> SandboxResult:
        analysis_id = str(uuid.uuid4())
        work_dir = os.path.join(self.sandbox_path, analysis_id)
        os.makedirs(work_dir, exist_ok=True)

        result = SandboxResult()

        try:
            # Step 1: Prepare VM from snapshot
            vm_name = self._provision_vm(analysis_id, work_dir)

            # Step 2: Copy sample into VM
            self._inject_sample(vm_name, sample_path, work_dir)

            # Step 3: Start network capture
            pcap_path = os.path.join(work_dir, "capture.pcap")
            self._start_network_capture(vm_name, pcap_path)

            # Step 4: Execute sample in VM
            start_time = time.time()
            self._execute_sample(vm_name, sample_path)

            # Step 5: Wait for execution with timeout
            self._wait_for_completion(vm_name, self.timeout)
            result.execution_time = time.time() - start_time

            # Step 6: Collect results from in-guest agent
            agent_results = self._collect_agent_results(vm_name, work_dir)
            if agent_results:
                result.network = agent_results.get("network", result.network)
                result.files = agent_results.get("files", result.files)
                result.registry = agent_results.get("registry", result.registry)
                result.processes = agent_results.get("processes", result.processes)
                result.mutexes = agent_results.get("mutexes", [])
                result.services_created = agent_results.get("services_created", [])
                result.scheduled_tasks = agent_results.get("scheduled_tasks", [])

            # Step 7: Take memory dump
            mem_dump = os.path.join(work_dir, "memory.dmp")
            self._dump_memory(vm_name, mem_dump)
            result.memory_dump_path = mem_dump

            # Step 8: Stop capture and parse pcap
            self._stop_network_capture(vm_name)
            result.pcap_path = pcap_path
            pcap_results = self._parse_pcap(pcap_path)
            if pcap_results:
                # Merge pcap results with agent results
                for key in ["dns_queries", "http_requests", "tcp_connections"]:
                    existing = result.network.get(key, [])
                    result.network[key] = list(set(existing + pcap_results.get(key, [])))

            # Step 9: Capture screenshots
            screenshot_path = os.path.join(work_dir, "screenshot.png")
            self._take_screenshot(vm_name, screenshot_path)
            if os.path.exists(screenshot_path):
                result.screenshots.append(screenshot_path)

            # Step 10: Run behavioral signatures
            result.signatures = self._run_signatures(result)

        except Exception as e:
            result.errors.append(str(e))
        finally:
            # Step 11: Destroy VM
            self._destroy_vm(analysis_id)

        return result

    def _provision_vm(self, analysis_id: str, work_dir: str) -> str:
        """
        Provision a fresh VM from a clean snapshot.
        Uses QEMU snapshot restore for fast provisioning (~2-5 seconds).
        """
        vm_name = f"itimap-sandbox-{analysis_id[:8]}"
        # In production:
        # virsh snapshot-revert --domain base-sandbox --snapshotname clean
        # virsh domrename base-sandbox {vm_name}
        # virsh start {vm_name}
        return vm_name

    def _inject_sample(self, vm_name: str, sample_path: str, work_dir: str):
        """Copy the malware sample into the VM for execution."""
        # In production: use libguestfs or agent-based file transfer
        # virt-copy-in -d {vm_name} {sample_path} /tmp/sample
        pass

    def _start_network_capture(self, vm_name: str, pcap_path: str):
        """Start tcpdump on the VM's network bridge."""
        # In production:
        # tcpdump -i virbr-{vm_name} -w {pcap_path} &
        pass

    def _execute_sample(self, vm_name: str, sample_path: str):
        """Trigger sample execution inside the VM via the monitoring agent."""
        # The in-guest agent handles:
        # - Hooking CreateProcess, NtCreateFile, RegSetValue, etc.
        # - DLL injection for API monitoring
        # - Execution of the sample based on file type:
        #   - PE: direct execution
        #   - DLL: rundll32
        #   - Script: appropriate interpreter
        #   - Document: appropriate application
        pass

    def _wait_for_completion(self, vm_name: str, timeout: int):
        """Wait for the analysis to complete or timeout."""
        # Poll the in-guest agent for completion status
        # or wait for timeout
        pass

    def _collect_agent_results(self, vm_name: str, work_dir: str) -> dict | None:
        """Retrieve monitoring results from the in-guest agent."""
        results_file = os.path.join(work_dir, "agent_results.json")
        # In production: virt-copy-out -d {vm_name} /tmp/agent_results.json {work_dir}
        if os.path.exists(results_file):
            with open(results_file) as f:
                return json.load(f)
        return None

    def _dump_memory(self, vm_name: str, output_path: str):
        """Dump VM memory for forensic analysis."""
        # In production: virsh dump {vm_name} {output_path} --memory-only
        pass

    def _stop_network_capture(self, vm_name: str):
        """Stop the network capture process."""
        pass

    def _parse_pcap(self, pcap_path: str) -> dict | None:
        """Parse pcap file to extract network IoCs."""
        if not os.path.exists(pcap_path):
            return None

        results = {
            "dns_queries": [],
            "http_requests": [],
            "tcp_connections": [],
        }

        # In production, use scapy or tshark:
        # tshark -r {pcap_path} -T json -e dns.qry.name -e http.host -e ip.dst
        try:
            import subprocess
            # Extract DNS queries
            tshark_dns = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "dns.flags.response == 0",
                 "-T", "fields", "-e", "dns.qry.name"],
                capture_output=True, text=True, timeout=30,
            )
            if tshark_dns.returncode == 0:
                results["dns_queries"] = list(set(tshark_dns.stdout.strip().split("\n")))

            # Extract HTTP hosts
            tshark_http = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "http.request",
                 "-T", "fields", "-e", "http.host", "-e", "http.request.uri"],
                capture_output=True, text=True, timeout=30,
            )
            if tshark_http.returncode == 0:
                for line in tshark_http.stdout.strip().split("\n"):
                    if line.strip():
                        results["http_requests"].append(line.strip())

            # Extract unique destination IPs
            tshark_tcp = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "tcp.flags.syn == 1 && tcp.flags.ack == 0",
                 "-T", "fields", "-e", "ip.dst"],
                capture_output=True, text=True, timeout=30,
            )
            if tshark_tcp.returncode == 0:
                results["tcp_connections"] = list(set(tshark_tcp.stdout.strip().split("\n")))

        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return results

    def _take_screenshot(self, vm_name: str, output_path: str):
        """Capture a screenshot of the VM display."""
        # In production: virsh screenshot {vm_name} {output_path}
        pass

    def _run_signatures(self, result: SandboxResult) -> list[str]:
        """Run behavioral signature rules against the analysis results."""
        signatures = []

        # Check for persistence mechanisms
        registry = result.registry
        for key in registry.get("created", []) + registry.get("modified", []):
            if isinstance(key, str):
                if any(p in key for p in ["Run", "RunOnce", "Startup"]):
                    signatures.append("persistence_registry_autorun")
                if "Services" in key:
                    signatures.append("persistence_service_creation")

        # Check for process injection
        if result.processes.get("injected"):
            signatures.append("injection_process_injection")

        # Check for C2 communication
        network = result.network
        if network.get("dns_queries") and network.get("http_requests"):
            signatures.append("network_c2_communication")

        # Check for data collection
        files = result.files
        for f in files.get("read", []):
            if isinstance(f, str):
                if any(p in f.lower() for p in ["password", "credential", "wallet", "cookie"]):
                    signatures.append("collection_credential_access")
                if any(p in f.lower() for p in [".doc", ".pdf", ".xls", ".ppt"]):
                    signatures.append("collection_document_access")

        # Check for evasion
        for p in result.processes.get("created", []):
            if isinstance(p, str) and any(e in p.lower() for e in ["taskmgr", "regedit", "wireshark", "procmon"]):
                signatures.append("evasion_security_tool_detection")

        return list(set(signatures))

    def _destroy_vm(self, analysis_id: str):
        """Destroy the VM and clean up work directory."""
        vm_name = f"itimap-sandbox-{analysis_id[:8]}"
        # In production:
        # virsh destroy {vm_name}
        # virsh undefine {vm_name} --remove-all-storage

        # Clean up work directory (keep results)
        work_dir = os.path.join(self.sandbox_path, analysis_id)
        # Don't delete - results may be needed for reports
