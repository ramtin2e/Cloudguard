"""Kubernetes Security Scanner"""

import yaml
from pathlib import Path
from typing import List, Dict, Any
from .terraform_scanner import Finding

class K8sScanner:
    """Scans Kubernetes manifests for security misconfigurations"""
    
    def __init__(self):
        self.findings: List[Finding] = []
        
    def scan_file(self, file_path: Path) -> List[Finding]:
        self.findings = []
        
        try:
            with open(file_path, 'r') as f:
                docs = yaml.safe_load_all(f)
                for doc in docs:
                    if doc:
                        self._scan_document(doc, file_path)
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
            return []
            
        return self.findings

    def scan_directory(self, directory: Path) -> List[Finding]:
        all_findings = []
        for ext in ['**/*.yaml', '**/*.yml']:
            for file in directory.glob(ext):
                findings = self.scan_file(file)
                all_findings.extend(findings)
        return all_findings
        
    def _scan_document(self, doc: Dict, file_path: Path):
        kind = doc.get('kind', '')
        metadata = doc.get('metadata', {})
        name = metadata.get('name', 'unknown')
        
        # We generally check Pods, Deployments, DaemonSets, StatefulSets
        spec = doc.get('spec', {})
        
        if kind in ['Deployment', 'DaemonSet', 'StatefulSet', 'Job']:
            # The pod spec is usually nested under template -> spec
            pod_spec = spec.get('template', {}).get('spec', {})
            self._scan_pod_spec(pod_spec, kind, name, file_path)
        elif kind == 'Pod':
            self._scan_pod_spec(spec, kind, name, file_path)
            
    def _scan_pod_spec(self, pod_spec: Dict, kind: str, name: str, file_path: Path):
        containers = pod_spec.get('containers', [])
        
        for container in containers:
            container_name = container.get('name', 'unknown')
            image = container.get('image', '')
            
            # Check latest tag
            if ':latest' in image or ':' not in image:
                self.findings.append(Finding(
                    severity='High',
                    resource_type=f'K8s {kind}',
                    resource_name=f'{name}/{container_name}',
                    issue=f'Container uses latest or no image tag: {image}',
                    remediation='Pin image to a specific version',
                    compliance=['CIS K8s 5.1.1'],
                    file_path=str(file_path)
                ))
                
            # Check privileged
            sec_ctx = container.get('securityContext', {})
            if sec_ctx.get('privileged') == True:
                self.findings.append(Finding(
                    severity='Critical',
                    resource_type=f'K8s {kind}',
                    resource_name=f'{name}/{container_name}',
                    issue='Container runs in privileged mode',
                    remediation='Set securityContext.privileged to false',
                    compliance=['CIS K8s 5.2.1'],
                    file_path=str(file_path)
                ))
                
            # Check allowPrivilegeEscalation
            if sec_ctx.get('allowPrivilegeEscalation') == True:
                self.findings.append(Finding(
                    severity='High',
                    resource_type=f'K8s {kind}',
                    resource_name=f'{name}/{container_name}',
                    issue='Container allows privilege escalation',
                    remediation='Set securityContext.allowPrivilegeEscalation to false',
                    compliance=['CIS K8s 5.2.5'],
                    file_path=str(file_path)
                ))
                
            # Check hardcoded secrets in env
            for env in container.get('env', []):
                env_name = env.get('name', '').lower()
                env_val = env.get('value', '')
                if ('password' in env_name or 'secret' in env_name) and env_val:
                    self.findings.append(Finding(
                        severity='Critical',
                        resource_type=f'K8s {kind}',
                        resource_name=f'{name}/{container_name}',
                        issue=f'Hardcoded secret in environment variable: {env_name}',
                        remediation='Use Kubernetes Secrets instead of plain env vars',
                        compliance=['CIS K8s 5.4.1'],
                        file_path=str(file_path)
                    ))
                    
    def get_summary(self) -> Dict[str, int]:
        summary = {
            'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Total': len(self.findings)
        }
        for finding in self.findings:
            summary[finding.severity] += 1
        return summary
