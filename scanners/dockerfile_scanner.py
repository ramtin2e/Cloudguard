"""Dockerfile Security Scanner"""

import re
from pathlib import Path
from typing import List, Dict, Any
from dataclasses import dataclass
from .terraform_scanner import Finding

class DockerfileScanner:
    """Scans Dockerfiles for security misconfigurations"""
    
    def __init__(self):
        self.findings: List[Finding] = []
        
    def scan_file(self, file_path: Path) -> List[Finding]:
        self.findings = []
        
        try:
            with open(file_path, 'r') as f:
                lines = f.readlines()
        except Exception as e:
            print(f"Error reading {file_path}: {e}")
            return []
            
        has_user = False
        
        for i, line in enumerate(lines):
            line_num = i + 1
            line_strip = line.strip()
            
            if not line_strip or line_strip.startswith('#'):
                continue
                
            # Check for latest tag
            if line_strip.startswith('FROM'):
                if ':latest' in line_strip or ':' not in line_strip.split()[1]:
                    self.findings.append(Finding(
                        severity='High',
                        resource_type='Dockerfile',
                        resource_name='Base Image',
                        issue='Using :latest tag or no tag in base image',
                        remediation='Pin base image to a specific version',
                        compliance=['CIS Docker 4.2'],
                        file_path=str(file_path),
                        line_number=line_num
                    ))
            
            # Check for USER directive
            if line_strip.startswith('USER'):
                has_user = True
                if line_strip.split()[1] == 'root' or line_strip.split()[1] == '0':
                    self.findings.append(Finding(
                        severity='Critical',
                        resource_type='Dockerfile',
                        resource_name='User',
                        issue='Running container as root explicitly',
                        remediation='Use a non-root user',
                        compliance=['CIS Docker 4.1'],
                        file_path=str(file_path),
                        line_number=line_num
                    ))
            
            # Check exposed sensitive ports
            if line_strip.startswith('EXPOSE'):
                ports = line_strip.split()[1:]
                for p in ports:
                    if p in ['22', '3306', '5432']:
                        self.findings.append(Finding(
                            severity='High',
                            resource_type='Dockerfile',
                            resource_name='Ports',
                            issue=f'Exposing sensitive port: {p}',
                            remediation='Avoid exposing database or SSH ports directly',
                            compliance=['CIS Docker 4.5'],
                            file_path=str(file_path),
                            line_number=line_num
                        ))
                        
            # Check hardcoded secrets
            if line_strip.startswith('ENV'):
                if 'password' in line_strip.lower() or 'secret' in line_strip.lower() or 'key' in line_strip.lower():
                    self.findings.append(Finding(
                        severity='Critical',
                        resource_type='Dockerfile',
                        resource_name='Environment Variable',
                        issue='Potential hardcoded secret in ENV directive',
                        remediation='Use Docker secrets or environment variable passing at runtime',
                        compliance=['CIS Docker 4.1'],
                        file_path=str(file_path),
                        line_number=line_num
                    ))
                    
        if not has_user:
            self.findings.append(Finding(
                severity='Critical',
                resource_type='Dockerfile',
                resource_name='User',
                issue='No USER directive found, container will run as root',
                remediation='Create and use a non-root user via the USER directive',
                compliance=['CIS Docker 4.1'],
                file_path=str(file_path),
                line_number=0
            ))
            
        return self.findings

    def scan_directory(self, directory: Path) -> List[Finding]:
        all_findings = []
        # Support Dockerfile, Dockerfile.insecure, etc.
        for file in directory.glob('**/*Dockerfile*'):
            findings = self.scan_file(file)
            all_findings.extend(findings)
        return all_findings
    
    def get_summary(self) -> Dict[str, int]:
        summary = {
            'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Total': len(self.findings)
        }
        for finding in self.findings:
            summary[finding.severity] += 1
        return summary
