"""Terraform Infrastructure-as-Code Security Scanner"""

import hcl2
import json
from pathlib import Path
from typing import List, Dict, Any
from dataclasses import dataclass

@dataclass
class Finding:
    """Security finding from scan"""
    severity: str  # Critical, High, Medium, Low
    resource_type: str
    resource_name: str
    issue: str
    remediation: str
    compliance: List[str]  # CIS, NIST, etc.
    file_path: str
    line_number: int = 0

class TerraformScanner:
    """Scans Terraform files for security misconfigurations"""
    
    def __init__(self):
        self.findings: List[Finding] = []
        
    def scan_file(self, tf_file: Path) -> List[Finding]:
        """Scan a single Terraform file"""
        self.findings = []
        
        try:
            with open(tf_file, 'r') as f:
                tf_content = f.read()
                tf_dict = hcl2.loads(tf_content)
        except Exception as e:
            print(f"Error parsing {tf_file}: {e}")
            return []
        
        # Scan different resource types
        if 'resource' in tf_dict:
            for resource_block in tf_dict['resource']:
                for resource_type, resources in resource_block.items():
                    for resource_name, config in resources.items():
                        self._scan_resource(resource_type, resource_name, config, tf_file)
        
        return self.findings
    
    def scan_directory(self, directory: Path) -> List[Finding]:
        """Scan all .tf files in a directory"""
        all_findings = []
        
        for tf_file in directory.glob('**/*.tf'):
            findings = self.scan_file(tf_file)
            all_findings.extend(findings)
        
        return all_findings
    
    def _scan_resource(self, resource_type: str, resource_name: str, config: Dict, file_path: Path):
        """Scan individual resource for issues"""
        
        # S3 Bucket checks
        if resource_type == 'aws_s3_bucket':
            self._check_s3_bucket(resource_name, config, file_path)
        
        # Security Group checks
        elif resource_type == 'aws_security_group':
            self._check_security_group(resource_name, config, file_path)
        
        # RDS checks
        elif resource_type == 'aws_db_instance':
            self._check_rds_instance(resource_name, config, file_path)
        
        # IAM checks
        elif resource_type == 'aws_iam_user_policy_attachment':
            self._check_iam_policy(resource_name, config, file_path)

        # EBS checks
        elif resource_type == 'aws_ebs_volume':
            self._check_ebs_volume(resource_name, config, file_path)

        # CloudTrail checks
        elif resource_type == 'aws_cloudtrail':
            self._check_cloudtrail(resource_name, config, file_path)
    
    def _check_s3_bucket(self, name: str, config: Dict, file_path: Path):
        """Check S3 bucket configuration"""
        
        # Check for public ACL
        if config.get('acl') in ['public-read', 'public-read-write']:
            self.findings.append(Finding(
                severity='Critical',
                resource_type='aws_s3_bucket',
                resource_name=name,
                issue='S3 bucket has public ACL allowing public access',
                remediation='Remove public ACL and use aws_s3_bucket_public_access_block',
                compliance=['CIS AWS 2.1.1', 'NIST SC-28', 'PCI-DSS 3.4'],
                file_path=str(file_path)
            ))
    
    def _check_security_group(self, name: str, config: Dict, file_path: Path):
        """Check Security Group rules"""
        
        # Check ingress rules
        for ingress in config.get('ingress', []):
            cidr_blocks = ingress.get('cidr_blocks', [])
            from_port = ingress.get('from_port')
            
            # Check for SSH from anywhere
            if '0.0.0.0/0' in cidr_blocks and from_port == 22:
                self.findings.append(Finding(
                    severity='Critical',
                    resource_type='aws_security_group',
                    resource_name=name,
                    issue='Security group allows SSH (port 22) from 0.0.0.0/0',
                    remediation='Restrict SSH access to specific IP ranges',
                    compliance=['CIS AWS 5.2', 'NIST AC-3'],
                    file_path=str(file_path)
                ))
            
            # Check for RDP from anywhere
            if '0.0.0.0/0' in cidr_blocks and from_port == 3389:
                self.findings.append(Finding(
                    severity='Critical',
                    resource_type='aws_security_group',
                    resource_name=name,
                    issue='Security group allows RDP (port 3389) from 0.0.0.0/0',
                    remediation='Restrict RDP access to specific IP ranges',
                    compliance=['CIS AWS 5.2', 'NIST AC-3'],
                    file_path=str(file_path)
                ))
    
    def _check_rds_instance(self, name: str, config: Dict, file_path: Path):
        """Check RDS database configuration"""
        
        # Check encryption
        if not config.get('storage_encrypted', False):
            self.findings.append(Finding(
                severity='High',
                resource_type='aws_db_instance',
                resource_name=name,
                issue='RDS database does not have encryption enabled',
                remediation='Set storage_encrypted = true',
                compliance=['CIS AWS 2.3.1', 'NIST SC-28', 'PCI-DSS 3.4'],
                file_path=str(file_path)
            ))
        
        # Check public accessibility
        if config.get('publicly_accessible', False):
            self.findings.append(Finding(
                severity='Critical',
                resource_type='aws_db_instance',
                resource_name=name,
                issue='RDS database is publicly accessible',
                remediation='Set publicly_accessible = false',
                compliance=['CIS AWS 2.3.3', 'NIST AC-3'],
                file_path=str(file_path)
            ))
        
        # Check for hardcoded passwords
        if 'password' in config:
            self.findings.append(Finding(
                severity='Critical',
                resource_type='aws_db_instance',
                resource_name=name,
                issue='Database password is hardcoded in Terraform',
                remediation='Use AWS Secrets Manager or environment variables',
                compliance=['CIS AWS 1.20', 'NIST IA-5'],
                file_path=str(file_path)
            ))
    
    def _check_iam_policy(self, name: str, config: Dict, file_path: Path):
        """Check IAM policy attachments"""
        
        policy_arn = config.get('policy_arn', '')
        
        # Check for overly permissive policies
        if 'AdministratorAccess' in policy_arn or 'PowerUserAccess' in policy_arn:
            self.findings.append(Finding(
                severity='High',
                resource_type='aws_iam_user_policy_attachment',
                resource_name=name,
                issue=f'User has overly permissive policy: {policy_arn}',
                remediation='Apply principle of least privilege - use specific permissions',
                compliance=['CIS AWS 1.16', 'NIST AC-6'],
                file_path=str(file_path)
            ))
            
    def _check_ebs_volume(self, name: str, config: Dict, file_path: Path):
        """Check EBS volume configuration"""
        if not config.get('encrypted', False):
            self.findings.append(Finding(
                severity='High',
                resource_type='aws_ebs_volume',
                resource_name=name,
                issue='EBS volume is not encrypted',
                remediation='Set encrypted = true',
                compliance=['CIS AWS 2.2.1', 'NIST SC-28'],
                file_path=str(file_path)
            ))
            
    def _check_cloudtrail(self, name: str, config: Dict, file_path: Path):
        """Check CloudTrail configuration"""
        if not config.get('enable_log_file_validation', False):
            self.findings.append(Finding(
                severity='Medium',
                resource_type='aws_cloudtrail',
                resource_name=name,
                issue='CloudTrail log file validation is disabled',
                remediation='Set enable_log_file_validation = true',
                compliance=['CIS AWS 3.2'],
                file_path=str(file_path)
            ))
        
        if not config.get('kms_key_id'):
            self.findings.append(Finding(
                severity='High',
                resource_type='aws_cloudtrail',
                resource_name=name,
                issue='CloudTrail is not encrypted with a KMS key',
                remediation='Provide a kms_key_id for encryption',
                compliance=['CIS AWS 3.4'],
                file_path=str(file_path)
            ))
    
    def get_summary(self) -> Dict[str, int]:
        """Get summary of findings by severity"""
        summary = {
            'Critical': 0,
            'High': 0,
            'Medium': 0,
            'Low': 0,
            'Total': len(self.findings)
        }
        
        for finding in self.findings:
            summary[finding.severity] += 1
        
        return summary
