"""AWS Live Environment Scanner"""

import boto3
from typing import List, Dict, Any
from dataclasses import dataclass
from botocore.exceptions import ClientError

@dataclass
class AWSFinding:
    """AWS security finding"""
    severity: str
    service: str
    resource_id: str
    resource_type: str
    issue: str
    remediation: str
    compliance: List[str]
    region: str

class AWSScanner:
    """Scans live AWS account for security issues"""
    
    def __init__(self, profile_name: str = None, region: str = 'us-east-1', mock: bool = False):
        """Initialize AWS scanner with optional profile"""
        self.mock = mock
        self.region = region
        self.findings: List[AWSFinding] = []
        self.session = None
        
        if not self.mock:
            if profile_name:
                self.session = boto3.Session(profile_name=profile_name, region_name=region)
            else:
                self.session = boto3.Session(region_name=region)
        
        self.region = region
        self.findings: List[AWSFinding] = []
    
    def scan_all(self) -> List[AWSFinding]:
        """Run all security checks"""
        if self.mock:
            print(f"🔍 Running AWS Scanner in MOCK mode...")
            self._generate_mock_findings()
            return self.findings
            
        print(f"🔍 Scanning AWS account in {self.region}...")
        
        self.scan_s3_buckets()
        self.scan_security_groups()
        self.scan_iam()
        self.scan_ec2_instances()
        
        return self.findings
        
    def _generate_mock_findings(self):
        """Generate fake findings for demo mode"""
        self.findings.extend([
            AWSFinding(
                severity='Critical', service='S3', resource_id='prod-customer-data-backup', resource_type='Bucket',
                issue='S3 bucket has no public access block configuration',
                remediation='Configure public access block settings', compliance=['CIS AWS 2.1.1'], region=self.region
            ),
            AWSFinding(
                severity='High', service='S3', resource_id='prod-customer-data-backup', resource_type='Bucket',
                issue='S3 bucket does not have default encryption enabled',
                remediation='Enable default encryption (AES-256 or KMS)', compliance=['CIS AWS 2.1.1', 'NIST SC-28'], region=self.region
            ),
            AWSFinding(
                severity='Critical', service='EC2', resource_id='sg-0abcd1234efgh5678', resource_type='SecurityGroup',
                issue='Security group web-tier-sg allows SSH from 0.0.0.0/0',
                remediation='Restrict SSH to specific IP ranges', compliance=['CIS AWS 5.2'], region=self.region
            ),
            AWSFinding(
                severity='High', service='IAM', resource_id='admin-user-john', resource_type='User',
                issue='IAM user admin-user-john does not have MFA enabled',
                remediation='Enable MFA for all IAM users', compliance=['CIS AWS 1.2'], region='global'
            ),
            AWSFinding(
                severity='Medium', service='EC2', resource_id='i-0123456789abcdef0', resource_type='Instance',
                issue='EC2 instance does not enforce IMDSv2',
                remediation='Enable IMDSv2 (HttpTokens=required)', compliance=['CIS AWS 5.6'], region=self.region
            )
        ])
    
    def scan_s3_buckets(self):
        """Check S3 bucket security"""
        print("  📦 Scanning S3 buckets...")
        s3 = self.session.client('s3')
        
        try:
            buckets = s3.list_buckets()['Buckets']
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                
                # Check public access block
                try:
                    public_access = s3.get_public_access_block(Bucket=bucket_name)
                    config = public_access['PublicAccessBlockConfiguration']
                    
                    if not all([
                        config.get('BlockPublicAcls'),
                        config.get('BlockPublicPolicy'),
                        config.get('IgnorePublicAcls'),
                        config.get('RestrictPublicBuckets')
                    ]):
                        self.findings.append(AWSFinding(
                            severity='Critical',
                            service='S3',
                            resource_id=bucket_name,
                            resource_type='Bucket',
                            issue='S3 bucket does not have all public access blocks enabled',
                            remediation='Enable all public access block settings',
                            compliance=['CIS AWS 2.1.1'],
                            region=self.region
                        ))
                except ClientError:
                    # No public access block configured
                    self.findings.append(AWSFinding(
                        severity='Critical',
                        service='S3',
                        resource_id=bucket_name,
                        resource_type='Bucket',
                        issue='S3 bucket has no public access block configuration',
                        remediation='Configure public access block settings',
                        compliance=['CIS AWS 2.1.1'],
                        region=self.region
                    ))
                
                # Check encryption
                try:
                    encryption = s3.get_bucket_encryption(Bucket=bucket_name)
                except ClientError:
                    self.findings.append(AWSFinding(
                        severity='High',
                        service='S3',
                        resource_id=bucket_name,
                        resource_type='Bucket',
                        issue='S3 bucket does not have default encryption enabled',
                        remediation='Enable default encryption (AES-256 or KMS)',
                        compliance=['CIS AWS 2.1.1', 'NIST SC-28'],
                        region=self.region
                    ))
        
        except ClientError as e:
            print(f"  ❌ Error scanning S3: {e}")
    
    def scan_security_groups(self):
        """Check Security Group rules"""
        print("  🛡️  Scanning Security Groups...")
        ec2 = self.session.client('ec2')
        
        try:
            sgs = ec2.describe_security_groups()['SecurityGroups']
            
            for sg in sgs:
                sg_id = sg['GroupId']
                sg_name = sg['GroupName']
                
                # Check ingress rules
                for rule in sg.get('IpPermissions', []):
                    # Check for 0.0.0.0/0
                    for ip_range in rule.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            from_port = rule.get('FromPort', 0)
                            to_port = rule.get('ToPort', 65535)
                            
                            # SSH check
                            if from_port <= 22 <= to_port:
                                self.findings.append(AWSFinding(
                                    severity='Critical',
                                    service='EC2',
                                    resource_id=sg_id,
                                    resource_type='SecurityGroup',
                                    issue=f'Security group {sg_name} allows SSH from 0.0.0.0/0',
                                    remediation='Restrict SSH to specific IP ranges',
                                    compliance=['CIS AWS 5.2'],
                                    region=self.region
                                ))
                            
                            # RDP check
                            if from_port <= 3389 <= to_port:
                                self.findings.append(AWSFinding(
                                    severity='Critical',
                                    service='EC2',
                                    resource_id=sg_id,
                                    resource_type='SecurityGroup',
                                    issue=f'Security group {sg_name} allows RDP from 0.0.0.0/0',
                                    remediation='Restrict RDP to specific IP ranges',
                                    compliance=['CIS AWS 5.2'],
                                    region=self.region
                                ))
        
        except ClientError as e:
            print(f"  ❌ Error scanning Security Groups: {e}")
    
    def scan_iam(self):
        """Check IAM security"""
        print("  👤 Scanning IAM...")
        iam = self.session.client('iam')
        
        try:
            # Check for root account access keys
            summary = iam.get_account_summary()['SummaryMap']
            
            if summary.get('AccountAccessKeysPresent', 0) > 0:
                self.findings.append(AWSFinding(
                    severity='Critical',
                    service='IAM',
                    resource_id='root',
                    resource_type='Account',
                    issue='Root account has active access keys',
                    remediation='Delete root account access keys and use IAM users',
                    compliance=['CIS AWS 1.4'],
                    region='global'
                ))
            
            # Check for users without MFA
            users = iam.list_users()['Users']
            
            for user in users:
                username = user['UserName']
                mfa_devices = iam.list_mfa_devices(UserName=username)['MFADevices']
                
                if not mfa_devices:
                    self.findings.append(AWSFinding(
                        severity='High',
                        service='IAM',
                        resource_id=username,
                        resource_type='User',
                        issue=f'IAM user {username} does not have MFA enabled',
                        remediation='Enable MFA for all IAM users',
                        compliance=['CIS AWS 1.2'],
                        region='global'
                    ))
        
        except ClientError as e:
            print(f"  ❌ Error scanning IAM: {e}")
    
    def scan_ec2_instances(self):
        """Check EC2 instance security"""
        print("  💻 Scanning EC2 instances...")
        ec2 = self.session.client('ec2')
        
        try:
            reservations = ec2.describe_instances()['Reservations']
            
            for reservation in reservations:
                for instance in reservation['Instances']:
                    instance_id = instance['InstanceId']
                    
                    # Check for IMDSv2
                    metadata_options = instance.get('MetadataOptions', {})
                    if metadata_options.get('HttpTokens') != 'required':
                        self.findings.append(AWSFinding(
                            severity='Medium',
                            service='EC2',
                            resource_id=instance_id,
                            resource_type='Instance',
                            issue='EC2 instance does not enforce IMDSv2',
                            remediation='Enable IMDSv2 (HttpTokens=required)',
                            compliance=['CIS AWS 5.6'],
                            region=self.region
                        ))
        
        except ClientError as e:
            print(f"  ❌ Error scanning EC2: {e}")
    
    def get_summary(self) -> Dict[str, int]:
        """Get findings summary"""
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
