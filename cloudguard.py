#!/usr/bin/env python3
"""
CloudGuard - Cloud Security Posture Management Tool
Scans IaC and live cloud environments for security misconfigurations
"""

import click
from pathlib import Path
from rich.console import Console
from rich.table import Table
from scanners import TerraformScanner, AWSScanner, DockerfileScanner, K8sScanner
from reporting.report_generator import ReportGenerator

console = Console()

@click.group()
def cli():
    """CloudGuard - Cloud Security Scanner"""
    pass

def print_findings(findings, summary, target, output_file=None):
    if findings:
        table = Table(title=f"Security Findings - {target}")
        table.add_column("Severity", style="bold")
        table.add_column("Resource")
        table.add_column("Issue")
        
        for finding in findings:
            severity = getattr(finding, 'severity', 'Unknown')
            severity_color = {
                'Critical': 'red',
                'High': 'orange1',
                'Medium': 'yellow',
                'Low': 'blue'
            }.get(severity, 'white')
            
            # handle both finding structures
            res_type = getattr(finding, 'resource_type', getattr(finding, 'service', ''))
            res_name = getattr(finding, 'resource_name', getattr(finding, 'resource_id', ''))
            
            table.add_row(
                f"[{severity_color}]{severity}[/{severity_color}]",
                f"{res_type}.{res_name}",
                getattr(finding, 'issue', '')[:80]
            )
        
        console.print(table)
        
        # Summary
        console.print(f"\n[bold]Summary:[/bold]")
        console.print(f"  🔴 Critical: {summary.get('Critical', 0)}")
        console.print(f"  🟠 High: {summary.get('High', 0)}")
        console.print(f"  🟡 Medium: {summary.get('Medium', 0)}")
        console.print(f"  🔵 Low: {summary.get('Low', 0)}")
        console.print(f"  📊 Total: {summary.get('Total', 0)}\n")
        
        if output_file:
            reporter = ReportGenerator()
            reporter.generate_html(findings, summary, target, output_file)
            console.print(f"[bold green]✅ Report saved to {output_file}[/bold green]\n")
    else:
        console.print("[green]✅ No security issues found![/green]\n")

@cli.command()
@click.option('--path', required=True, help='Path to Terraform files')
@click.option('--output', default='output/terraform_report.html', help='Output HTML file')
def scan_terraform(path, output):
    """Scan Terraform files for security issues"""
    console.print(f"\n[bold cyan]🔍 CloudGuard Terraform Scanner[/bold cyan]\n")
    console.print(f"Scanning: {path}\n")
    
    scanner = TerraformScanner()
    tf_path = Path(path)
    
    if tf_path.is_file():
        findings = scanner.scan_file(tf_path)
    else:
        findings = scanner.scan_directory(tf_path)
        
    print_findings(findings, scanner.get_summary(), f"Terraform ({path})", output)

@cli.command()
@click.option('--profile', help='AWS profile name')
@click.option('--region', default='us-east-1', help='AWS region')
@click.option('--output', default='output/aws_report.html', help='Output HTML file')
@click.option('--mock', is_flag=True, help='Run in mock mode with fake data')
def scan_aws(profile, region, output, mock):
    """Scan live AWS account"""
    console.print(f"\n[bold cyan]☁️  CloudGuard AWS Scanner[/bold cyan]\n")
    
    scanner = AWSScanner(profile_name=profile, region=region, mock=mock)
    findings = scanner.scan_all()
    
    print_findings(findings, scanner.get_summary(), f"AWS Account ({region})", output)

@cli.command()
@click.option('--path', required=True, help='Path to Dockerfiles')
@click.option('--output', default='output/docker_report.html', help='Output HTML file')
def scan_docker(path, output):
    """Scan Dockerfiles for security issues"""
    console.print(f"\n[bold cyan]🐳 CloudGuard Dockerfile Scanner[/bold cyan]\n")
    console.print(f"Scanning: {path}\n")
    
    scanner = DockerfileScanner()
    tf_path = Path(path)
    
    if tf_path.is_file():
        findings = scanner.scan_file(tf_path)
    else:
        findings = scanner.scan_directory(tf_path)
        
    print_findings(findings, scanner.get_summary(), f"Dockerfiles ({path})", output)

@cli.command()
@click.option('--path', required=True, help='Path to Kubernetes manifests')
@click.option('--output', default='output/k8s_report.html', help='Output HTML file')
def scan_k8s(path, output):
    """Scan Kubernetes manifests for security issues"""
    console.print(f"\n[bold cyan]☸️  CloudGuard Kubernetes Scanner[/bold cyan]\n")
    console.print(f"Scanning: {path}\n")
    
    scanner = K8sScanner()
    tf_path = Path(path)
    
    if tf_path.is_file():
        findings = scanner.scan_file(tf_path)
    else:
        findings = scanner.scan_directory(tf_path)
        
    print_findings(findings, scanner.get_summary(), f"Kubernetes ({path})", output)

@cli.command()
@click.option('--tf-path', default='data/sample_configs', help='Path to Terraform files')
@click.option('--docker-path', default='data/sample_configs', help='Path to Dockerfiles')
@click.option('--k8s-path', default='data/sample_configs', help='Path to Kubernetes manifests')
@click.option('--profile', help='AWS profile name')
@click.option('--region', default='us-east-1', help='AWS region')
@click.option('--output', default='output/master_report.html', help='Output HTML file')
@click.option('--mock', is_flag=True, help='Run AWS in mock mode')
def scan_all(tf_path, docker_path, k8s_path, profile, region, output, mock):
    """Run all scanners and generate a master report"""
    console.print(f"\n[bold magenta]🚀 CloudGuard Master Scanner[/bold magenta]\n")
    
    all_findings = []
    master_summary = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Total': 0}
    
    # 1. AWS Scanner
    aws_scanner = AWSScanner(profile_name=profile, region=region, mock=mock)
    aws_findings = aws_scanner.scan_all()
    all_findings.extend(aws_findings)
    for k, v in aws_scanner.get_summary().items():
        master_summary[k] += v
        
    # 2. Terraform Scanner
    tf_scanner = TerraformScanner()
    tf_p = Path(tf_path)
    if tf_p.is_file():
        tf_findings = tf_scanner.scan_file(tf_p)
    else:
        tf_findings = tf_scanner.scan_directory(tf_p)
    all_findings.extend(tf_findings)
    for k, v in tf_scanner.get_summary().items():
        master_summary[k] += v
        
    # 3. Docker Scanner
    docker_scanner = DockerfileScanner()
    dkr_p = Path(docker_path)
    if dkr_p.is_file():
        dkr_findings = docker_scanner.scan_file(dkr_p)
    else:
        dkr_findings = docker_scanner.scan_directory(dkr_p)
    all_findings.extend(dkr_findings)
    for k, v in docker_scanner.get_summary().items():
        master_summary[k] += v
        
    # 4. K8s Scanner
    k8s_scanner = K8sScanner()
    k8s_p = Path(k8s_path)
    if k8s_p.is_file():
        k8s_findings = k8s_scanner.scan_file(k8s_p)
    else:
        k8s_findings = k8s_scanner.scan_directory(k8s_p)
    all_findings.extend(k8s_findings)
    for k, v in k8s_scanner.get_summary().items():
        master_summary[k] += v
        
    print_findings(all_findings, master_summary, "Master Infrastructure Scan", output)

if __name__ == '__main__':
    cli()
