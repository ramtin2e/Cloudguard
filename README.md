# CloudGuard CSPM

An automated Cloud Security Posture Management (CSPM) tool designed to identify misconfigurations and security vulnerabilities across both Infrastructure-as-Code (IaC) and live AWS environments. This tool provides security engineers with automated auditing capabilities and generates professional HTML reports to track vulnerabilities.

## Key Features

- **Shift-Left IaC Scanning**: Automatically parses Terraform configurations, Dockerfiles, and Kubernetes manifests to flag vulnerabilities before deployment.
- **Live AWS Auditing**: Connects directly to live AWS environments via the Boto3 API to audit S3 buckets, EC2 instances, Security Groups, and IAM policies.
- **Automated HTML Reporting**: Generates high-quality, formatted HTML security reports detailing vulnerabilities, severity levels, and remediation steps.
- **Mock Demo Mode**: Built-in mock AWS scanning and a fully automated demo script (`run_demo.ps1`) to instantly showcase functionality without requiring live cloud credentials.
- **Compliance Mapping**: Maps identified vulnerabilities to major frameworks such as CIS AWS Foundations Benchmark, NIST 800-53, and CIS Docker/K8s benchmarks.

## Supported Environments

The platform currently supports scanning the following environments and frameworks:

- **Amazon Web Services (AWS)**: S3, EC2, IAM, Security Groups, EBS, CloudTrail.
- **Terraform (HCL)**: Static analysis of `.tf` infrastructure files.
- **Docker**: Static analysis of `Dockerfile` configurations.
- **Kubernetes**: Static analysis of `.yaml` deployment manifests.

## Dashboard Overview

<!-- SUGGESTION: Take a screenshot of the generated 'report.html' opened in your browser showing the colorful summary boxes and the detailed findings table. Save it as 'images/html_report.png' -->
![HTML Security Report](images/html_report.png)
*Automated HTML security report featuring vulnerability scoring and detailed remediation roadmaps.*

<!-- SUGGESTION: Take a screenshot of your terminal after running the run_demo.ps1 script, showing the beautiful Rich tables and colorful output. Save it as 'images/terminal_output.png' -->
![CLI Scanner Output](images/terminal_output.png)
*Interactive CLI scanner output featuring color-coded severity tables built with Rich.*

## System Requirements

- Python 3.9 or higher
- Windows/Linux/macOS terminal
- AWS CLI (for live environment scanning)

## Dependencies

The core application relies on the following Python libraries:

- **Boto3 / Botocore**: AWS SDK for live environment scanning.
- **Python-HCL2**: Terraform configuration parser.
- **PyYAML**: Kubernetes manifest parser.
- **Click**: Command-line interface framework.
- **Rich**: Terminal formatting and color-coded tables.
- **Jinja2**: HTML templating engine for report generation.

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/CloudGuard.git
   cd CloudGuard
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   # On Windows:
   .\venv\Scripts\activate
   # On Mac/Linux:
   source venv/bin/activate
   ```

3. Install required packages:
   ```bash
   pip install -r requirements.txt
   ```

4. Configure your AWS Credentials (Optional, for live scanning):
   ```bash
   aws configure
   ```

## Usage

### Run Automated Demo Suite
To instantly test the application against sample vulnerable configurations and a mocked AWS environment, run the demo script:
```powershell
# On Windows
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1

# Or simply use the batch file:
run_demo.bat
```
All generated HTML reports will be saved to the `output/` directory.

### Individual Scanners
You can manually run scanners against your specific files or environments:

**Scan a live AWS Environment:**
```bash
python cloudguard.py scan-aws --region us-east-1
```

**Scan Terraform files:**
```bash
python cloudguard.py scan-terraform --path ./your-tf-directory
```

**Scan Dockerfiles:**
```bash
python cloudguard.py scan-docker --path ./Dockerfile
```

**Scan Kubernetes Manifests:**
```bash
python cloudguard.py scan-k8s --path ./deployment.yaml
```

## Architecture

The project is structured into modular components:

- **scanners/**: Core logic for parsing configurations and interacting with cloud APIs.
- **reporting/**: Jinja2 templates and generation scripts for building HTML security reports.
- **data/sample_configs/**: A suite of intentionally vulnerable files (Terraform, Docker, K8s) for testing.
- **output/**: Destination folder for generated security reports.
- **cloudguard.py**: The primary Click-based CLI application routing commands to the respective scanners.

## License

This project is intended for professional portfolio demonstration and security research purposes.
