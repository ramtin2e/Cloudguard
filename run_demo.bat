@echo off
echo ==========================================
echo Starting CloudGuard Full Demo Suite...
echo ==========================================
echo.

set PYTHONIOENCODING=utf-8

echo 1. Simulating Live AWS Environment Scan...
python cloudguard.py scan-aws --mock
echo ------------------------------------------

echo 2. Scanning Terraform Configurations...
python cloudguard.py scan-terraform --path data/sample_configs/insecure.tf
echo ------------------------------------------

echo 3. Scanning Dockerfile Configurations...
python cloudguard.py scan-docker --path data/sample_configs/Dockerfile.insecure
echo ------------------------------------------

echo 4. Scanning Kubernetes Manifests...
python cloudguard.py scan-k8s --path data/sample_configs/deployment.insecure.yaml
echo ------------------------------------------

echo 5. Generating Unified Master Report...
python cloudguard.py scan-all --mock
echo ------------------------------------------

echo.
echo ==========================================
echo Demo Complete!
echo All HTML reports have been saved to the 'output/' directory.
echo ==========================================
