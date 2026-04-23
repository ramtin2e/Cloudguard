Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "Starting CloudGuard Full Demo Suite..." -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

$env:PYTHONIOENCODING="utf-8"

Write-Host "1. Simulating Live AWS Environment Scan..." -ForegroundColor Yellow
python cloudguard.py scan-aws --mock
Write-Host "------------------------------------------"

Write-Host "2. Scanning Terraform Configurations..." -ForegroundColor Yellow
python cloudguard.py scan-terraform --path data/sample_configs/insecure.tf
Write-Host "------------------------------------------"

Write-Host "3. Scanning Dockerfile Configurations..." -ForegroundColor Yellow
python cloudguard.py scan-docker --path data/sample_configs/Dockerfile.insecure
Write-Host "------------------------------------------"

Write-Host "4. Scanning Kubernetes Manifests..." -ForegroundColor Yellow
python cloudguard.py scan-k8s --path data/sample_configs/deployment.insecure.yaml
Write-Host "------------------------------------------"

Write-Host "5. Generating Unified Master Report..." -ForegroundColor Yellow
python cloudguard.py scan-all --mock
Write-Host "------------------------------------------"

Write-Host ""
Write-Host "==========================================" -ForegroundColor Green
Write-Host "Demo Complete!" -ForegroundColor Green
Write-Host "All HTML reports have been saved to the 'output/' directory." -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Green
