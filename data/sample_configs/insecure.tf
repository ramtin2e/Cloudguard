# Intentionally insecure Terraform for testing

# Issue 1: S3 bucket with public access
resource "aws_s3_bucket" "public_bucket" {
  bucket = "my-public-data-bucket"
  
  # BAD: Allows public access
  acl = "public-read"
  
  tags = {
    Environment = "dev"
    Purpose     = "testing"
  }
}

# Issue 2: No encryption on S3 bucket
# (Missing aws_s3_bucket_server_side_encryption_configuration)

# Issue 3: Security group with overly permissive rules
resource "aws_security_group" "allow_all" {
  name        = "allow_everything"
  description = "Allow all inbound traffic"
  
  # BAD: Allows SSH from anywhere
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  
  # BAD: Allows all outbound
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Issue 4: RDS without encryption
resource "aws_db_instance" "database" {
  identifier     = "my-database"
  engine         = "mysql"
  instance_class = "db.t3.micro"
  
  username = "admin"
  password = "password123"  # BAD: Hardcoded password
  
  # BAD: No encryption
  storage_encrypted = false
  
  # BAD: Publicly accessible
  publicly_accessible = true
  
  skip_final_snapshot = true
}

# Issue 5: IAM user with overly permissive policy
resource "aws_iam_user" "admin_user" {
  name = "power-user"
}

resource "aws_iam_user_policy_attachment" "admin_access" {
  user       = aws_iam_user.admin_user.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"  # BAD: Too permissive
}
