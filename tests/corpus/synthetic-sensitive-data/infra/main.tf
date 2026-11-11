terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

# VPC
resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name        = "customer-portal-vpc"
    Environment = "production"
    Owner       = "Rajesh Kumar Sharma"
    Contact     = "rajesh@sampledatasettest-exampleco.nl"
  }
}

resource "aws_subnet" "private_a" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.1.0/24"
  availability_zone = "eu-west-1a"

  tags = {
    Name = "private-subnet-a"
  }
}

resource "aws_subnet" "private_b" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "eu-west-1b"

  tags = {
    Name = "private-subnet-b"
  }
}

# Security group — application tier
resource "aws_security_group" "app" {
  name        = "app-sg"
  description = "Security group for application servers"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS from internal networks"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.2.0.0/24", "172.16.5.0/24"]
  }

  ingress {
    description = "Application port from load balancer"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "app-security-group"
  }
}

# IAM policy — uses real account ID (detected as INFRASTRUCTURE)
resource "aws_iam_policy" "app_policy" {
  name        = "AppPolicy"
  description = "Policy for the customer portal application"
  arn         = "arn:aws:iam::123456789012:policy/AppPolicy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        # Template ARN with variable — should NOT trigger at high confidence
        Resource = "arn:aws:s3:::${var.bucket_name}/*"
      },
      {
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue"
        ]
        Resource = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:app-db-password-*"
      }
    ]
  })
}

# EC2 instance
resource "aws_instance" "app_server" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.medium"
  subnet_id     = aws_subnet.private_a.id

  tags = {
    Name        = "app-server-prod"
    Owner       = "Rajesh Kumar Sharma"
    Contact     = "rajesh@sampledatasettest-exampleco.nl"
    Environment = "production"
  }
}

# Lambda function with environment variables containing a secret
resource "aws_lambda_function" "notifier" {
  filename      = "notifier.zip"
  function_name = "customer-portal-notifier"
  role          = "arn:aws:iam::123456789012:role/LambdaExecutionRole"
  handler       = "handler.main"
  runtime       = "python3.13"

  environment {
    variables = {
      SENDGRID_API_KEY = "SG.ABCDEFGHab.CDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno"
      DB_HOST          = "db-prod.internal.corp"
      ADMIN_EMAIL      = "pieter@sampledatasettest-exampleco.nl"
    }
  }

  tags = {
    Name = "notifier-lambda"
  }
}

variable "bucket_name" {
  description = "S3 bucket name for application assets"
  type        = string
}
