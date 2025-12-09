# AWS Resource Inventory Tool

This is a Python-based tool that scans an AWS account, analyzes resources, checks best practices, and generates interactive dashboards.


## Project Structure & Flow

### Quick Overview
```
YOU RUN:                    WHAT HAPPENS:                   YOU GET:
┌──────────────┐           ┌──────────────┐              ┌──────────────┐
│ aws_         │           │ Scans AWS    │              │ JSON files   │
│ inventory.py │  ──────►  │ Services     │  ──────────► │ + Dashboard  │
│              │           │ via boto3    │              │              │
└──────────────┘           └──────────────┘              └──────────────┘
     │                            │                             │
     │ --use-billing              │                             │
     ▼                            ▼                             ▼
┌──────────────┐           ┌──────────────┐              ┌──────────────┐
│ billing_     │           │ Analyzes     │              │ • inventory  │
│ discovery.py │           │ Resources    │              │ • findings   │
└──────────────┘           └──────────────┘              │ • dashboard  │
                                                          └──────────────┘
```

### Detailed Flow
```
1. aws_inventory.py (MAIN ENTRY POINT)
   │
   ├─► aws_billing_discovery.py
   │   └─► Queries AWS Cost Explorer
   │   └─► Returns list of services to scan
   │
   ├─► Scans AWS Services (boto3)
   │   └─► Generates: aws_inventory.json
   │
   ├─► aws_best_practices.py
   │   └─► Analyzes inventory data
   │   └─► Generates: aws_best_practices_report.json
   │
   └─► [Optional] generate_dashboard.py
       └─► Reads inventory + best practices
       └─► Generates: aws_dashboard.html

OUTPUT FILES:
• aws_inventory.json - Complete resource inventory
• aws_best_practices_report.json - Security & compliance findings
• aws_dashboard.html - Interactive visualization
• billing_services.json - Cost breakdown by service
```

| Folder | Purpose |
|------|---------|
| **iot-sim-tech-11** | This is the folder for the aws account whose id starts will 11 |
| **iot-sim-tech-13** | This is the folder for the aws account whose id starts will 13 |
| **iot-sim-tech-57** | This is the folder for the aws account whose id starts will 57 |

When configuring aws cli profiles, you can name the profiles according to the folders so that it is easier to toggle between differnt accounts.

## Files Overview

| File | Purpose | When to Use |
|------|---------|-------------|
| **iot-sim-tech** | Main scanner - orchestrates everything | Always (entry point) |
| **aws_inventory.py** | Main scanner - orchestrates everything | Always (entry point) |
| **aws_billing_discovery.py** | Discovers services from billing data | Standalone or via `--use-billing` |
| **aws_best_practices.py** | Analyzes resources for best practices | Standalone or via `--check-best-practices` |
| **generate_dashboard.py** | Creates HTML dashboard | Standalone or via `--generate-dashboard` |
| **requirements.txt** | Python dependencies | Installation |

## Prerequisites

1. Python 3.7+
2. AWS credentials configured (via AWS CLI, environment variables, or IAM role)
3. Required IAM permissions to read resources from the services listed above

## Installation

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure AWS Credentials
```bash
aws configure --profile your-profile-name (e.g aws configure --profile iot-sim-tech-11 )
```

### 3. Run the Scanner

**Option A: Full Scan (Recommended)**
```bash
python3 aws_inventory.py \
  --profile your-profile-name \
  --region eu-central-1 \
  --check-best-practices \
  --generate-dashboard
```

**Option B: Smart Scan (Billing-Based)**
```bash
python3 aws_inventory.py \
  --profile your-profile-name \
  --region eu-central-1 \
  --use-billing \
  --check-best-practices \
  --generate-dashboard
```

**Option C: Basic Inventory Only**
```bash
python3 aws_inventory.py --profile your-profile-name --region eu-central-1
```

### 4. View Results
```bash
# Open dashboard in browser
open aws_dashboard.html

# Or view JSON files
cat aws_inventory.json
cat aws_best_practices_report.json
```