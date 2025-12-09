#!/usr/bin/env python3
"""
AWS Best Practices Analyzer
Checks AWS resources against security and operational best practices
"""

from typing import Dict, List, Any
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    category: str
    service: str
    severity: Severity
    title: str
    description: str
    resource: str = None
    recommendation: str = None


class BestPracticesAnalyzer:
    def __init__(self, inventory: Dict[str, Any]):
        self.inventory = inventory
        self.findings: List[Finding] = []
    
    def analyze_all(self):
        """Run all best practice checks"""
        print("\nAnalyzing best practices...")
        
        # Network & DNS
        self.check_vpc_best_practices()
        self.check_elb_best_practices()
        self.check_api_gateway_best_practices()
        
        # Compute
        self.check_ec2_best_practices()
        
        # Security
        self.check_iam_best_practices()
        self.check_security_hub_best_practices()
        self.check_cognito_best_practices()
        self.check_kms_best_practices()
        self.check_waf_best_practices()
        
        # Data
        self.check_rds_best_practices()
        self.check_s3_best_practices()
        self.check_backup_best_practices()
        
        # Observability
        self.check_cloudwatch_best_practices()
        self.check_config_best_practices()
        
        return self.findings
    
    # Network & DNS Best Practices
    def check_vpc_best_practices(self):
        vpc_data = self.inventory.get('network_and_dns', {}).get('vpc', {})
        
        if 'error' in vpc_data:
            return
        
        vpcs = vpc_data.get('vpcs', [])
        security_groups = vpc_data.get('security_groups', [])
        
        # Check for default VPC usage
        for vpc in vpcs:
            if vpc.get('cidr') == '172.31.0.0/16':
                self.findings.append(Finding(
                    category='Network & DNS',
                    service='VPC',
                    severity=Severity.MEDIUM,
                    title='Default VPC in use',
                    description='Using the default VPC is not recommended for production workloads',
                    resource=vpc.get('id'),
                    recommendation='Create custom VPCs with appropriate CIDR blocks for production environments'
                ))
        
        # Check for overly permissive security groups
        for sg in security_groups:
            if sg.get('name') == 'default':
                self.findings.append(Finding(
                    category='Network & DNS',
                    service='VPC',
                    severity=Severity.LOW,
                    title='Default security group exists',
                    description='Default security groups should not be used',
                    resource=sg.get('id'),
                    recommendation='Create custom security groups with least privilege access'
                ))
        
        # Check for NAT Gateway availability
        nat_gateways = vpc_data.get('nat_gateways', 0)
        if len(vpcs) > 0 and nat_gateways == 0:
            self.findings.append(Finding(
                category='Network & DNS',
                service='VPC',
                severity=Severity.INFO,
                title='No NAT Gateways found',
                description='Private subnets may not have internet access',
                recommendation='Consider NAT Gateways for private subnet internet access if needed'
            ))
    
    def check_elb_best_practices(self):
        elb_data = self.inventory.get('network_and_dns', {}).get('elb', {})
        
        if 'error' in elb_data:
            return
        
        classic_lbs = elb_data.get('classic_load_balancers', [])
        
        # Check for Classic Load Balancers
        if len(classic_lbs) > 0:
            self.findings.append(Finding(
                category='Network & DNS',
                service='ELB',
                severity=Severity.MEDIUM,
                title='Classic Load Balancers in use',
                description=f'{len(classic_lbs)} Classic Load Balancer(s) found',
                recommendation='Migrate to Application Load Balancers or Network Load Balancers for better features and performance'
            ))
        
        # Check for internet-facing load balancers
        albs = elb_data.get('application_load_balancers', [])
        internet_facing = [lb for lb in albs if lb.get('scheme') == 'internet-facing']
        
        if len(internet_facing) > 0:
            self.findings.append(Finding(
                category='Network & DNS',
                service='ELB',
                severity=Severity.INFO,
                title='Internet-facing load balancers detected',
                description=f'{len(internet_facing)} internet-facing ALB/NLB(s) found',
                recommendation='Ensure WAF is enabled and proper security groups are configured'
            ))
    
    def check_api_gateway_best_practices(self):
        apigw_data = self.inventory.get('network_and_dns', {}).get('api_gateway', {})
        
        if 'error' in apigw_data or apigw_data.get('total', 0) == 0:
            return
        
        # Recommend CloudWatch logging
        self.findings.append(Finding(
            category='Network & DNS',
            service='API Gateway',
            severity=Severity.INFO,
            title='API Gateway logging recommendation',
            description='Ensure CloudWatch logging is enabled for all API stages',
            recommendation='Enable execution logging and access logging for monitoring and troubleshooting'
        ))
    
    # Compute Best Practices
    def check_ec2_best_practices(self):
        ec2_data = self.inventory.get('compute', {}).get('ec2', {})
        
        if 'error' in ec2_data:
            return
        
        instances = ec2_data.get('instances', [])
        
        # Check for instances without names
        unnamed = [i for i in instances if not i.get('name')]
        if len(unnamed) > 0:
            self.findings.append(Finding(
                category='Compute',
                service='EC2',
                severity=Severity.LOW,
                title='EC2 instances without Name tags',
                description=f'{len(unnamed)} instance(s) missing Name tags',
                recommendation='Tag all instances with meaningful names for better management'
            ))
        
        # Check for stopped instances
        stopped = [i for i in instances if i.get('state') == 'stopped']
        if len(stopped) > 0:
            self.findings.append(Finding(
                category='Compute',
                service='EC2',
                severity=Severity.LOW,
                title='Stopped EC2 instances',
                description=f'{len(stopped)} stopped instance(s) still incurring EBS costs',
                recommendation='Review stopped instances and terminate if no longer needed'
            ))
        
        # Check for unassociated Elastic IPs
        unassociated_eips = ec2_data.get('unassociated_eips', 0)
        if unassociated_eips > 0:
            self.findings.append(Finding(
                category='Compute',
                service='EC2',
                severity=Severity.MEDIUM,
                title='Unassociated Elastic IPs',
                description=f'{unassociated_eips} Elastic IP(s) not associated with any instance',
                recommendation='Release unused Elastic IPs to avoid unnecessary charges ($0.005/hour per unassociated EIP)'
            ))
            
            # List specific unassociated EIPs
            eips = ec2_data.get('elastic_ips', [])
            for eip in eips:
                if not eip.get('associated'):
                    self.findings.append(Finding(
                        category='Compute',
                        service='EC2',
                        severity=Severity.MEDIUM,
                        title='Unassociated Elastic IP',
                        description='Elastic IP not associated with any resource',
                        resource=eip.get('public_ip'),
                        recommendation='Associate with an instance or release to avoid charges'
                    ))
    
    # Security Best Practices
    def check_iam_best_practices(self):
        iam_data = self.inventory.get('security', {}).get('iam', {})
        
        if 'error' in iam_data:
            return
        
        users = iam_data.get('users', [])
        roles = iam_data.get('roles', [])
        
        # Check for users with inline policies
        users_with_inline = [u for u in users if len(u.get('inline_policies', [])) > 0]
        if len(users_with_inline) > 0:
            self.findings.append(Finding(
                category='Security',
                service='IAM',
                severity=Severity.MEDIUM,
                title='IAM users with inline policies',
                description=f'{len(users_with_inline)} user(s) have inline policies',
                recommendation='Use managed policies instead of inline policies for better reusability and management'
            ))
        
        # Check for users with direct policy attachments (should use groups)
        users_with_policies = [u for u in users if u.get('total_policies', 0) > 0 and len(u.get('groups', [])) == 0]
        if len(users_with_policies) > 0:
            self.findings.append(Finding(
                category='Security',
                service='IAM',
                severity=Severity.MEDIUM,
                title='IAM users with direct policy attachments',
                description=f'{len(users_with_policies)} user(s) have policies attached directly',
                recommendation='Assign permissions through IAM groups instead of direct user attachments'
            ))
        
        # Check for users with multiple access keys
        for user in users:
            access_keys = user.get('access_keys', [])
            if len(access_keys) > 1:
                self.findings.append(Finding(
                    category='Security',
                    service='IAM',
                    severity=Severity.MEDIUM,
                    title='IAM user with multiple access keys',
                    description=f'User has {len(access_keys)} access keys',
                    resource=user.get('name'),
                    recommendation='Users should have only one active access key. Rotate and delete old keys.'
                ))
            
            # Check for old access keys (would need creation date comparison)
            active_keys = [k for k in access_keys if k.get('status') == 'Active']
            if len(active_keys) > 0:
                self.findings.append(Finding(
                    category='Security',
                    service='IAM',
                    severity=Severity.INFO,
                    title='IAM access key rotation reminder',
                    description='Verify access keys are rotated regularly',
                    resource=user.get('name'),
                    recommendation='Rotate access keys every 90 days as per AWS best practices'
                ))
        
        # Check for roles with inline policies
        roles_with_inline = [r for r in roles if len(r.get('inline_policies', [])) > 0]
        if len(roles_with_inline) > 0:
            self.findings.append(Finding(
                category='Security',
                service='IAM',
                severity=Severity.MEDIUM,
                title='IAM roles with inline policies',
                description=f'{len(roles_with_inline)} role(s) have inline policies',
                recommendation='Use managed policies instead of inline policies for better reusability'
            ))
        
        # Check for overly permissive policies (AdminAccess)
        for role in roles:
            attached = role.get('attached_policies', [])
            for policy in attached:
                if 'AdministratorAccess' in policy.get('name', '') or 'arn:aws:iam::aws:policy/AdministratorAccess' in policy.get('arn', ''):
                    self.findings.append(Finding(
                        category='Security',
                        service='IAM',
                        severity=Severity.HIGH,
                        title='Role with AdministratorAccess policy',
                        description='Role has full administrator access',
                        resource=role.get('name'),
                        recommendation='Follow principle of least privilege. Grant only required permissions.'
                    ))
        
        for user in users:
            attached = user.get('attached_policies', [])
            for policy in attached:
                if 'AdministratorAccess' in policy.get('name', '') or 'arn:aws:iam::aws:policy/AdministratorAccess' in policy.get('arn', ''):
                    self.findings.append(Finding(
                        category='Security',
                        service='IAM',
                        severity=Severity.CRITICAL,
                        title='User with AdministratorAccess policy',
                        description='IAM user has full administrator access',
                        resource=user.get('name'),
                        recommendation='Remove AdministratorAccess from users. Use roles with temporary credentials instead.'
                    ))
        
        # Check if root account access keys exist (would need additional API call)
        if len(users) > 0:
            self.findings.append(Finding(
                category='Security',
                service='IAM',
                severity=Severity.INFO,
                title='IAM best practices reminder',
                description='Verify root account MFA is enabled and access keys are deleted',
                recommendation='Enable MFA on root account and delete root access keys'
            ))
    
    def check_security_hub_best_practices(self):
        sh_data = self.inventory.get('security', {}).get('security_hub', {})
        
        if 'error' in sh_data:
            return
        
        if not sh_data.get('enabled', False):
            self.findings.append(Finding(
                category='Security',
                service='Security Hub',
                severity=Severity.HIGH,
                title='Security Hub not enabled',
                description='AWS Security Hub provides centralized security findings',
                recommendation='Enable Security Hub to aggregate and prioritize security findings'
            ))
    
    def check_cognito_best_practices(self):
        cognito_data = self.inventory.get('security', {}).get('cognito', {})
        
        if 'error' in cognito_data or cognito_data.get('total', 0) == 0:
            return
        
        # Recommend MFA
        self.findings.append(Finding(
            category='Security',
            service='Cognito',
            severity=Severity.MEDIUM,
            title='Cognito MFA recommendation',
            description='Ensure MFA is enabled for Cognito user pools',
            recommendation='Enable MFA for all user pools to enhance security'
        ))
    
    def check_kms_best_practices(self):
        kms_data = self.inventory.get('security', {}).get('kms', {})
        
        if 'error' in kms_data:
            return
        
        keys = kms_data.get('customer_managed_keys', [])
        
        # Check for disabled keys
        disabled = [k for k in keys if k.get('state') != 'Enabled']
        if len(disabled) > 0:
            self.findings.append(Finding(
                category='Security',
                service='KMS',
                severity=Severity.LOW,
                title='Disabled KMS keys',
                description=f'{len(disabled)} disabled KMS key(s) found',
                recommendation='Review and delete unused KMS keys to reduce costs'
            ))
        
        # Recommend key rotation
        if len(keys) > 0:
            self.findings.append(Finding(
                category='Security',
                service='KMS',
                severity=Severity.MEDIUM,
                title='KMS key rotation recommendation',
                description='Ensure automatic key rotation is enabled',
                recommendation='Enable automatic key rotation for all customer-managed KMS keys'
            ))
    
    def check_waf_best_practices(self):
        waf_data = self.inventory.get('security', {}).get('waf', {})
        
        if 'error' in waf_data:
            return
        
        total_acls = waf_data.get('total', 0)
        
        # Check if WAF is being used
        elb_data = self.inventory.get('network_and_dns', {}).get('elb', {})
        apigw_data = self.inventory.get('network_and_dns', {}).get('api_gateway', {})
        
        has_public_resources = (
            len(elb_data.get('application_load_balancers', [])) > 0 or
            apigw_data.get('total', 0) > 0
        )
        
        if has_public_resources and total_acls == 0:
            self.findings.append(Finding(
                category='Security',
                service='WAF',
                severity=Severity.HIGH,
                title='WAF not configured',
                description='Public-facing resources without WAF protection',
                recommendation='Enable AWS WAF for ALBs and API Gateways to protect against common web exploits'
            ))

    # Data Best Practices
    def check_rds_best_practices(self):
        rds_data = self.inventory.get('data', {}).get('rds', {})
        
        if 'error' in rds_data:
            return
        
        instances = rds_data.get('instances', [])
        
        # Check for unencrypted instances (would need additional API call)
        # Check for multi-AZ
        for instance in instances:
            if instance.get('status') == 'available':
                self.findings.append(Finding(
                    category='Data',
                    service='RDS',
                    severity=Severity.MEDIUM,
                    title='RDS best practices check',
                    description=f'Verify instance {instance.get("id")} configuration',
                    resource=instance.get('id'),
                    recommendation='Ensure: Multi-AZ enabled, automated backups enabled, encryption at rest, minor version auto-upgrade'
                ))
        
        # Check for old engine versions
        for instance in instances:
            engine = instance.get('engine', '')
            if 'mysql' in engine.lower() and instance.get('version', '').startswith('5.'):
                self.findings.append(Finding(
                    category='Data',
                    service='RDS',
                    severity=Severity.MEDIUM,
                    title='Outdated RDS engine version',
                    description=f'Instance {instance.get("id")} running older MySQL version',
                    resource=instance.get('id'),
                    recommendation='Upgrade to MySQL 8.0 for better performance and security'
                ))
    
    def check_s3_best_practices(self):
        s3_data = self.inventory.get('data', {}).get('s3', {})
        
        if 'error' in s3_data:
            return
        
        buckets = s3_data.get('buckets', [])
        
        # Check for unencrypted buckets
        unencrypted = [b for b in buckets if b.get('encrypted') == False]
        if len(unencrypted) > 0:
            self.findings.append(Finding(
                category='Data',
                service='S3',
                severity=Severity.HIGH,
                title='Unencrypted S3 buckets',
                description=f'{len(unencrypted)} bucket(s) without encryption',
                recommendation='Enable default encryption (SSE-S3 or SSE-KMS) for all S3 buckets'
            ))
            for bucket in unencrypted[:5]:  # List first 5
                self.findings.append(Finding(
                    category='Data',
                    service='S3',
                    severity=Severity.HIGH,
                    title='Unencrypted bucket',
                    description='Bucket does not have default encryption enabled',
                    resource=bucket.get('name'),
                    recommendation='Enable default encryption on this bucket'
                ))
        
        # Check for versioning
        no_versioning = [b for b in buckets if b.get('versioning') == 'Disabled']
        if len(no_versioning) > 0:
            self.findings.append(Finding(
                category='Data',
                service='S3',
                severity=Severity.MEDIUM,
                title='S3 versioning not enabled',
                description=f'{len(no_versioning)} bucket(s) without versioning',
                recommendation='Enable versioning for data protection and recovery'
            ))
        
        # Recommend lifecycle policies
        if len(buckets) > 0:
            self.findings.append(Finding(
                category='Data',
                service='S3',
                severity=Severity.INFO,
                title='S3 lifecycle policies recommendation',
                description='Review lifecycle policies for cost optimization',
                recommendation='Configure lifecycle policies to transition old data to cheaper storage classes or delete'
            ))
    
    def check_backup_best_practices(self):
        backup_data = self.inventory.get('data', {}).get('backup', {})
        
        if 'error' in backup_data:
            return
        
        plans = backup_data.get('total_plans', 0)
        
        # Check if backup is configured
        rds_data = self.inventory.get('data', {}).get('rds', {})
        ec2_data = self.inventory.get('compute', {}).get('ec2', {})
        
        has_resources = (
            rds_data.get('total_instances', 0) > 0 or
            ec2_data.get('total', 0) > 0
        )
        
        if has_resources and plans == 0:
            self.findings.append(Finding(
                category='Data',
                service='Backup',
                severity=Severity.HIGH,
                title='No backup plans configured',
                description='Critical resources without centralized backup',
                recommendation='Configure AWS Backup plans for RDS, EC2, and other critical resources'
            ))
    
    # Observability Best Practices
    def check_cloudwatch_best_practices(self):
        cw_data = self.inventory.get('observability', {}).get('cloudwatch', {})
        
        if 'error' in cw_data:
            return
        
        alarms = cw_data.get('total_alarms', 0)
        
        # Check for alarms
        ec2_data = self.inventory.get('compute', {}).get('ec2', {})
        rds_data = self.inventory.get('data', {}).get('rds', {})
        
        total_resources = (
            ec2_data.get('total', 0) +
            rds_data.get('total_instances', 0)
        )
        
        if total_resources > 0 and alarms == 0:
            self.findings.append(Finding(
                category='Observability',
                service='CloudWatch',
                severity=Severity.HIGH,
                title='No CloudWatch alarms configured',
                description='Critical resources without monitoring alarms',
                recommendation='Configure CloudWatch alarms for CPU, memory, disk, and application metrics'
            ))
        
        # Check log retention
        log_groups = cw_data.get('log_groups', [])
        no_retention = [lg for lg in log_groups if not lg.get('retention')]
        
        if len(no_retention) > 0:
            self.findings.append(Finding(
                category='Observability',
                service='CloudWatch',
                severity=Severity.MEDIUM,
                title='CloudWatch Logs without retention',
                description=f'{len(no_retention)} log group(s) with indefinite retention',
                recommendation='Set appropriate retention periods to control costs'
            ))
    
    def check_config_best_practices(self):
        config_data = self.inventory.get('observability', {}).get('config', {})
        
        if 'error' in config_data:
            return
        
        recorders = config_data.get('total_recorders', 0)
        
        if recorders == 0:
            self.findings.append(Finding(
                category='Observability',
                service='Config',
                severity=Severity.MEDIUM,
                title='AWS Config not enabled',
                description='No configuration recorders found',
                recommendation='Enable AWS Config to track resource configurations and compliance'
            ))
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate a structured report of findings"""
        report = {
            'summary': {
                'total_findings': len(self.findings),
                'by_severity': {
                    'CRITICAL': len([f for f in self.findings if f.severity == Severity.CRITICAL]),
                    'HIGH': len([f for f in self.findings if f.severity == Severity.HIGH]),
                    'MEDIUM': len([f for f in self.findings if f.severity == Severity.MEDIUM]),
                    'LOW': len([f for f in self.findings if f.severity == Severity.LOW]),
                    'INFO': len([f for f in self.findings if f.severity == Severity.INFO]),
                },
                'by_category': {}
            },
            'findings': []
        }
        
        # Count by category
        for finding in self.findings:
            cat = finding.category
            report['summary']['by_category'][cat] = report['summary']['by_category'].get(cat, 0) + 1
        
        # Add findings
        for finding in self.findings:
            report['findings'].append({
                'category': finding.category,
                'service': finding.service,
                'severity': finding.severity.value,
                'title': finding.title,
                'description': finding.description,
                'resource': finding.resource,
                'recommendation': finding.recommendation
            })
        
        return report
    
    def print_report(self):
        """Print a human-readable report"""
        print("\n" + "="*80)
        print("AWS BEST PRACTICES ANALYSIS REPORT")
        print("="*80)
        
        # Summary
        by_severity = {}
        for finding in self.findings:
            sev = finding.severity.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
        
        print(f"\nTotal Findings: {len(self.findings)}")
        print("\nBy Severity:")
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            count = by_severity.get(sev, 0)
            if count > 0:
                print(f"  {sev}: {count}")
        
        # Group by severity
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            findings = [f for f in self.findings if f.severity == severity]
            if not findings:
                continue
            
            print(f"\n{'='*80}")
            print(f"{severity.value} SEVERITY FINDINGS ({len(findings)})")
            print('='*80)
            
            for i, finding in enumerate(findings, 1):
                print(f"\n{i}. [{finding.service}] {finding.title}")
                print(f"   Description: {finding.description}")
                if finding.resource:
                    print(f"   Resource: {finding.resource}")
                if finding.recommendation:
                    print(f"   Recommendation: {finding.recommendation}")


def main():
    import json
    import argparse
    
    parser = argparse.ArgumentParser(description='AWS Best Practices Analyzer')
    parser.add_argument('--inventory', default='aws_inventory.json', help='Inventory JSON file')
    parser.add_argument('--output', default='aws_best_practices_report.json', help='Output report file')
    
    args = parser.parse_args()
    
    try:
        # Load inventory
        with open(args.inventory, 'r', encoding='utf-8') as f:
            inventory = json.load(f)
        
        # Analyze
        analyzer = BestPracticesAnalyzer(inventory)
        analyzer.analyze_all()
        
        # Generate report
        report = analyzer.generate_report()
        
        # Save report
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        
        # Print report
        analyzer.print_report()
        
        print(f"\n✓ Report saved to {args.output}")
        
    except FileNotFoundError:
        print(f"❌ Error: Inventory file '{args.inventory}' not found")
        print("Run aws_inventory.py first to generate the inventory")
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()