#!/usr/bin/env python3
"""
AWS Billing-Based Service Discovery
Discovers which AWS services are being used based on billing data
"""

import boto3
from datetime import datetime, timedelta
from collections import defaultdict
import json


class BillingServiceDiscovery:
    def __init__(self, profile=None, lookback_days=30):
        """
        Initialize billing discovery
        
        Args:
            profile: AWS profile name
            lookback_days: How many days back to check billing (default: 30)
        """
        if profile:
            self.session = boto3.Session(profile_name=profile)
        else:
            self.session = boto3.Session()
        
        self.lookback_days = lookback_days
        self.services_in_use = {}
    
    def discover_services(self):
        """Discover services from billing data"""
        try:
            ce = self.session.client('ce', region_name='us-east-1')  # Cost Explorer is only in us-east-1
            
            # Get date range
            end_date = datetime.now().date()
            start_date = end_date - timedelta(days=self.lookback_days)
            
            print(f"Analyzing billing data from {start_date} to {end_date}...")
            
            # Query Cost Explorer for services with costs
            response = ce.get_cost_and_usage(
                TimePeriod={
                    'Start': start_date.strftime('%Y-%m-%d'),
                    'End': end_date.strftime('%Y-%m-%d')
                },
                Granularity='MONTHLY',
                Metrics=['UnblendedCost'],
                GroupBy=[
                    {
                        'Type': 'DIMENSION',
                        'Key': 'SERVICE'
                    }
                ]
            )
            
            # Parse results
            services = {}
            for result in response['ResultsByTime']:
                for group in result['Groups']:
                    service_name = group['Keys'][0]
                    cost = float(group['Metrics']['UnblendedCost']['Amount'])
                    
                    # Include all services that appear in billing, even if cost is $0
                    if service_name not in services:
                        services[service_name] = 0
                    services[service_name] += cost
            
            # Sort by cost
            self.services_in_use = dict(sorted(services.items(), key=lambda x: x[1], reverse=True))
            
            print(f"\n✓ Found {len(self.services_in_use)} services in billing (last {self.lookback_days} days)")
            
            return self.services_in_use
            
        except Exception as e:
            print(f"❌ Error accessing Cost Explorer: {str(e)}")
            print("\nNote: Cost Explorer requires:")
            print("  1. Cost Explorer to be enabled in your AWS account")
            print("  2. IAM permission: ce:GetCostAndUsage")
            print("  3. May take 24 hours after first enabling")
            return {}
    
    def map_to_inventory_services(self):
        """Map AWS billing service names to our inventory service names"""
        
        # Mapping of AWS billing names to our service scanner names
        service_mapping = {
            # Network & DNS
            'Amazon Virtual Private Cloud': 'vpc',
            'Amazon Route 53': 'route53',
            'Amazon Elastic Load Balancing': 'elb',
            'Amazon API Gateway': 'api_gateway',
            
            # Compute
            'Amazon Elastic Compute Cloud - Compute': 'ec2',
            'AWS Transfer Family': 'transfer_family',
            
            # Security
            'AWS Identity and Access Management': 'iam',
            'AWS WAF': 'waf',
            'AWS Security Hub': 'security_hub',
            'Amazon Cognito': 'cognito',
            'AWS Key Management Service': 'kms',
            'AWS Secrets Manager': 'secrets_manager',
            
            # Data
            'Amazon Relational Database Service': 'rds',
            'Amazon Simple Storage Service': 's3',
            'Amazon Simple Queue Service': 'sqs',
            'AWS Backup': 'backup',
            
            # Observability
            'Amazon CloudWatch': 'cloudwatch',
            'AWS X-Ray': 'xray',
            'AWS Config': 'config',
            'AWS Systems Manager': 'systems_manager',
            
            # Additional common services
            'Amazon DynamoDB': 'dynamodb',
            'AWS Lambda': 'lambda',
            'Amazon Simple Notification Service': 'sns',
            'Amazon ElastiCache': 'elasticache',
            'Amazon Elastic Container Service': 'ecs',
            'Amazon Elastic Kubernetes Service': 'eks',
            'Amazon CloudFront': 'cloudfront',
            'Amazon Elasticsearch Service': 'elasticsearch',
            'AWS Glue': 'glue',
            'Amazon Kinesis': 'kinesis',
            'Amazon Redshift': 'redshift',
            'AWS Step Functions': 'stepfunctions',
        }
        
        mapped_services = {}
        unmapped_services = {}
        
        for billing_name, cost in self.services_in_use.items():
            if billing_name in service_mapping:
                mapped_services[service_mapping[billing_name]] = {
                    'billing_name': billing_name,
                    'cost': cost
                }
            else:
                unmapped_services[billing_name] = cost
        
        return mapped_services, unmapped_services
    
    def print_report(self):
        """Print a human-readable report"""
        if not self.services_in_use:
            print("\nNo billing data found.")
            return
        
        print("\n" + "="*80)
        print("AWS SERVICES IN USE (Based on Billing)")
        print("="*80)
        
        mapped, unmapped = self.map_to_inventory_services()
        
        print(f"\n📊 Services in Billing (Last {self.lookback_days} days):\n")
        
        total_cost = sum(self.services_in_use.values())
        paid_services = sum(1 for cost in self.services_in_use.values() if cost > 0)
        free_services = len(self.services_in_use) - paid_services
        
        for service, cost in self.services_in_use.items():
            percentage = (cost / total_cost * 100) if total_cost > 0 else 0
            if cost > 0:
                print(f"  ${cost:>10.2f} ({percentage:>5.1f}%)  {service}")
            else:
                print(f"  ${'0.00':>10} (  0.0%)  {service} [FREE]")
        
        print(f"\n  {'─'*60}")
        print(f"  ${total_cost:>10.2f} (100.0%)  TOTAL")
        print(f"\n  💰 {paid_services} services with costs | 🆓 {free_services} free services")
        
        print(f"\n✓ {len(mapped)} services can be scanned by inventory tool")
        
        if unmapped:
            print(f"\n⚠️  {len(unmapped)} services not yet supported by inventory tool:")
            for service in list(unmapped.keys())[:10]:
                print(f"    • {service}")
            if len(unmapped) > 10:
                print(f"    ... and {len(unmapped) - 10} more")
        
        return mapped, unmapped
    
    def save_to_file(self, filename='billing_services.json'):
        """Save discovered services to JSON file"""
        mapped, unmapped = self.map_to_inventory_services()
        
        data = {
            'scan_date': datetime.now().isoformat(),
            'lookback_days': self.lookback_days,
            'total_services': len(self.services_in_use),
            'total_cost': sum(self.services_in_use.values()),
            'mapped_services': mapped,
            'unmapped_services': unmapped,
            'all_services': self.services_in_use
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        
        print(f"\n✓ Billing data saved to {filename}")
    
    def get_services_to_scan(self):
        """Get list of service names that should be scanned"""
        mapped, _ = self.map_to_inventory_services()
        return list(mapped.keys())


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Discover AWS services from billing data')
    parser.add_argument('--profile', help='AWS CLI profile name')
    parser.add_argument('--lookback-days', type=int, default=30, help='Days of billing history to analyze (default: 30)')
    parser.add_argument('--output', default='billing_services.json', help='Output JSON file')
    
    args = parser.parse_args()
    
    try:
        discovery = BillingServiceDiscovery(profile=args.profile, lookback_days=args.lookback_days)
        discovery.discover_services()
        discovery.print_report()
        discovery.save_to_file(args.output)
        
        print("\n💡 Tip: Use this data to optimize your inventory scan!")
        print(f"   Services to scan: {', '.join(discovery.get_services_to_scan()[:5])}...")
        
    except Exception as e:
        print(f"\n❌ Error: {str(e)}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()