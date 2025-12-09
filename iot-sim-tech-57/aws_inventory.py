#!/usr/bin/env python3
"""
AWS Resource Inventory Script
Scans AWS account and categorizes resources by service type
"""

import boto3
import json
from datetime import datetime
from collections import defaultdict
from botocore.exceptions import ClientError, NoCredentialsError


class AWSInventory:
    def __init__(self, region='us-east-1', profile=None, services_filter=None):
        self.region = region
        self.profile = profile
        self.services_filter = services_filter  # List of services to scan, None = scan all
        
        # Set up boto3 session with profile if provided
        if profile:
            self.session = boto3.Session(profile_name=profile, region_name=region)
        else:
            self.session = boto3.Session(region_name=region)
        
        # Get AWS account ID
        account_id = self._get_account_id()
        
        self.inventory = {
            'network_and_dns': {},
            'compute': {},
            'security': {},
            'data': {},
            'observability': {},
            'metadata': {
                'scan_time': datetime.utcnow().isoformat(),
                'region': region,
                'profile': profile or 'default',
                'account_id': account_id,
                'services_filter': services_filter
            }
        }
    
    def _get_account_id(self):
        """Get AWS account ID using STS"""
        try:
            sts = self.session.client('sts')
            identity = sts.get_caller_identity()
            return identity['Account']
        except Exception as e:
            print(f"Warning: Could not retrieve account ID: {str(e)}")
            return 'Unknown'
    
    def should_scan_service(self, service_name):
        """Check if a service should be scanned based on filter"""
        if self.services_filter is None:
            return True  # No filter, scan everything
        return service_name in self.services_filter
    
    def scan_all(self):
        """Run all inventory scans"""
        account_id = self.inventory['metadata'].get('account_id', 'Unknown')
        
        if self.services_filter:
            print(f"Starting AWS inventory scan (filtering {len(self.services_filter)} services)...")
        else:
            print("Starting AWS inventory scan...")
        
        print(f"Account: {account_id} | Profile: {self.profile or 'default'} | Region: {self.region}")
        
        # Network & DNS
        print("\n[Network & DNS]")
        if self.should_scan_service('vpc'):
            self.scan_vpc()
        if self.should_scan_service('route53'):
            self.scan_route53()
        if self.should_scan_service('elb'):
            self.scan_elb()
        if self.should_scan_service('api_gateway'):
            self.scan_api_gateway()
        
        # Compute
        print("\n[Compute]")
        if self.should_scan_service('ec2'):
            self.scan_ec2()
        if self.should_scan_service('transfer_family'):
            self.scan_transfer_family()
        
        # Security
        print("\n[Security]")
        if self.should_scan_service('iam'):
            self.scan_iam()
        if self.should_scan_service('waf'):
            self.scan_waf()
        if self.should_scan_service('security_hub'):
            self.scan_security_hub()
        if self.should_scan_service('cognito'):
            self.scan_cognito()
        if self.should_scan_service('kms'):
            self.scan_kms()
        if self.should_scan_service('secrets_manager'):
            self.scan_secrets_manager()
        
        # Data
        print("\n[Data]")
        if self.should_scan_service('rds'):
            self.scan_rds()
        if self.should_scan_service('s3'):
            self.scan_s3()
        if self.should_scan_service('sqs'):
            self.scan_sqs()
        if self.should_scan_service('backup'):
            self.scan_backup()
        
        # Observability
        print("\n[Observability]")
        if self.should_scan_service('cloudwatch'):
            self.scan_cloudwatch()
        if self.should_scan_service('xray'):
            self.scan_xray()
        if self.should_scan_service('config'):
            self.scan_config()
        if self.should_scan_service('systems_manager'):
            self.scan_systems_manager()
        
        print("\n✓ Inventory scan complete!")
        return self.inventory
    
    # Network & DNS
    def scan_vpc(self):
        try:
            ec2 = self.session.client('ec2')
            vpcs = ec2.describe_vpcs()['Vpcs']
            subnets = ec2.describe_subnets()['Subnets']
            security_groups = ec2.describe_security_groups()['SecurityGroups']
            nacls = ec2.describe_network_acls()['NetworkAcls']
            igws = ec2.describe_internet_gateways()['InternetGateways']
            nat_gws = ec2.describe_nat_gateways()['NatGateways']
            
            self.inventory['network_and_dns']['vpc'] = {
                'vpcs': [{'id': v['VpcId'], 'cidr': v['CidrBlock'], 'name': self._get_name_tag(v)} for v in vpcs],
                'subnets': [{'id': s['SubnetId'], 'vpc': s['VpcId'], 'cidr': s['CidrBlock'], 'az': s['AvailabilityZone']} for s in subnets],
                'security_groups': [{'id': sg['GroupId'], 'name': sg['GroupName'], 'vpc': sg.get('VpcId')} for sg in security_groups],
                'network_acls': len(nacls),
                'internet_gateways': len(igws),
                'nat_gateways': len([ng for ng in nat_gws if ng['State'] != 'deleted'])
            }
            print(f"  VPC: {len(vpcs)} VPCs, {len(subnets)} subnets, {len(security_groups)} security groups")
        except Exception as e:
            print(f"  VPC: Error - {str(e)}")
            self.inventory['network_and_dns']['vpc'] = {'error': str(e)}

    def scan_route53(self):
        try:
            route53 = self.session.client('route53')
            zones = route53.list_hosted_zones()['HostedZones']
            
            zone_details = []
            for zone in zones:
                zone_id = zone['Id'].split('/')[-1]
                records = route53.list_resource_record_sets(HostedZoneId=zone_id)
                zone_details.append({
                    'id': zone_id,
                    'name': zone['Name'],
                    'record_count': records['ResourceRecordSets'].__len__()
                })
            
            self.inventory['network_and_dns']['route53'] = {
                'hosted_zones': zone_details,
                'total_zones': len(zones)
            }
            print(f"  Route 53: {len(zones)} hosted zones")
        except Exception as e:
            print(f"  Route 53: Error - {str(e)}")
            self.inventory['network_and_dns']['route53'] = {'error': str(e)}
    
    def scan_elb(self):
        try:
            elbv2 = self.session.client('elbv2')
            elb = self.session.client('elb')
            
            albs = elbv2.describe_load_balancers()['LoadBalancers']
            classic_lbs = elb.describe_load_balancers()['LoadBalancerDescriptions']
            
            self.inventory['network_and_dns']['elb'] = {
                'application_load_balancers': [{'name': lb['LoadBalancerName'], 'dns': lb['DNSName'], 'scheme': lb['Scheme']} for lb in albs],
                'classic_load_balancers': [{'name': lb['LoadBalancerName'], 'dns': lb['DNSName']} for lb in classic_lbs],
                'total': len(albs) + len(classic_lbs)
            }
            print(f"  ELB: {len(albs)} ALB/NLB, {len(classic_lbs)} Classic")
        except Exception as e:
            print(f"  ELB: Error - {str(e)}")
            self.inventory['network_and_dns']['elb'] = {'error': str(e)}
    
    def scan_api_gateway(self):
        try:
            apigw = self.session.client('apigateway')
            apigwv2 = self.session.client('apigatewayv2')
            
            rest_apis = apigw.get_rest_apis()['items']
            http_apis = apigwv2.get_apis()['Items']
            
            self.inventory['network_and_dns']['api_gateway'] = {
                'rest_apis': [{'id': api['id'], 'name': api['name']} for api in rest_apis],
                'http_apis': [{'id': api['ApiId'], 'name': api['Name'], 'protocol': api['ProtocolType']} for api in http_apis],
                'total': len(rest_apis) + len(http_apis)
            }
            print(f"  API Gateway: {len(rest_apis)} REST APIs, {len(http_apis)} HTTP APIs")
        except Exception as e:
            print(f"  API Gateway: Error - {str(e)}")
            self.inventory['network_and_dns']['api_gateway'] = {'error': str(e)}
    
    # Compute
    def scan_ec2(self):
        try:
            ec2 = self.session.client('ec2')
            instances = ec2.describe_instances()
            
            instance_list = []
            for reservation in instances['Reservations']:
                for instance in reservation['Instances']:
                    instance_list.append({
                        'id': instance['InstanceId'],
                        'type': instance['InstanceType'],
                        'state': instance['State']['Name'],
                        'name': self._get_name_tag(instance)
                    })
            
            # Get Elastic IPs
            eips = ec2.describe_addresses()['Addresses']
            eip_list = []
            for eip in eips:
                eip_list.append({
                    'allocation_id': eip.get('AllocationId'),
                    'public_ip': eip.get('PublicIp'),
                    'associated': eip.get('InstanceId') is not None,
                    'instance_id': eip.get('InstanceId'),
                    'network_interface_id': eip.get('NetworkInterfaceId')
                })
            
            self.inventory['compute']['ec2'] = {
                'instances': instance_list,
                'elastic_ips': eip_list,
                'total': len(instance_list),
                'running': len([i for i in instance_list if i['state'] == 'running']),
                'total_eips': len(eip_list),
                'unassociated_eips': len([e for e in eip_list if not e['associated']])
            }
            print(f"  EC2: {len(instance_list)} instances ({len([i for i in instance_list if i['state'] == 'running'])} running), {len(eip_list)} Elastic IPs ({len([e for e in eip_list if not e['associated']])} unassociated)")
        except Exception as e:
            print(f"  EC2: Error - {str(e)}")
            self.inventory['compute']['ec2'] = {'error': str(e)}
    
    def scan_transfer_family(self):
        try:
            transfer = self.session.client('transfer')
            servers = transfer.list_servers()['Servers']
            
            server_details = []
            for server in servers:
                server_id = server['ServerId']
                details = transfer.describe_server(ServerId=server_id)['Server']
                server_details.append({
                    'id': server_id,
                    'state': details['State'],
                    'endpoint_type': details.get('EndpointType'),
                    'protocols': details.get('Protocols', [])
                })
            
            self.inventory['compute']['transfer_family'] = {
                'servers': server_details,
                'total': len(servers)
            }
            print(f"  Transfer Family: {len(servers)} servers")
        except Exception as e:
            print(f"  Transfer Family: Error - {str(e)}")
            self.inventory['compute']['transfer_family'] = {'error': str(e)}

    # Security
    def scan_iam(self):
        try:
            iam = self.session.client('iam')
            
            # Get roles
            roles = iam.list_roles()['Roles']
            role_details = []
            
            for role in roles[:100]:  # Limit to avoid rate limiting
                role_name = role['RoleName']
                
                # Skip AWS service roles to focus on custom roles
                if role_name.startswith('AWS') or role_name.startswith('aws-'):
                    continue
                
                try:
                    # Get attached policies
                    attached_policies = iam.list_attached_role_policies(RoleName=role_name)['AttachedPolicies']
                    
                    # Get inline policies
                    inline_policies = iam.list_role_policies(RoleName=role_name)['PolicyNames']
                    
                    role_details.append({
                        'name': role_name,
                        'arn': role['Arn'],
                        'created': role['CreateDate'].isoformat(),
                        'attached_policies': [{'name': p['PolicyName'], 'arn': p['PolicyArn']} for p in attached_policies],
                        'inline_policies': inline_policies,
                        'total_policies': len(attached_policies) + len(inline_policies)
                    })
                except Exception as e:
                    role_details.append({
                        'name': role_name,
                        'error': str(e)
                    })
            
            # Get users
            users = iam.list_users()['Users']
            user_details = []
            
            for user in users[:50]:  # Limit to avoid rate limiting
                user_name = user['UserName']
                
                try:
                    # Get attached policies
                    attached_policies = iam.list_attached_user_policies(UserName=user_name)['AttachedPolicies']
                    
                    # Get inline policies
                    inline_policies = iam.list_user_policies(UserName=user_name)['PolicyNames']
                    
                    # Get groups
                    groups = iam.list_groups_for_user(UserName=user_name)['Groups']
                    
                    # Get access keys
                    access_keys = iam.list_access_keys(UserName=user_name)['AccessKeyMetadata']
                    
                    user_details.append({
                        'name': user_name,
                        'arn': user['Arn'],
                        'created': user['CreateDate'].isoformat(),
                        'attached_policies': [{'name': p['PolicyName'], 'arn': p['PolicyArn']} for p in attached_policies],
                        'inline_policies': inline_policies,
                        'groups': [g['GroupName'] for g in groups],
                        'access_keys': [{'id': k['AccessKeyId'], 'status': k['Status'], 'created': k['CreateDate'].isoformat()} for k in access_keys],
                        'total_policies': len(attached_policies) + len(inline_policies)
                    })
                except Exception as e:
                    user_details.append({
                        'name': user_name,
                        'error': str(e)
                    })
            
            # Get custom managed policies
            policies = iam.list_policies(Scope='Local')['Policies']
            policy_details = []
            
            for policy in policies[:50]:
                policy_details.append({
                    'name': policy['PolicyName'],
                    'arn': policy['Arn'],
                    'attachment_count': policy['AttachmentCount'],
                    'created': policy['CreateDate'].isoformat()
                })
            
            self.inventory['security']['iam'] = {
                'roles': role_details,
                'users': user_details,
                'custom_policies': policy_details,
                'total_roles': len(role_details),
                'total_users': len(user_details),
                'total_custom_policies': len(policy_details)
            }
            print(f"  IAM: {len(role_details)} roles, {len(user_details)} users, {len(policy_details)} custom policies")
        except Exception as e:
            print(f"  IAM: Error - {str(e)}")
            self.inventory['security']['iam'] = {'error': str(e)}
    
    def scan_waf(self):
        try:
            wafv2 = self.session.client('wafv2')
            
            regional_acls = wafv2.list_web_acls(Scope='REGIONAL')['WebACLs']
            
            # CloudFront WAFs are in us-east-1
            cloudfront_acls = []
            if self.region == 'us-east-1':
                cloudfront_acls = wafv2.list_web_acls(Scope='CLOUDFRONT')['WebACLs']
            
            self.inventory['security']['waf'] = {
                'regional_web_acls': [{'name': acl['Name'], 'id': acl['Id']} for acl in regional_acls],
                'cloudfront_web_acls': [{'name': acl['Name'], 'id': acl['Id']} for acl in cloudfront_acls],
                'total': len(regional_acls) + len(cloudfront_acls)
            }
            print(f"  WAF: {len(regional_acls)} regional, {len(cloudfront_acls)} CloudFront ACLs")
        except Exception as e:
            print(f"  WAF: Error - {str(e)}")
            self.inventory['security']['waf'] = {'error': str(e)}
    
    def scan_security_hub(self):
        try:
            securityhub = self.session.client('securityhub')
            
            try:
                hub = securityhub.describe_hub()
                enabled = True
                hub_arn = hub['HubArn']
            except ClientError as e:
                if 'not subscribed' in str(e).lower():
                    enabled = False
                    hub_arn = None
                else:
                    raise
            
            self.inventory['security']['security_hub'] = {
                'enabled': enabled,
                'hub_arn': hub_arn
            }
            print(f"  Security Hub: {'Enabled' if enabled else 'Disabled'}")
        except Exception as e:
            print(f"  Security Hub: Error - {str(e)}")
            self.inventory['security']['security_hub'] = {'error': str(e)}
    
    def scan_cognito(self):
        try:
            cognito = self.session.client('cognito-idp')
            user_pools = cognito.list_user_pools(MaxResults=60)['UserPools']
            
            pool_details = []
            for pool in user_pools:
                pool_id = pool['Id']
                details = cognito.describe_user_pool(UserPoolId=pool_id)['UserPool']
                pool_details.append({
                    'id': pool_id,
                    'name': pool['Name'],
                    'status': details.get('Status'),
                    'estimated_users': details.get('EstimatedNumberOfUsers', 0)
                })
            
            self.inventory['security']['cognito'] = {
                'user_pools': pool_details,
                'total': len(user_pools)
            }
            print(f"  Cognito: {len(user_pools)} user pools")
        except Exception as e:
            print(f"  Cognito: Error - {str(e)}")
            self.inventory['security']['cognito'] = {'error': str(e)}
    
    def scan_kms(self):
        try:
            kms = self.session.client('kms')
            keys = kms.list_keys()['Keys']
            
            key_details = []
            for key in keys[:50]:  # Limit to avoid rate limiting
                try:
                    metadata = kms.describe_key(KeyId=key['KeyId'])['KeyMetadata']
                    if metadata['KeyManager'] == 'CUSTOMER':
                        key_details.append({
                            'id': key['KeyId'],
                            'state': metadata['KeyState'],
                            'description': metadata.get('Description', '')
                        })
                except:
                    pass
            
            self.inventory['security']['kms'] = {
                'customer_managed_keys': key_details,
                'total_keys': len(keys),
                'customer_managed_count': len(key_details)
            }
            print(f"  KMS: {len(key_details)} customer-managed keys")
        except Exception as e:
            print(f"  KMS: Error - {str(e)}")
            self.inventory['security']['kms'] = {'error': str(e)}
    
    def scan_secrets_manager(self):
        try:
            sm = self.session.client('secretsmanager')
            secrets = sm.list_secrets()['SecretList']
            
            secret_details = []
            for secret in secrets:
                secret_details.append({
                    'name': secret['Name'],
                    'arn': secret['ARN'],
                    'last_changed': secret.get('LastChangedDate', '').isoformat() if secret.get('LastChangedDate') else None
                })
            
            self.inventory['security']['secrets_manager'] = {
                'secrets': secret_details,
                'total': len(secrets)
            }
            print(f"  Secrets Manager: {len(secrets)} secrets")
        except Exception as e:
            print(f"  Secrets Manager: Error - {str(e)}")
            self.inventory['security']['secrets_manager'] = {'error': str(e)}

    # Data
    def scan_rds(self):
        try:
            rds = self.session.client('rds')
            instances = rds.describe_db_instances()['DBInstances']
            clusters = rds.describe_db_clusters()['DBClusters']
            
            instance_details = []
            for instance in instances:
                instance_details.append({
                    'id': instance['DBInstanceIdentifier'],
                    'engine': instance['Engine'],
                    'version': instance['EngineVersion'],
                    'class': instance['DBInstanceClass'],
                    'status': instance['DBInstanceStatus'],
                    'storage': instance.get('AllocatedStorage')
                })
            
            cluster_details = []
            for cluster in clusters:
                cluster_details.append({
                    'id': cluster['DBClusterIdentifier'],
                    'engine': cluster['Engine'],
                    'status': cluster['Status'],
                    'members': len(cluster.get('DBClusterMembers', []))
                })
            
            self.inventory['data']['rds'] = {
                'instances': instance_details,
                'clusters': cluster_details,
                'total_instances': len(instances),
                'total_clusters': len(clusters)
            }
            print(f"  RDS: {len(instances)} instances, {len(clusters)} clusters")
        except Exception as e:
            print(f"  RDS: Error - {str(e)}")
            self.inventory['data']['rds'] = {'error': str(e)}
    
    def scan_s3(self):
        try:
            s3 = self.session.client('s3')
            buckets = s3.list_buckets()['Buckets']
            
            bucket_details = []
            for bucket in buckets:
                bucket_name = bucket['Name']
                try:
                    # Get bucket location
                    location = s3.get_bucket_location(Bucket=bucket_name)
                    region = location['LocationConstraint'] or 'us-east-1'
                    
                    # Get bucket size (this can be slow for many buckets, so we skip it)
                    # Instead, just get versioning and encryption status
                    try:
                        versioning = s3.get_bucket_versioning(Bucket=bucket_name)
                        versioning_status = versioning.get('Status', 'Disabled')
                    except:
                        versioning_status = 'Unknown'
                    
                    try:
                        encryption = s3.get_bucket_encryption(Bucket=bucket_name)
                        encrypted = True
                    except ClientError as e:
                        if 'ServerSideEncryptionConfigurationNotFoundError' in str(e):
                            encrypted = False
                        else:
                            encrypted = 'Unknown'
                    
                    bucket_details.append({
                        'name': bucket_name,
                        'region': region,
                        'creation_date': bucket['CreationDate'].isoformat(),
                        'versioning': versioning_status,
                        'encrypted': encrypted
                    })
                except Exception as e:
                    bucket_details.append({
                        'name': bucket_name,
                        'error': str(e)
                    })
            
            self.inventory['data']['s3'] = {
                'buckets': bucket_details,
                'total': len(buckets)
            }
            print(f"  S3: {len(buckets)} buckets")
        except Exception as e:
            print(f"  S3: Error - {str(e)}")
            self.inventory['data']['s3'] = {'error': str(e)}
    
    def scan_sqs(self):
        try:
            sqs = self.session.client('sqs')
            queues = sqs.list_queues()
            queue_urls = queues.get('QueueUrls', [])
            
            queue_details = []
            for url in queue_urls:
                queue_name = url.split('/')[-1]
                attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=['ApproximateNumberOfMessages'])
                queue_details.append({
                    'name': queue_name,
                    'url': url,
                    'approx_messages': attrs['Attributes'].get('ApproximateNumberOfMessages', 0)
                })
            
            self.inventory['data']['sqs'] = {
                'queues': queue_details,
                'total': len(queue_urls)
            }
            print(f"  SQS: {len(queue_urls)} queues")
        except Exception as e:
            print(f"  SQS: Error - {str(e)}")
            self.inventory['data']['sqs'] = {'error': str(e)}
    
    def scan_backup(self):
        try:
            backup = self.session.client('backup')
            plans = backup.list_backup_plans()['BackupPlansList']
            vaults = backup.list_backup_vaults()['BackupVaultList']
            
            self.inventory['data']['backup'] = {
                'backup_plans': [{'name': p['BackupPlanName'], 'id': p['BackupPlanId']} for p in plans],
                'backup_vaults': [{'name': v['BackupVaultName']} for v in vaults],
                'total_plans': len(plans),
                'total_vaults': len(vaults)
            }
            print(f"  Backup: {len(plans)} plans, {len(vaults)} vaults")
        except Exception as e:
            print(f"  Backup: Error - {str(e)}")
            self.inventory['data']['backup'] = {'error': str(e)}
    
    # Observability
    def scan_cloudwatch(self):
        try:
            cw = self.session.client('cloudwatch')
            logs = self.session.client('logs')
            
            alarms = cw.describe_alarms()['MetricAlarms']
            log_groups = logs.describe_log_groups()['logGroups']
            
            self.inventory['observability']['cloudwatch'] = {
                'alarms': [{'name': a['AlarmName'], 'state': a['StateValue']} for a in alarms],
                'log_groups': [{'name': lg['logGroupName'], 'retention': lg.get('retentionInDays')} for lg in log_groups[:50]],
                'total_alarms': len(alarms),
                'total_log_groups': len(log_groups)
            }
            print(f"  CloudWatch: {len(alarms)} alarms, {len(log_groups)} log groups")
        except Exception as e:
            print(f"  CloudWatch: Error - {str(e)}")
            self.inventory['observability']['cloudwatch'] = {'error': str(e)}
    
    def scan_xray(self):
        try:
            xray = self.session.client('xray')
            
            # Check if X-Ray is being used by looking for sampling rules
            rules = xray.get_sampling_rules()['SamplingRuleRecords']
            
            self.inventory['observability']['xray'] = {
                'sampling_rules': [{'name': r['SamplingRule']['RuleName']} for r in rules],
                'total_rules': len(rules),
                'enabled': len(rules) > 0
            }
            print(f"  X-Ray: {len(rules)} sampling rules")
        except Exception as e:
            print(f"  X-Ray: Error - {str(e)}")
            self.inventory['observability']['xray'] = {'error': str(e)}
    
    def scan_config(self):
        try:
            config = self.session.client('config')
            
            recorders = config.describe_configuration_recorders()['ConfigurationRecorders']
            rules = config.describe_config_rules()['ConfigRules']
            
            self.inventory['observability']['config'] = {
                'recorders': [{'name': r['name'], 'recording': r.get('recording', False)} for r in recorders],
                'rules': [{'name': r['ConfigRuleName'], 'state': r.get('ConfigRuleState')} for r in rules],
                'total_recorders': len(recorders),
                'total_rules': len(rules)
            }
            print(f"  Config: {len(recorders)} recorders, {len(rules)} rules")
        except Exception as e:
            print(f"  Config: Error - {str(e)}")
            self.inventory['observability']['config'] = {'error': str(e)}
    
    def scan_systems_manager(self):
        try:
            ssm = self.session.client('ssm')
            
            parameters = ssm.describe_parameters()['Parameters']
            documents = ssm.list_documents(Filters=[{'Key': 'Owner', 'Values': ['Self']}])['DocumentIdentifiers']
            
            self.inventory['observability']['systems_manager'] = {
                'parameters': [{'name': p['Name'], 'type': p['Type']} for p in parameters[:50]],
                'custom_documents': [{'name': d['Name']} for d in documents],
                'total_parameters': len(parameters),
                'total_custom_documents': len(documents)
            }
            print(f"  Systems Manager: {len(parameters)} parameters, {len(documents)} custom documents")
        except Exception as e:
            print(f"  Systems Manager: Error - {str(e)}")
            self.inventory['observability']['systems_manager'] = {'error': str(e)}
    
    # Helper methods
    def _get_name_tag(self, resource):
        """Extract Name tag from resource"""
        tags = resource.get('Tags', [])
        for tag in tags:
            if tag['Key'] == 'Name':
                return tag['Value']
        return None
    
    def save_to_file(self, filename='aws_inventory.json'):
        """Save inventory to JSON file"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.inventory, f, indent=2, default=str)
        print(f"\n✓ Inventory saved to {filename}")
    
    def print_summary(self):
        """Print a human-readable summary"""
        print("\n" + "="*60)
        print("AWS RESOURCE INVENTORY SUMMARY")
        print("="*60)
        
        for category, services in self.inventory.items():
            if category == 'metadata':
                continue
            
            print(f"\n{category.upper().replace('_', ' ')}:")
            for service, data in services.items():
                if isinstance(data, dict) and 'error' not in data:
                    if 'total' in data:
                        print(f"  • {service}: {data['total']} resources")
                    elif service == 'vpc':
                        print(f"  • {service}: {len(data.get('vpcs', []))} VPCs")
                    elif service == 'security_hub':
                        print(f"  • {service}: {'Enabled' if data.get('enabled') else 'Disabled'}")
                    else:
                        print(f"  • {service}: configured")
                elif isinstance(data, dict) and 'error' in data:
                    print(f"  • {service}: Error accessing")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='AWS Resource Inventory Tool')
    parser.add_argument('--region', default='us-east-1', help='AWS region (default: us-east-1)')
    parser.add_argument('--profile', help='AWS CLI profile name (default: uses default profile or environment credentials)')
    parser.add_argument('--output', default='aws_inventory.json', help='Output file (default: aws_inventory.json)')
    parser.add_argument('--no-summary', action='store_true', help='Skip printing summary')
    parser.add_argument('--check-best-practices', action='store_true', help='Run best practices analysis')
    parser.add_argument('--best-practices-output', default='aws_best_practices_report.json', help='Best practices report file')
    parser.add_argument('--generate-dashboard', action='store_true', help='Generate HTML dashboard')
    parser.add_argument('--dashboard-output', default='aws_dashboard.html', help='Dashboard HTML file')
    parser.add_argument('--use-billing', action='store_true', help='Discover services from billing data (only scan services with costs)')
    parser.add_argument('--billing-lookback-days', type=int, default=30, help='Days of billing history to analyze (default: 30)')
    
    args = parser.parse_args()
    
    try:
        services_filter = None
        
        # Discover services from billing if requested
        if args.use_billing:
            try:
                from aws_billing_discovery import BillingServiceDiscovery
                
                print("="*60)
                print("DISCOVERING SERVICES FROM BILLING DATA")
                print("="*60)
                
                discovery = BillingServiceDiscovery(profile=args.profile, lookback_days=args.billing_lookback_days)
                discovery.discover_services()
                discovery.print_report()
                
                services_filter = discovery.get_services_to_scan()
                
                if services_filter:
                    print(f"\n✓ Will scan {len(services_filter)} services based on billing data")
                else:
                    print("\n⚠️  No services found in billing. Scanning all services.")
                    services_filter = None
                
                print("="*60 + "\n")
                
            except ImportError:
                print("\n❌ Error: aws_billing_discovery.py not found")
                print("Continuing with full scan...")
            except Exception as e:
                print(f"\n⚠️  Warning: Could not access billing data: {str(e)}")
                print("Continuing with full scan...")
        
        inventory = AWSInventory(region=args.region, profile=args.profile, services_filter=services_filter)
        inventory.scan_all()
        inventory.save_to_file(args.output)
        
        if not args.no_summary:
            inventory.print_summary()
        
        print(f"\n✓ Complete! Check {args.output} for full details.")
        
        # Run best practices analysis if requested
        if args.check_best_practices:
            try:
                from aws_best_practices import BestPracticesAnalyzer
                
                print("\n" + "="*60)
                analyzer = BestPracticesAnalyzer(inventory.inventory)
                analyzer.analyze_all()
                
                report = analyzer.generate_report()
                
                with open(args.best_practices_output, 'w', encoding='utf-8') as f:
                    json.dump(report, f, indent=2)
                
                analyzer.print_report()
                
                print(f"\n✓ Best practices report saved to {args.best_practices_output}")
                
            except ImportError:
                print("\n❌ Error: aws_best_practices.py not found")
                print("Make sure aws_best_practices.py is in the same directory")
        
        # Generate dashboard if requested
        if args.generate_dashboard:
            try:
                from generate_dashboard import generate_dashboard
                
                best_practices_file = args.best_practices_output if args.check_best_practices else None
                generate_dashboard(args.output, best_practices_file, args.dashboard_output)
                
                import os
                abs_path = os.path.abspath(args.dashboard_output)
                print(f"\n🌐 Open dashboard in browser: file://{abs_path}")
                
            except ImportError:
                print("\n❌ Error: generate_dashboard.py not found")
                print("Make sure generate_dashboard.py is in the same directory")
        
    except NoCredentialsError:
        print("\n❌ Error: AWS credentials not found.")
        print("Please configure your AWS credentials using:")
        print("  - AWS CLI: aws configure")
        print("  - Environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY")
        print("  - IAM role (if running on EC2)")
    except Exception as e:
        print(f"\n❌ Error: {str(e)}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()