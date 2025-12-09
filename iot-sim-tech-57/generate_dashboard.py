#!/usr/bin/env python3
"""
AWS Dashboard Generator
Creates an interactive HTML dashboard from inventory and best practices reports
"""

import json
import argparse
from datetime import datetime


def generate_service_table(service, data, category):
    """Generate HTML table for a specific service"""
    
    html = f"""
        <div class="card">
            <h2>{service.upper()}</h2>
"""
    
    # EC2 Instances
    if service == 'ec2' and 'instances' in data:
        instances = data.get('instances', [])
        eips = data.get('elastic_ips', [])
        
        if instances:
            html += """
            <h3 style="margin-top: 1rem; color: #555;">Instances</h3>
            <table>
                <thead>
                    <tr>
                        <th>Instance ID</th>
                        <th>Name</th>
                        <th>Type</th>
                        <th>State</th>
                    </tr>
                </thead>
                <tbody>
"""
            for instance in instances:
                state_color = '#27ae60' if instance.get('state') == 'running' else '#95a5a6'
                html += f"""
                    <tr>
                        <td><code>{instance.get('id', 'N/A')}</code></td>
                        <td>{instance.get('name') or '<em>Unnamed</em>'}</td>
                        <td>{instance.get('type', 'N/A')}</td>
                        <td><span style="color: {state_color}; font-weight: bold;">{instance.get('state', 'N/A')}</span></td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
        
        if eips:
            html += """
            <h3 style="margin-top: 1.5rem; color: #555;">Elastic IPs</h3>
            <table>
                <thead>
                    <tr>
                        <th>Public IP</th>
                        <th>Allocation ID</th>
                        <th>Status</th>
                        <th>Associated With</th>
                    </tr>
                </thead>
                <tbody>
"""
            for eip in eips:
                status = '✅ Associated' if eip.get('associated') else '⚠️ Unassociated'
                status_color = '#27ae60' if eip.get('associated') else '#e74c3c'
                html += f"""
                    <tr>
                        <td><code>{eip.get('public_ip', 'N/A')}</code></td>
                        <td><code>{eip.get('allocation_id', 'N/A')}</code></td>
                        <td><span style="color: {status_color}; font-weight: bold;">{status}</span></td>
                        <td>{eip.get('instance_id') or eip.get('network_interface_id') or '<em>None</em>'}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # RDS
    elif service == 'rds':
        instances = data.get('instances', [])
        clusters = data.get('clusters', [])
        
        if instances:
            html += """
            <h3 style="margin-top: 1rem; color: #555;">DB Instances</h3>
            <table>
                <thead>
                    <tr>
                        <th>Instance ID</th>
                        <th>Engine</th>
                        <th>Version</th>
                        <th>Class</th>
                        <th>Status</th>
                        <th>Storage (GB)</th>
                    </tr>
                </thead>
                <tbody>
"""
            for instance in instances:
                html += f"""
                    <tr>
                        <td><code>{instance.get('id', 'N/A')}</code></td>
                        <td>{instance.get('engine', 'N/A')}</td>
                        <td>{instance.get('version', 'N/A')}</td>
                        <td>{instance.get('class', 'N/A')}</td>
                        <td>{instance.get('status', 'N/A')}</td>
                        <td>{instance.get('storage', 'N/A')}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
        
        if clusters:
            html += """
            <h3 style="margin-top: 1.5rem; color: #555;">DB Clusters</h3>
            <table>
                <thead>
                    <tr>
                        <th>Cluster ID</th>
                        <th>Engine</th>
                        <th>Status</th>
                        <th>Members</th>
                    </tr>
                </thead>
                <tbody>
"""
            for cluster in clusters:
                html += f"""
                    <tr>
                        <td><code>{cluster.get('id', 'N/A')}</code></td>
                        <td>{cluster.get('engine', 'N/A')}</td>
                        <td>{cluster.get('status', 'N/A')}</td>
                        <td>{cluster.get('members', 0)}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # S3
    elif service == 's3' and 'buckets' in data:
        buckets = data.get('buckets', [])
        if buckets:
            html += """
            <table>
                <thead>
                    <tr>
                        <th>Bucket Name</th>
                        <th>Region</th>
                        <th>Versioning</th>
                        <th>Encrypted</th>
                        <th>Created</th>
                    </tr>
                </thead>
                <tbody>
"""
            for bucket in buckets:
                if 'error' in bucket:
                    continue
                encrypted_icon = '✅' if bucket.get('encrypted') == True else '❌'
                versioning_icon = '✅' if bucket.get('versioning') == 'Enabled' else '⚠️'
                html += f"""
                    <tr>
                        <td><code>{bucket.get('name', 'N/A')}</code></td>
                        <td>{bucket.get('region', 'N/A')}</td>
                        <td>{versioning_icon} {bucket.get('versioning', 'N/A')}</td>
                        <td>{encrypted_icon} {str(bucket.get('encrypted', 'N/A'))}</td>
                        <td>{bucket.get('creation_date', 'N/A')[:10]}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # VPC
    elif service == 'vpc':
        vpcs = data.get('vpcs', [])
        subnets = data.get('subnets', [])
        security_groups = data.get('security_groups', [])
        
        if vpcs:
            html += """
            <h3 style="margin-top: 1rem; color: #555;">VPCs</h3>
            <table>
                <thead>
                    <tr>
                        <th>VPC ID</th>
                        <th>Name</th>
                        <th>CIDR Block</th>
                    </tr>
                </thead>
                <tbody>
"""
            for vpc in vpcs:
                html += f"""
                    <tr>
                        <td><code>{vpc.get('id', 'N/A')}</code></td>
                        <td>{vpc.get('name') or '<em>Unnamed</em>'}</td>
                        <td>{vpc.get('cidr', 'N/A')}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
        
        if subnets and len(subnets) <= 20:  # Only show if not too many
            html += """
            <h3 style="margin-top: 1.5rem; color: #555;">Subnets</h3>
            <table>
                <thead>
                    <tr>
                        <th>Subnet ID</th>
                        <th>VPC</th>
                        <th>CIDR</th>
                        <th>AZ</th>
                    </tr>
                </thead>
                <tbody>
"""
            for subnet in subnets[:20]:
                html += f"""
                    <tr>
                        <td><code>{subnet.get('id', 'N/A')}</code></td>
                        <td><code>{subnet.get('vpc', 'N/A')}</code></td>
                        <td>{subnet.get('cidr', 'N/A')}</td>
                        <td>{subnet.get('az', 'N/A')}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # IAM
    elif service == 'iam':
        users = data.get('users', [])
        roles = data.get('roles', [])
        
        if users:
            html += """
            <h3 style="margin-top: 1rem; color: #555;">IAM Users</h3>
            <table>
                <thead>
                    <tr>
                        <th>User Name</th>
                        <th>Policies</th>
                        <th>Groups</th>
                        <th>Access Keys</th>
                        <th>Created</th>
                    </tr>
                </thead>
                <tbody>
"""
            for user in users:
                if 'error' in user:
                    continue
                access_keys = user.get('access_keys', [])
                active_keys = len([k for k in access_keys if k.get('status') == 'Active'])
                html += f"""
                    <tr>
                        <td><code>{user.get('name', 'N/A')}</code></td>
                        <td>{user.get('total_policies', 0)}</td>
                        <td>{len(user.get('groups', []))}</td>
                        <td>{active_keys} active</td>
                        <td>{user.get('created', 'N/A')[:10]}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
        
        if roles and len(roles) <= 30:
            html += """
            <h3 style="margin-top: 1.5rem; color: #555;">IAM Roles (Custom)</h3>
            <table>
                <thead>
                    <tr>
                        <th>Role Name</th>
                        <th>Attached Policies</th>
                        <th>Inline Policies</th>
                        <th>Created</th>
                    </tr>
                </thead>
                <tbody>
"""
            for role in roles[:30]:
                if 'error' in role:
                    continue
                html += f"""
                    <tr>
                        <td><code>{role.get('name', 'N/A')}</code></td>
                        <td>{len(role.get('attached_policies', []))}</td>
                        <td>{len(role.get('inline_policies', []))}</td>
                        <td>{role.get('created', 'N/A')[:10]}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # SQS
    elif service == 'sqs' and 'queues' in data:
        queues = data.get('queues', [])
        if queues:
            html += """
            <table>
                <thead>
                    <tr>
                        <th>Queue Name</th>
                        <th>Approx. Messages</th>
                    </tr>
                </thead>
                <tbody>
"""
            for queue in queues:
                html += f"""
                    <tr>
                        <td><code>{queue.get('name', 'N/A')}</code></td>
                        <td>{queue.get('approx_messages', 0)}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # ELB
    elif service == 'elb':
        albs = data.get('application_load_balancers', [])
        classic = data.get('classic_load_balancers', [])
        
        if albs:
            html += """
            <h3 style="margin-top: 1rem; color: #555;">Application/Network Load Balancers</h3>
            <table>
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>DNS Name</th>
                        <th>Scheme</th>
                    </tr>
                </thead>
                <tbody>
"""
            for lb in albs:
                html += f"""
                    <tr>
                        <td><code>{lb.get('name', 'N/A')}</code></td>
                        <td><code>{lb.get('dns', 'N/A')}</code></td>
                        <td>{lb.get('scheme', 'N/A')}</td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
        
        if classic:
            html += """
            <h3 style="margin-top: 1.5rem; color: #555;">Classic Load Balancers</h3>
            <table>
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>DNS Name</th>
                    </tr>
                </thead>
                <tbody>
"""
            for lb in classic:
                html += f"""
                    <tr>
                        <td><code>{lb.get('name', 'N/A')}</code></td>
                        <td><code>{lb.get('dns', 'N/A')}</code></td>
                    </tr>
"""
            html += """
                </tbody>
            </table>
"""
    
    # Generic handling for other services with simple lists
    else:
        # Try to display any list data generically
        for key, value in data.items():
            if isinstance(value, list) and len(value) > 0 and len(value) <= 50:
                if isinstance(value[0], dict):
                    html += f"""
            <h3 style="margin-top: 1rem; color: #555;">{key.replace('_', ' ').title()}</h3>
            <div style="max-height: 300px; overflow-y: auto;">
                <pre style="background: #f8f9fa; padding: 1rem; border-radius: 4px; font-size: 0.85rem;">{json.dumps(value, indent=2, default=str)}</pre>
            </div>
"""
    
    html += """
        </div>
"""
    
    return html


def generate_dashboard(inventory_file, best_practices_file, output_file):
    """Generate HTML dashboard from JSON reports"""
    
    # Load data
    with open(inventory_file, 'r', encoding='utf-8') as f:
        inventory = json.load(f)
    
    best_practices = None
    if best_practices_file:
        try:
            with open(best_practices_file, 'r', encoding='utf-8') as f:
                best_practices = json.load(f)
        except FileNotFoundError:
            print(f"Warning: Best practices file '{best_practices_file}' not found. Generating inventory-only dashboard.")
    
    # Extract data
    metadata = inventory.get('metadata', {})
    scan_time = metadata.get('scan_time', 'Unknown')
    region = metadata.get('region', 'Unknown')
    account_id = metadata.get('account_id', 'Unknown')
    profile = metadata.get('profile', 'default')
    
    # Count resources by category
    resource_counts = {}
    for category, services in inventory.items():
        if category == 'metadata':
            continue
        
        total = 0
        for service, data in services.items():
            if isinstance(data, dict) and 'error' not in data:
                # Try different counting strategies
                if 'total' in data:
                    total += data.get('total', 0)
                elif 'total_zones' in data:
                    total += data.get('total_zones', 0)
                elif 'total_plans' in data:
                    total += data.get('total_plans', 0)
                elif 'total_vaults' in data:
                    total += data.get('total_vaults', 0)
                elif 'total_alarms' in data:
                    total += data.get('total_alarms', 0)
                elif 'total_log_groups' in data:
                    total += data.get('total_log_groups', 0)
                elif 'total_rules' in data:
                    total += data.get('total_rules', 0)
                elif 'total_recorders' in data:
                    total += data.get('total_recorders', 0)
                elif 'total_parameters' in data:
                    total += data.get('total_parameters', 0)
                elif 'total_users' in data:
                    total += data.get('total_users', 0) + data.get('total_roles', 0)
                elif service == 'vpc':
                    total += len(data.get('vpcs', []))
                elif 'buckets' in data:
                    total += len(data.get('buckets', []))
                elif 'queues' in data:
                    total += len(data.get('queues', []))
                elif 'secrets' in data:
                    total += len(data.get('secrets', []))
                elif 'user_pools' in data:
                    total += len(data.get('user_pools', []))
                elif 'customer_managed_keys' in data:
                    total += len(data.get('customer_managed_keys', []))
        
        resource_counts[category] = total
    
    # Generate HTML
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AWS Resource Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: #f5f7fa;
            color: #2c3e50;
            line-height: 1.6;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 2rem;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        
        .header h1 {{
            font-size: 2rem;
            margin-bottom: 0.5rem;
        }}
        
        .header .meta {{
            opacity: 0.9;
            font-size: 0.9rem;
            margin-top: 0.5rem;
        }}
        
        .header .meta span {{
            display: inline-block;
            padding: 0.25rem 0.5rem;
            background: rgba(255, 255, 255, 0.1);
            border-radius: 4px;
            margin: 0.25rem;
        }}
        
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            padding: 2rem;
        }}
        
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }}
        
        .card {{
            background: white;
            border-radius: 8px;
            padding: 1.5rem;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
            transition: transform 0.2s, box-shadow 0.2s;
        }}
        
        .card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        }}
        
        .card h2 {{
            font-size: 1.2rem;
            margin-bottom: 1rem;
            color: #667eea;
            border-bottom: 2px solid #f0f0f0;
            padding-bottom: 0.5rem;
        }}
        
        .stat {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.75rem 0;
            border-bottom: 1px solid #f0f0f0;
        }}
        
        .stat:last-child {{
            border-bottom: none;
        }}
        
        .stat-label {{
            font-weight: 500;
            color: #555;
        }}
        
        .stat-value {{
            font-size: 1.5rem;
            font-weight: bold;
            color: #667eea;
        }}
        
        .severity-badge {{
            display: inline-block;
            padding: 0.25rem 0.75rem;
            border-radius: 12px;
            font-size: 0.75rem;
            font-weight: bold;
            text-transform: uppercase;
        }}
        
        .severity-critical {{
            background: #fee;
            color: #c00;
        }}
        
        .severity-high {{
            background: #ffe8e8;
            color: #d63031;
        }}
        
        .severity-medium {{
            background: #fff3e0;
            color: #f39c12;
        }}
        
        .severity-low {{
            background: #e3f2fd;
            color: #2196f3;
        }}
        
        .severity-info {{
            background: #f0f0f0;
            color: #666;
        }}
        
        .chart-container {{
            position: relative;
            height: 300px;
            margin-top: 1rem;
        }}
        
        .findings-list {{
            max-height: 400px;
            overflow-y: auto;
        }}
        
        .finding {{
            padding: 1rem;
            margin-bottom: 0.75rem;
            border-left: 4px solid #667eea;
            background: #f8f9fa;
            border-radius: 4px;
        }}
        
        .finding-title {{
            font-weight: bold;
            margin-bottom: 0.5rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        
        .finding-description {{
            color: #666;
            font-size: 0.9rem;
            margin-bottom: 0.5rem;
        }}
        
        .finding-resource {{
            font-family: monospace;
            background: #fff;
            padding: 0.25rem 0.5rem;
            border-radius: 3px;
            font-size: 0.85rem;
            display: inline-block;
            margin-top: 0.25rem;
        }}
        
        .finding-recommendation {{
            color: #27ae60;
            font-size: 0.85rem;
            margin-top: 0.5rem;
            padding-left: 1rem;
            border-left: 2px solid #27ae60;
        }}
        
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        
        .summary-card {{
            background: white;
            padding: 1.5rem;
            border-radius: 8px;
            text-align: center;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        }}
        
        .summary-card .number {{
            font-size: 2.5rem;
            font-weight: bold;
            color: #667eea;
            margin-bottom: 0.5rem;
        }}
        
        .summary-card .label {{
            color: #666;
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        
        .tab-container {{
            margin-bottom: 2rem;
        }}
        
        .tabs {{
            display: flex;
            gap: 0.5rem;
            margin-bottom: 1rem;
            border-bottom: 2px solid #e0e0e0;
        }}
        
        .tab {{
            padding: 0.75rem 1.5rem;
            background: none;
            border: none;
            cursor: pointer;
            font-size: 1rem;
            color: #666;
            border-bottom: 3px solid transparent;
            transition: all 0.2s;
        }}
        
        .tab:hover {{
            color: #667eea;
        }}
        
        .tab.active {{
            color: #667eea;
            border-bottom-color: #667eea;
            font-weight: bold;
        }}
        
        .tab-content {{
            display: none;
        }}
        
        .tab-content.active {{
            display: block;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
            font-size: 0.9rem;
        }}
        
        th, td {{
            padding: 0.75rem;
            text-align: left;
            border-bottom: 1px solid #e0e0e0;
        }}
        
        th {{
            background: #f8f9fa;
            font-weight: bold;
            color: #667eea;
            position: sticky;
            top: 0;
        }}
        
        tbody tr:hover {{
            background: #f8f9fa;
        }}
        
        code {{
            background: #f0f0f0;
            padding: 0.2rem 0.4rem;
            border-radius: 3px;
            font-family: 'Monaco', 'Courier New', monospace;
            font-size: 0.85em;
        }}
        
        h3 {{
            font-size: 1rem;
            color: #555;
            margin-top: 1.5rem;
            margin-bottom: 0.5rem;
        }}
        
        .no-data {{
            text-align: center;
            padding: 2rem;
            color: #999;
            font-style: italic;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 AWS Resource Dashboard</h1>
        <div class="meta">
            <span>Account: {account_id}</span> | 
            <span>Profile: {profile}</span> | 
            <span>Region: {region}</span> | 
            <span>Scan Time: {scan_time}</span>
        </div>
    </div>
    
    <div class="container">
"""
    
    # Add summary cards
    if best_practices:
        summary = best_practices.get('summary', {})
        total_findings = summary.get('total_findings', 0)
        by_severity = summary.get('by_severity', {})
        
        html += """
        <div class="summary-grid">
            <div class="summary-card">
                <div class="number">{}</div>
                <div class="label">Total Findings</div>
            </div>
            <div class="summary-card">
                <div class="number" style="color: #c00;">{}</div>
                <div class="label">Critical</div>
            </div>
            <div class="summary-card">
                <div class="number" style="color: #d63031;">{}</div>
                <div class="label">High</div>
            </div>
            <div class="summary-card">
                <div class="number" style="color: #f39c12;">{}</div>
                <div class="label">Medium</div>
            </div>
            <div class="summary-card">
                <div class="number" style="color: #2196f3;">{}</div>
                <div class="label">Low</div>
            </div>
        </div>
        """.format(
            total_findings,
            by_severity.get('CRITICAL', 0),
            by_severity.get('HIGH', 0),
            by_severity.get('MEDIUM', 0),
            by_severity.get('LOW', 0)
        )
    
    # Resource overview
    html += """
        <div class="grid">
            <div class="card">
                <h2>📊 Resources by Category</h2>
                <div class="chart-container">
                    <canvas id="categoryChart"></canvas>
                </div>
            </div>
"""
    
    # Add detailed resource counts
    for category, count in resource_counts.items():
        category_name = category.replace('_', ' ').title()
        html += f"""
            <div class="card">
                <h2>{category_name}</h2>
"""
        
        services = inventory.get(category, {})
        for service, data in services.items():
            if isinstance(data, dict) and 'error' not in data:
                service_count = 0
                
                # Smart counting based on data structure
                if 'total' in data:
                    service_count = data.get('total', 0)
                elif 'total_zones' in data:
                    service_count = data.get('total_zones', 0)
                elif 'total_plans' in data:
                    service_count = data.get('total_plans', 0) + data.get('total_vaults', 0)
                elif 'total_alarms' in data:
                    service_count = data.get('total_alarms', 0)
                elif 'total_log_groups' in data:
                    service_count = data.get('total_log_groups', 0)
                elif 'total_rules' in data:
                    service_count = data.get('total_rules', 0)
                elif 'total_recorders' in data:
                    service_count = data.get('total_recorders', 0) + data.get('total_rules', 0)
                elif 'total_parameters' in data:
                    service_count = data.get('total_parameters', 0)
                elif 'total_users' in data:
                    service_count = data.get('total_users', 0) + data.get('total_roles', 0)
                elif service == 'vpc':
                    service_count = len(data.get('vpcs', []))
                elif 'buckets' in data:
                    service_count = len(data.get('buckets', []))
                elif 'queues' in data:
                    service_count = len(data.get('queues', []))
                elif 'secrets' in data:
                    service_count = len(data.get('secrets', []))
                elif 'user_pools' in data:
                    service_count = len(data.get('user_pools', []))
                elif 'customer_managed_keys' in data:
                    service_count = len(data.get('customer_managed_keys', []))
                elif 'enabled' in data:
                    service_count = 1 if data.get('enabled') else 0
                
                html += f"""
                <div class="stat">
                    <span class="stat-label">{service.upper()}</span>
                    <span class="stat-value">{service_count}</span>
                </div>
"""
        
        html += """
            </div>
"""
    
    html += """
        </div>
"""
    
    # Detailed Resources Section
    html += """
        <h2 style="margin: 2rem 0 1rem 0; font-size: 1.5rem; color: #667eea;">📋 Detailed Resources</h2>
"""
    
    # Add detailed resource tables for each category
    for category, services in inventory.items():
        if category == 'metadata':
            continue
        
        category_name = category.replace('_', ' ').title()
        
        for service, data in services.items():
            if isinstance(data, dict) and 'error' not in data:
                html += generate_service_table(service, data, category_name)
    
    # Best practices findings
    if best_practices:
        findings = best_practices.get('findings', [])
        
        html += """
        <div class="card">
            <h2>⚠️ Best Practices Findings</h2>
            
            <div class="tab-container">
                <div class="tabs">
                    <button class="tab active" onclick="showTab('all')">All</button>
                    <button class="tab" onclick="showTab('critical')">Critical</button>
                    <button class="tab" onclick="showTab('high')">High</button>
                    <button class="tab" onclick="showTab('medium')">Medium</button>
                    <button class="tab" onclick="showTab('low')">Low</button>
                </div>
                
                <div id="all" class="tab-content active">
                    <div class="findings-list">
"""
        
        for finding in findings:
            severity = finding.get('severity', 'INFO').lower()
            html += f"""
                        <div class="finding">
                            <div class="finding-title">
                                <span>[{finding.get('service', 'Unknown')}] {finding.get('title', 'No title')}</span>
                                <span class="severity-badge severity-{severity}">{finding.get('severity', 'INFO')}</span>
                            </div>
                            <div class="finding-description">{finding.get('description', '')}</div>
"""
            if finding.get('resource'):
                html += f"""
                            <div class="finding-resource">Resource: {finding.get('resource')}</div>
"""
            if finding.get('recommendation'):
                html += f"""
                            <div class="finding-recommendation">💡 {finding.get('recommendation')}</div>
"""
            html += """
                        </div>
"""
        
        html += """
                    </div>
                </div>
"""
        
        # Add filtered tabs
        for severity_filter in ['critical', 'high', 'medium', 'low']:
            filtered = [f for f in findings if f.get('severity', '').lower() == severity_filter]
            html += f"""
                <div id="{severity_filter}" class="tab-content">
                    <div class="findings-list">
"""
            if filtered:
                for finding in filtered:
                    severity = finding.get('severity', 'INFO').lower()
                    html += f"""
                        <div class="finding">
                            <div class="finding-title">
                                <span>[{finding.get('service', 'Unknown')}] {finding.get('title', 'No title')}</span>
                                <span class="severity-badge severity-{severity}">{finding.get('severity', 'INFO')}</span>
                            </div>
                            <div class="finding-description">{finding.get('description', '')}</div>
"""
                    if finding.get('resource'):
                        html += f"""
                            <div class="finding-resource">Resource: {finding.get('resource')}</div>
"""
                    if finding.get('recommendation'):
                        html += f"""
                            <div class="finding-recommendation">💡 {finding.get('recommendation')}</div>
"""
                    html += """
                        </div>
"""
            else:
                html += f"""
                        <div class="no-data">No {severity_filter} severity findings</div>
"""
            
            html += """
                    </div>
                </div>
"""
        
        html += """
            </div>
        </div>
"""
    
    # JavaScript for charts and interactivity
    category_labels = list(resource_counts.keys())
    category_values = list(resource_counts.values())
    
    html += f"""
    </div>
    
    <script>
        // Category chart
        const ctx = document.getElementById('categoryChart');
        new Chart(ctx, {{
            type: 'doughnut',
            data: {{
                labels: {json.dumps([c.replace('_', ' ').title() for c in category_labels])},
                datasets: [{{
                    data: {json.dumps(category_values)},
                    backgroundColor: [
                        '#667eea',
                        '#764ba2',
                        '#f093fb',
                        '#4facfe',
                        '#43e97b',
                        '#fa709a'
                    ],
                    borderWidth: 2,
                    borderColor: '#fff'
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{
                    legend: {{
                        position: 'bottom'
                    }}
                }}
            }}
        }});
        
        // Tab switching
        function showTab(tabName) {{
            // Hide all tabs
            document.querySelectorAll('.tab-content').forEach(content => {{
                content.classList.remove('active');
            }});
            
            // Remove active from all tab buttons
            document.querySelectorAll('.tab').forEach(tab => {{
                tab.classList.remove('active');
            }});
            
            // Show selected tab
            document.getElementById(tabName).classList.add('active');
            
            // Activate button
            event.target.classList.add('active');
        }}
    </script>
</body>
</html>
"""
    
    # Write to file with UTF-8 encoding (for Windows compatibility)
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html)
    
    print(f"✓ Dashboard generated: {output_file}")
    print(f"  Open it in your browser: file://{output_file}")


def main():
    parser = argparse.ArgumentParser(description='Generate AWS Dashboard')
    parser.add_argument('--inventory', default='aws_inventory.json', help='Inventory JSON file')
    parser.add_argument('--best-practices', default='aws_best_practices_report.json', help='Best practices report JSON file')
    parser.add_argument('--output', default='aws_dashboard.html', help='Output HTML file')
    
    args = parser.parse_args()
    
    try:
        generate_dashboard(args.inventory, args.best_practices, args.output)
    except FileNotFoundError as e:
        print(f"❌ Error: {e}")
        print("Run aws_inventory.py first to generate the required files")
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()