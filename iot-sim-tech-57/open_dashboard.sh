#!/bin/bash
# Helper script to open the AWS dashboard

DASHBOARD="aws_dashboard.html"

if [ ! -f "$DASHBOARD" ]; then
    echo "❌ Dashboard not found: $DASHBOARD"
    echo "Run: python aws_inventory.py --check-best-practices --generate-dashboard"
    exit 1
fi

echo "🌐 Opening AWS Dashboard..."
echo "File: $(pwd)/$DASHBOARD"

# Open in default browser
if [[ "$OSTYPE" == "darwin"* ]]; then
    # macOS
    open "$DASHBOARD"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    # Linux
    xdg-open "$DASHBOARD"
elif [[ "$OSTYPE" == "msys" || "$OSTYPE" == "win32" ]]; then
    # Windows
    start "$DASHBOARD"
else
    echo "Please open this file in your browser:"
    echo "file://$(pwd)/$DASHBOARD"
fi

echo "✓ Dashboard opened!"