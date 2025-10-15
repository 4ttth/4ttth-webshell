#!/bin/bash

# Load environment variables from config file
set -a
source /opt/webshell/config.env
set +a

# Activate virtual environment if you're using one
# source /opt/webshell/venv/bin/activate

# Start the application with gunicorn
exec gunicorn \
    --worker-class eventlet \
    --workers 1 \
    --bind 0.0.0.0:5000 \
    --log-file /opt/webshell/logs/gunicorn.log \
    --log-level info \
    --capture-output \
    --access-logfile /opt/webshell/logs/access.log \
    --error-logfile /opt/webshell/logs/error.log \
    "app:app"
