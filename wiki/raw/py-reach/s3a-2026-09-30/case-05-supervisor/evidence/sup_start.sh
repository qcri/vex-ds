#!/bin/bash
# Start the REAL Home Assistant Supervisor from the clone (python -m supervisor).
cd /home/lab/sup_run
export SUPERVISOR_SHARE=/home/lab/sup_share SUPERVISOR_NAME=hassio_supervisor SUPERVISOR_MACHINE=qemux86-64
export PYTHONPATH=/home/lab/src/supervisor
setsid /home/lab/v_supervisor/bin/python -m supervisor > /home/lab/sup.log 2>&1 < /dev/null &
echo $! > /home/lab/sup.pid
