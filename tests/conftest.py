import os
import sys

# Make the detection/ modules importable as top-level (ip_intel, firewall,
# detection_server), the same way the application runs them.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detection"))
