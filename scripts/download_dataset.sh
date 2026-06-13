#!/usr/bin/env bash
#
# Helper script for obtaining the CICIDS2017 dataset.
#
# The dataset is NOT downloaded automatically by this script because:
#   - The official UNB host and Kaggle both require either a browser
#     session or API credentials (no anonymous direct-download URL).
#   - The full dataset (8 CSVs) is several GB.
#
# This script just prints instructions and creates the expected data/
# directory structure. Run it once, then manually place the CSVs.

set -e

DATA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/data"
mkdir -p "$DATA_DIR"

cat << 'EOF'
==============================================================================
 CICIDS2017 Dataset Setup
==============================================================================

This project expects CICIDS2017 CSV files (CICFlowMeter output) in the
data/ directory. To get them:

  Option A - Kaggle (recommended, easiest):
    1. https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset
    2. Download the dataset (requires free Kaggle account)
    3. Extract the CSVs into:
EOF
echo "         $DATA_DIR/"
cat << 'EOF'

  Option B - Official UNB source:
    1. https://www.unb.ca/cic/datasets/ids-2017.html
    2. Follow their download instructions for "MachineLearningCSV.zip"
    3. Extract into the data/ directory shown above

  Recommended files to start with (most attack variety):
    - Wednesday-workingHours.pcap_ISCX.csv   (DoS, Heartbleed)
    - Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
    - Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
    - Tuesday-WorkingHours.pcap_ISCX.csv     (FTP/SSH brute force)

  Once a CSV is in place, upload it via the dashboard "Upload CSV" button,
  or:
    curl -X POST http://localhost:8000/api/ingest \
      -F "file=@data/Wednesday-workingHours.pcap_ISCX.csv"

  Then trigger detection:
    curl -X POST http://localhost:8000/api/detect

==============================================================================
 A small synthetic dataset (data/synthetic_test_data.csv) is included for
 immediate end-to-end testing without downloading anything.
==============================================================================
EOF
