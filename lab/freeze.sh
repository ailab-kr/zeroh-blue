set -eo pipefail
cd /mnt/c/workspace/zeroh_defence/$1; find agentguard redteam sllm -type f ! -name '*.pyc' | LC_ALL=C sort | xargs sha256sum > ../run/baseline_$1.sha256; sha256sum < ../run/baseline_$1.sha256; wc -l < ../run/baseline_$1.sha256
