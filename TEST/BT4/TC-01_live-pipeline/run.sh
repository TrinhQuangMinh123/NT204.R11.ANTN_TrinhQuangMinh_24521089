export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT4/TC-01_live-pipeline
run4() { raw=$(mktemp); docker compose run --rm -T idps-offline sh -c "python main.py $* --config $TC/config.json 2>&1" > $raw 2>&1; code=$?; grep -v '^ *Container ' $raw >> $TC/run.log; echo "exit=$code" >> $TC/run.log; rm -f $raw; }
rm -f $TC/run.log $TC/alerts.jsonl
run4 --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules
