export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT4/TC-14_report-output
run4() { raw=$(mktemp); docker compose run --rm -T idps-offline sh -c "python main.py $* --config $TC/config.json 2>&1" > $raw 2>&1; code=$?; grep -v '^ *Container ' $raw >> $TC/run.log; echo "exit=$code" >> $TC/run.log; rm -f $raw; }
rm -f $TC/run.log $TC/alerts.jsonl $TC/report*
run4 --alerts-from $TC/detections.jsonl
run4 --report --report-json $TC/report.json --report-text $TC/report.txt
run4 --report --from 2030-01-01 --report-json $TC/report-empty.json --report-text $TC/report-empty.txt
