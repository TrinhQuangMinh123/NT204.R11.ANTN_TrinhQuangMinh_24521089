export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT4/TC-10_query-filter
run4() { raw=$(mktemp); docker compose run --rm -T idps-offline sh -c "python main.py $* --config $TC/config.json 2>&1" > $raw 2>&1; code=$?; grep -v '^ *Container ' $raw >> $TC/run.log; echo "exit=$code" >> $TC/run.log; rm -f $raw; }
rm -f $TC/run.log $TC/alerts.jsonl $TC/query*.jsonl
run4 --alerts-from $TC/detections.jsonl
run4 --query-alerts --from 2026-11-15T08:00 --to 2026-11-15T09:00 --sid 1000001 --query-output $TC/query-sid.jsonl
run4 --query-alerts --from 2026-11-15T08:00 --to 2026-11-15T09:00 --src-ip 192.0.2.1 --query-output $TC/query-src.jsonl
run4 --query-alerts --from 2030-01-01 --query-output $TC/query-empty.jsonl
