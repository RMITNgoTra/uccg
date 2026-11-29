rm -rf $PROJECT_ROOT/pipeline/output

cd $PROJECT_ROOT
python3 delete_db.py

cd $PROJECT_ROOT/pipeline
python3 main.py ../zephyr/samples/uccg -d zephyr

cd $PROJECT_ROOT/pipeline
python3 main.py ../zephyr/samples -d zephyr

cd $PROJECT_ROOT/pipeline
python3 main.py ../zephyr -d zephyr

cd $PROJECT_ROOT/uccg_discovery
python3 run_copy_sink_discovery_v2.py --graph-name zephyr --sink-type COPY_SINK --max-hops 3

cd $PROJECT_ROOT/pipeline
python3 main.py ../u-boot -d uboot

cd $PROJECT_ROOT/uccg_discovery
python3 run_copy_sink_discovery_v2.py --graph-name uboot --sink-type COPY_SINK --max-hops 3

python3 run_copy_sink_discovery_v2.py --graph-name uboot --max-hops 3 --no-gt-filter --sanitizer-ablation-table

MATCH (c:ConfigParam {graph_name: "zephyr"})
MATCH (sink:Operation {graph_name: "zephyr"})
WHERE sink.sink_type = "COPY_SINK"
MATCH p = (c)-[:AFFECTS*1..5]->(sink)
RETURN c, sink, p
LIMIT 200

python3 run_copy_sink_discovery_v2.py --graph-name zephyr --max-hops 3 --no-gt-filter --sanitizer-ablation-table
python3 run_copy_sink_discovery_v2.py --graph-name zephyr --max-hops 3 --sanitizer-ablation-table

python3 run_copy_sink_discovery_v2.py --graph-name zephyr --max-hops 3 --sanitizer-ablation-table --sanitizer-ablation-disabled-table

python3 run_copy_sink_discovery_v2.py --graph-name uboot --max-hops 3 --sanitizer-ablation-table --sanitizer-ablation-disabled-table