import os

URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
AUTH = (
    os.environ.get("NEO4J_USER", "neo4j"),
    os.environ.get("NEO4J_PASSWORD", "12345678"),
)
GRAPH_NAME = os.environ.get("NEO4J_DATABASE", "zephyr37")
