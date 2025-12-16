"""
elasticsearch_basics.py
"""

from elasticsearch import Elasticsearch
from datetime import datetime

def main():
    # connect to Elasticsearch
    es =  Elasticsearch(
        "http://localhost:9200",
        verify_certs=False,
        ssl_show_warn=False
    )

    #check connection
    try:
        info = es.info()
        print("Sucessfully connected to Elasticsearch")
        print(f"Cluster name: {info['cluster_name']}")
        print(f"Elasticsearch version: {info['version']['number']}")
        print()
    except Exception as e:
        print (f"Could not connect to Elasticsearch: {e}")
        return

    #Create new log document
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "event_type": "login",
        "user": "jovan",
        "ip_address": "192.168.1.105",
        "status": "success",
        "message": "User logged in from Python script"
    }

    # Index (store) documents
    response = es.index(index="security-logs", document=log_entry)
    print(f"Document created")
    print(f"Document ID: {response['_id']}")
    print(f"Result: {response['result']}")
    print()

    #search for all docs
    print("Searching for all documents in security-logs")
    results = es.search(index="security-logs", query={"match_all": {}})
    print(f"Total hits: {results['hits']['total']['value']}")
    print()

    #print each doc

    for hit in results['hits']['hits']:
        doc = hit['_source']
        print(f" [{doc['timestamp']}] {doc['event_type']}: {doc['user']} - {doc['message']}")

if __name__ == "__main__":
    main()

    