from elasticsearch import AsyncElasticsearch
from app.core.config import get_settings

settings = get_settings()

es_client = AsyncElasticsearch(
    hosts=[settings.ELASTICSEARCH_URL],
    request_timeout=30,
)

IOC_INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "type": {"type": "keyword"},
            "value": {"type": "keyword"},
            "value_text": {"type": "text"},
            "sources": {"type": "keyword"},
            "tags": {"type": "keyword"},
            "confidence": {"type": "float"},
            "severity": {"type": "keyword"},
            "first_seen": {"type": "date"},
            "last_seen": {"type": "date"},
            "attck_techniques": {"type": "keyword"},
            "related_samples": {"type": "keyword"},
            "campaign_id": {"type": "keyword"},
            "metadata": {"type": "object", "enabled": False},
        }
    }
}

SAMPLE_INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "sha256": {"type": "keyword"},
            "md5": {"type": "keyword"},
            "sha1": {"type": "keyword"},
            "filename": {"type": "text"},
            "file_type": {"type": "keyword"},
            "file_size": {"type": "long"},
            "submission_date": {"type": "date"},
            "analysis_status": {"type": "keyword"},
            "verdict": {"type": "keyword"},
            "tags": {"type": "keyword"},
            "yara_matches": {"type": "keyword"},
            "attck_techniques": {"type": "keyword"},
            "extracted_iocs": {"type": "nested", "properties": {
                "type": {"type": "keyword"},
                "value": {"type": "keyword"},
            }},
        }
    }
}


async def init_elasticsearch():
    for index_name, mapping in [
        (settings.ES_IOC_INDEX, IOC_INDEX_MAPPING),
        (settings.ES_SAMPLES_INDEX, SAMPLE_INDEX_MAPPING),
    ]:
        if not await es_client.indices.exists(index=index_name):
            await es_client.indices.create(index=index_name, body=mapping)


async def close_elasticsearch():
    await es_client.close()
