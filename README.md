# log_parser

A Python package for parsing HTTP access logs from poll constructor, filtering them by allowed UUIDs and endpoints,  
and exporting the results to **Parquet** format for efficient storage and analysis.

---

## Features

- **Regex-based log parsing**: Extracts datetime, method, endpoint, protocol, status, size, referer, user agent, and IPs.
- **Filtering**:
  - By UUID
  - By endpoint
  - By UTM
- **Query parameter extraction**: Extracts `uuid`, `utm_source`, and `rb_clickid` from referer URLs.
- **Chunked processing**: Processes logs in memory-efficient chunks.
- **Parquet export**: Saves filtered logs as Apache Parquet files.

---

## Installation

```bash
uv pip install git+https://github.com/jajamesi/log_parser.git

