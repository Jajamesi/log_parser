import re
import pandas as pd
from datetime import datetime
from typing import Set, Union, Optional, Any, List, Literal, Tuple, Iterable
from types import NoneType
from urllib.parse import urlparse, parse_qs, ParseResult
from pathlib import Path
from itertools import islice
from pydantic import validate_call

# Regex patterns
log_pattern = re.compile(
    # r'(?P<ip>\d+\.\d+\.\d+\.\d+)'                   # IP - skip as it is always balancer
    r' .* '                                           # Skip
    r'\[(?P<datetime>[^\]]+)] '                       # Datetime
    r'"(?P<method>\S+) (?P<endpoint>\S+) (?P<protocol>[^"]+)" '  # Request line
    r'(?P<status>\d{3}) (?P<size>\d+) '               # Status and size
    r'"(?P<referer>[^"]*)" '                          # Referer
    r'"(?P<user_agent>[^"]*)" '                       # User-Agent
    r'"(?P<ip>[^"]*)"'                                # Comma-separated IPs
)

AllowedField = Literal[
            'datetime',
            'method',
            'endpoint',
            'protocol',
            'status',
            'size',
            'referer',
            'user_agent',
            'ip',
            'uuid',
            'utm_source',
            'rb_clickid'
        ]


def is_uuid_valid(uuid: Union[str, None], uuids: Optional[Set[str]]) -> bool:
    """
    Check whether a UUID is valid and present in the given set.

    Args:
        uuid: The UUID string to check.
        uuids: An optional set of allowed UUIDs. If None, all UUIDs are allowed.

    Returns:
        True if valid, False otherwise.
    """
    if uuid is None:
        return False

    return miss if (miss:=uuids is None) else (uuid in uuids)


def is_valid_endpoint(endpoint: Union[str, None], endpoints: Optional[Set[str]]) -> bool:
    """
    Check whether an endpoint is valid and present in the given set.

    Args:
        endpoint: The endpoint string to check.
        endpoints: An optional set of allowed endpoints. If None, all endpoints are allowed.

    Returns:
        True if valid, False otherwise.
    """
    if endpoint is None:
        return False

    return miss if (miss:=endpoints is None) else (endpoint in endpoints)


def is_valid_utm(utm: Union[str, None], utms: Optional[Set[str]]) -> bool:
    """
    Check whether an endpoint is valid and present in the given set.

    Args:
        utm: The utm string to check.
        utms: An optional set of allowed utms. If None, all utms are allowed.

    Returns:
        True if valid, False otherwise.
    """
    if utm is None:
        return False

    return miss if (miss:=utms is None) else (utm in utms)


def match_log_pattern(log: str) -> re.Match:
    """
    Match a log line against the predefined regex pattern.

    Args:
        log: The log line string.

    Returns:
        A regex Match object if the pattern matches, else None.
    """
    return log_pattern.search(log)


def is_log_pattern_valid(match: re.Match) -> bool:
    """
    Check whether a regex match object is valid (non-None).

    Args:
        match: The regex Match object.

    Returns:
        True if valid, False otherwise.
    """
    return match is not None


def parse_ips(ips: str) -> str:
    """
    Extract the first IP address from a comma-separated string.
    Take the first one because of loaders' forwarding cascade

    Args:
        ips: Comma-separated IP string.

    Returns:
        The first IP address.
    """
    ip_list = [ip.strip() for ip in ips.split(',') if ip.strip()]
    return ip_list[0] # loaders' cascade


def parse_datetime(log_time_str: str) -> Union[None, datetime]:
    """
    Parse a datetime string from log format into a datetime object.

    Args:
        log_time_str: The datetime string from the log.

    Returns:
        A timezone-aware datetime object.
    """
    return datetime.strptime(log_time_str, "%d/%b/%Y:%H:%M:%S %z")


def parse_query(parsed_url: ParseResult) -> tuple[Union[str, None], Union[str, None], Union[str, None]]:
    """
    Extract query parameters from a parsed URL.

    Args:
        parsed_url: A ParseResult object from `urlparse`.

    Returns:
        Tuple of (uuid, utm_source, rb_clickid) values, or None if missing.
    """
    utm_params = parse_qs(parsed_url.query)
    return (
        utm_params.get('uuid', [None])[0],
        utm_params.get('utm_source', [None])[0],
        utm_params.get('rb_clickid', [None])[0],
    )


def parse_record(log: str,
                 uuids: Optional[Set[str]]=None,
                 endpoints: Optional[Set[str]]=None,
                 utms: Optional[Set[str]]=None
                 ) -> Union[dict, None]:
    """
    Parse a single log line into a structured dictionary.

    Args:
        log: The log line string.
        uuids: Optional set of allowed UUIDs.
        endpoints: Optional set of allowed endpoints.
        utms: Optional set of allowed UTM labels. Look in poll query for reference

    Returns:
        Dictionary of parsed log fields, or None if invalid.
    """
    match = match_log_pattern(log)
    if not is_log_pattern_valid(match): return None

    data = match.groupdict()

    if not is_valid_endpoint(data['endpoint'], endpoints): return None

    # parse referer and check uuid is in requested set
    parsed_url = urlparse(data['referer'])
    data['uuid'], data['utm_source'], data['rb_clickid'] = parse_query(parsed_url)

    if not is_uuid_valid(data['uuid'], uuids): return None
    if not is_valid_utm(data['utm_source'], utms): return None

    data['datetime'] = parse_datetime(data['datetime'])
    data['ip'] = parse_ips(data['ip'])

    return data


def export_chunk(
        chunk: List[dict[str, Any]],
        output_path: Path,
        chunk_number: int,
        export_fields: Optional[Tuple[AllowedField, ...]] = None
) -> None:
    """
    Export a chunk of parsed logs to a Parquet file.

    Args:
        chunk: List of parsed log dictionaries.
        output_path: Path to the output directory.
        chunk_number: Sequential chunk number.
        export_fields: Optional tuple of fields to export. If None, all fields are exported.
    """
    chunk_df = pd.DataFrame(chunk)
    if export_fields is not None: chunk_df = chunk_df[export_fields]
    chunk_file = output_path / f"logs_chunk_{chunk_number}.parquet"
    chunk_df.to_parquet(chunk_file, index=False)


def filtered_chunks(file_path, uuids, endpoints, utms, chunk_size):
    """
    Generate filtered chunks of parsed log data.

    Args:
        file_path: Path to the log file.
        uuids: Optional set of allowed UUIDs.
        endpoints: Optional set of allowed endpoints.
        utms: Optional set of allowed UTM labels. Look in poll query for reference
        chunk_size: Number of records per chunk.

    Yields:
        Lists of parsed log dictionaries, each of size `chunk_size` (except possibly the last).
    """
    with open(file_path, 'r', encoding='utf-8') as f:
        # Make a generator of valid logs
        filtered = (data for line in f if (data:=parse_record(line, uuids, endpoints, utms)) is not None)

        # Yield chunks until data is exhausted
        while batch := list(islice(filtered, chunk_size)):
            yield batch


def validate_to_set(arg: Optional[Union[str, Iterable[str]]]) -> Optional[set[str]]:
    """
    Check if the argument is set and convert it to set if it is not.

    Args:
        arg: string or iterable of strings.
    Returns:
        Set of strings.
    """
    if arg is None:
        return None
    if isinstance(arg, set):
        return arg
    if isinstance(arg, str):
        return {arg}
    return set(arg)


@validate_call
def parse_logs_to_parquet(
        path: Path,
        output_path: Optional[Path] = Path(),
        uuids: Optional[Union[str, Iterable[str]]]=None,
        utms: Optional[Union[str, Iterable[str]]]=None,
        endpoints: Optional[Union[str, Iterable[str]]]=None,
        chunk_size: Optional[int]=100_000,
        export_fields: Optional[Union[AllowedField, List[AllowedField]]] = None
):
    """
    Parse a log file and export results to Parquet files in chunks.

    Args:
        path: Path to the input log file.
        output_path: Path to the output directory (created if not exists).
        uuids: Optional set of allowed UUIDs.
        utms: Optional set of allowed UTM labels. Look in poll query for reference
        endpoints: Optional set of allowed endpoints. Mostly you need /api/poll/full as responsible for init page load
        chunk_size: Number of log entries per output file.
        export_fields: Optional field(s) to export. If None, all parsed fields are included.
    """
    if isinstance(export_fields, str):
        export_fields = [export_fields]

    uuids = validate_to_set(uuids)
    utms = validate_to_set(utms)
    endpoints = validate_to_set(endpoints)

    output_path.mkdir(parents=True, exist_ok=True)

    for i, chunk in enumerate(filtered_chunks(path, uuids, endpoints, utms, chunk_size)):
        export_chunk(chunk, output_path, i, export_fields)