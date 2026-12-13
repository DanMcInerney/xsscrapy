from urllib.parse import urlsplit


def validate_http_url(url):
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError("Target must be a valid HTTP(S) URL.")

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Target contains an invalid port.") from exc
