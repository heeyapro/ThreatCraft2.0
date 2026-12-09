from email.utils import parsedate_to_datetime
from http.client import IncompleteRead, RemoteDisconnected
import json
import random
import re
import time
from urllib import error, request


MODEL = 'gpt-6-luna'
RESPONSES_URL = 'https://api.openai.com/v1/responses'


def normalize_api_key(key):
    value = str(key or '').strip()
    if len(value) >= 2 and value[0] == value[-1] and (value[0] in ("'", '"')):
        value = value[1:-1].strip()
    if not value:
        raise ValueError('API key is empty. Paste the secret key itself.')
    if not value.isascii() or any((not 33 <= ord(c) <= 126 for c in value)) or any((c in value for c in ('"', "'", ';'))) or re.match('(?i)^(GEMINI_API_KEY|GOOGLE_API_KEY|OPENAI_API_KEY)=', value):
        raise ValueError('API key contains invalid characters. Paste only the key, without a shell assignment, spaces or line breaks.')
    return value


def extract_json(raw: str):
    text = raw.strip()
    if text.startswith('```'):
        text = re.sub('^```(?:json)?\\s*', '', text)
        text = re.sub('\\s*```\\s*$', '', text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    start = text.find('{')
    end = text.rfind('}')
    if start < 0 or end < start:
        raise ValueError('LLM response does not contain a complete JSON object')
    text = text[start:end + 1]
    clean = []
    i = 0
    inside = False
    escaped = False
    while i < len(text):
        c = text[i]
        if inside:
            clean.append(c)
            if escaped:
                escaped = False
            elif c == '\\':
                escaped = True
            elif c == '"':
                inside = False
            i += 1
            continue
        if c == '"':
            inside = True
            clean.append(c)
            i += 1
            continue
        if text.startswith('//', i):
            j = text.find('\n', i + 2)
            i = len(text) if j < 0 else j
            clean.append(' ')
            continue
        if text.startswith('/*', i):
            j = text.find('*/', i + 2)
            if j < 0:
                raise ValueError('Unterminated JSON comment')
            i = j + 2
            clean.append(' ')
            continue
        clean.append(c)
        i += 1
    return json.loads(''.join(clean))


def redact_error(value, key=None):
    text = str(value)
    if key:
        text = text.replace(str(key), '[REDACTED]')
        try:
            text = text.replace(normalize_api_key(key), '[REDACTED]')
        except ValueError:
            pass
    text = re.sub('(?i)(Bearer\\s+)[^\\s,;"\\\']+', '\\1[REDACTED]', text)
    text = re.sub('(?:sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{20,})', '[REDACTED]', text)
    return text[:6000]


def _http_json(url, body, headers, timeout):
    encoded = json.dumps(body, ensure_ascii=False).encode('utf-8')
    req = request.Request(url, data=encoded, headers=headers, method='POST')
    for attempt in range(2):
        try:
            with request.urlopen(req, timeout=timeout) as response:
                return json.load(response)
        except error.HTTPError as exc:
            detail = exc.read(6000).decode('utf-8', errors='replace')
            message = f'API HTTP {exc.code}: {detail}'
            retryable = exc.code in (408, 429, 500, 502, 503, 504)
            quota_exhausted = re.search(
                r'insufficient_quota|billing_hard_limit|per.?day|daily|limit:\s*0(?:\D|$)',
                detail, re.IGNORECASE,
            )
            if attempt or not retryable or (exc.code == 429 and quota_exhausted):
                raise RuntimeError(message) from None
            delay = max(5 + random.uniform(0, 0.5), _retry_after(exc.headers))
            if delay > 60:
                raise RuntimeError(f'{message} | Retry after the service becomes available.') from None
            time.sleep(delay)
        except (error.URLError, TimeoutError, RemoteDisconnected, IncompleteRead, ConnectionResetError) as exc:
            # The server may have received the request before the connection dropped.
            raise RuntimeError(f'API connection failed: {exc}') from None


def _retry_after(headers):
    value = headers.get('Retry-After') if headers else None
    if not value:
        return 0
    try:
        return max(0, float(value))
    except ValueError:
        try:
            return max(0, parsedate_to_datetime(value).timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            return 0


def ask_openai(key, payload, instructions, timeout):
    """Return the parsed JSON output and response usage for one generation stage."""
    input_text = payload
    if 'json' not in input_text.lower():
        input_text = 'Return a valid JSON object only.\n\n' + input_text
    body = {
        'model': MODEL,
        'instructions': instructions,
        'input': [{'role': 'user', 'content': [{'type': 'input_text', 'text': input_text}]}],
        'max_output_tokens': 24000 if len(input_text) > 18000 else 16000,
        'text': {'format': {'type': 'json_object'}},
        'reasoning': {'effort': 'high'},
    }
    response = _http_json(
        RESPONSES_URL,
        body,
        {'Authorization': f'Bearer {key}', 'Content-Type': 'application/json'},
        max(timeout, 300),
    )
    status = response.get('status')
    if status in ('incomplete', 'failed', 'cancelled'):
        detail = response.get('incomplete_details') or response.get('error') or {}
        raise ValueError(f'OpenAI output {status}: {detail}')
    output = [
        part['text']
        for block in response.get('output', [])
        for part in block.get('content', [])
        if part.get('type') == 'output_text'
    ]
    if not output:
        text = response.get('output_text')
        if not text:
            raise ValueError('OpenAI returned no output text.')
        output = [text]
    parsed = extract_json('\n'.join(output))
    return parsed, response.get('usage', {})
