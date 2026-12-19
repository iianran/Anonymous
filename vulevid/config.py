
import os

_BACKENDS = {}
_MODELS = {}
_BASE_URLS = {}
_API_KEYS = {}
_THINKING = {}
_HEADERS = {}
PRIVATE_ENV_KEYS = frozenset()


def configure(*, backends=None, models=None, base_urls=None, api_keys=None,
              thinking=None, private_env_keys=None, headers=None):

    global PRIVATE_ENV_KEYS
    if backends is not None:
        _BACKENDS.update(backends)
    if models is not None:
        _MODELS.update(models)
    if base_urls is not None:
        _BASE_URLS.update(base_urls)
    if api_keys is not None:
        _API_KEYS.update(api_keys)
    if thinking is not None:
        _THINKING.update(thinking)
    if private_env_keys is not None:
        PRIVATE_ENV_KEYS = frozenset(private_env_keys)
    if headers is not None:
        _HEADERS.update(headers)


def load_env(path=None):
    if not path and os.environ.get("VULEVID_ENV"):
        path = os.environ.get("VULEVID_ENV")
    if not path or not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as env:
        for line in env:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(),
                                      value.strip().strip('"').strip("'"))


def _require(mapping, key, label):
    if key not in mapping or mapping[key] in (None, ""):
        raise RuntimeError(
            f"runtime configuration missing: {label}[{key!r}]")
    return mapping[key]


def backend_for(role):
    return _require(_BACKENDS, role, "backends")


def model_for(role):
    return _require(_MODELS, role, "models")


def base_url(backend):
    return _require(_BASE_URLS, backend, "base_urls")


def api_key(backend):
    return _require(_API_KEYS, backend, "api_keys")


def key_for(role):
    return api_key(backend_for(role))


def thinking_for(role):
    return _THINKING.get(role, "disabled")


def chat_thinking_body(role):
    return {"thinking": {"type": thinking_for(role)}}


def messages_thinking(role):
    return None if thinking_for(role) == "enabled" else {"type": "disabled"}


def headers_for(backend):
    return dict(_HEADERS.get(backend, {}))


def missing_keys(roles=("judge", "verifier")):
    missing = []
    for role in roles:
        backend = _BACKENDS.get(role)
        if not backend or not _API_KEYS.get(backend):
            missing.append(role)
    return missing
