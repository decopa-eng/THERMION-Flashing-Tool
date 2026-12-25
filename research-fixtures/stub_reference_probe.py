# Public reference asset integrity probe only. No code execution, persistence, upload or product admission.
import hashlib, json, urllib.request, urllib.error
url = "https://github.com/espressif/esp-flasher-stub/releases/download/v2.2.0/esp32c3.json"
expected = "f7a743c914f8c79e59f2aa5d534f34216129ef7006d710986390017ad2c3923d"
try:
    with urllib.request.urlopen(url, timeout=15) as r:
        data = r.read(10653)
except (OSError, urllib.error.URLError) as exc:
    print("STUB_REFERENCE_UNAVAILABLE", type(exc).__name__)
else:
    actual = hashlib.sha256(data).hexdigest()
    if len(data) != 10652 or actual != expected:
        raise SystemExit("STUB_REFERENCE_INTEGRITY_MISMATCH")
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise SystemExit("STUB_REFERENCE_INVALID_JSON")
    print("STUB_REFERENCE_DIGEST_PASS", len(data), actual)
    print("STUB_REFERENCE_JSON_KEYS", sorted(obj))
    print("STUB_REFERENCE_NOT_ADMITTED: decoded payload, layout and transitive license not verified")
