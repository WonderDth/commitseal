"""Generator FAŁSZYWYCH sekretów do testów i korpusu.

Wszystkie wartości są budowane w runtime (prefiks + losowe znaki z `random.Random(seed)`).
W repozytorium nie ma żadnego dosłownego sekretu — dzięki temu GitHub push protection
nie blokuje pushu, a CommitSeal skanuje własne repo na czysto (dogfooding, ryzyko R11).
"""

import base64
import random
import string
import uuid

DEFAULT_SEED = 2026

UPPER_DIGITS = string.ascii_uppercase + string.digits
ALNUM = string.ascii_letters + string.digits
HEX_LOWER = "0123456789abcdef"

AWS_BODY_LEN = 16
GITHUB_BODY_LEN = 36
SLACK_BODY_LEN = 24
STRIPE_BODY_LEN = 24
HIGH_ENTROPY_LEN = 32
PEM_LINE_LEN = 64

# Znaczniki placeholderów ze specyfikacji F3 — losowe hasło nie może ich zawierać,
# inaczej przykład „pozytywny” byłby w rzeczywistości placeholderem.
_PLACEHOLDER_MARKERS = (
    "changeme", "example", "placeholder", "your_", "twoj", "dummy", "xxxx", "****", "todo",
)


def make_rng(seed: int = DEFAULT_SEED) -> random.Random:
    """Deterministyczny generator liczb losowych."""
    return random.Random(seed)


def _pick(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def aws_access_key(rng: random.Random, body_len: int = AWS_BODY_LEN, prefix: str = "AKIA") -> str:
    """Klucz w formacie AWS Access Key ID (prefiks AKIA/ASIA + 16 znaków A-Z0-9)."""
    return prefix + _pick(rng, UPPER_DIGITS, body_len)


def github_token(rng: random.Random, body_len: int = GITHUB_BODY_LEN, kind: str = "p") -> str:
    """Token w formacie GitHub (gh[pousr]_ + 36 znaków alfanumerycznych)."""
    return "gh" + kind + "_" + _pick(rng, ALNUM, body_len)


def slack_token(rng: random.Random, body_len: int = SLACK_BODY_LEN, kind: str = "b") -> str:
    """Token w formacie Slack (xox[abprs]- + co najmniej 10 znaków)."""
    return "xox" + kind + "-" + _pick(rng, ALNUM, body_len)


def stripe_live_key(rng: random.Random, body_len: int = STRIPE_BODY_LEN, prefix: str = "sk") -> str:
    """Klucz w formacie Stripe live ((sk|rk)_live_ + co najmniej 24 znaki)."""
    return prefix + "_live_" + _pick(rng, ALNUM, body_len)


def private_key_header(kind: str = "RSA ") -> str:
    """Nagłówek PEM klucza prywatnego, np. kind='RSA ' lub '' (PKCS#8)."""
    return "-----BEGIN " + kind + "PRIVATE " + "KEY-----"


def private_key_block(rng: random.Random, kind: str = "RSA ", lines: int = 3) -> str:
    """Pełny (fałszywy) blok PEM: nagłówek, losowe linie base64, stopka."""
    body = [
        base64.b64encode(rng.randbytes(PEM_LINE_LEN * 3 // 4)).decode("ascii")
        for _ in range(lines)
    ]
    footer = "-----END " + kind + "PRIVATE " + "KEY-----"
    return "\n".join([private_key_header(kind), *body, footer])


def high_entropy_token(rng: random.Random, length: int = HIGH_ENTROPY_LEN) -> str:
    """Token z `length` RÓŻNYMI znakami alfanumerycznymi → entropia dokładnie log2(length)."""
    return "".join(rng.sample(ALNUM, length))


def random_password(rng: random.Random, length: int) -> str:
    """Losowe hasło alfanumeryczne, które nie zawiera znaczników placeholderów."""
    while True:
        value = _pick(rng, ALNUM, length)
        if not any(marker in value.lower() for marker in _PLACEHOLDER_MARKERS):
            return value


def hex_string(rng: random.Random, length: int) -> str:
    """Ciąg szesnastkowy (np. git SHA = 40, sha256 = 64)."""
    return _pick(rng, HEX_LOWER, length)


def uuid_string(rng: random.Random) -> str:
    """UUID wersji 4 zbudowany z generatora (deterministyczny)."""
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def sri_integrity(rng: random.Random, algorithm: str = "sha512") -> str:
    """Wartość integrity jak w package-lock.json, np. 'sha512-<base64>'."""
    digest_len = {"sha256": 32, "sha384": 48, "sha512": 64}[algorithm]
    return algorithm + "-" + base64.b64encode(rng.randbytes(digest_len)).decode("ascii")


def data_uri_line(rng: random.Random, payload_bytes: int = 60) -> str:
    """Linia HTML z obrazkiem osadzonym jako data URI (base64)."""
    payload = base64.b64encode(rng.randbytes(payload_bytes)).decode("ascii")
    return '<img src="data:image/png;base64,' + payload + '">'
