#!/usr/bin/env python3
"""Ewaluacja jakości wykrywania na korpusie syntetycznym (REQ-01, REQ-02).

Korpus jest generowany deterministycznie (seed 2026) z fałszywych sekretów budowanych
w runtime (`tests/helpers/fake_secrets.py`) — w repozytorium nie ma żadnego sekretu.

Pozytywne (≥ 300): 5 reguł DOSTAWCA × 40 + 50 haseł w przypisaniach + 50 tokenów wysokiej entropii.
Negatywne (≥ 800): 10 kategorii × 100.

Użycie:
    python scripts/ewaluacja_korpusu.py --stats                 # tylko skład korpusu
    python scripts/ewaluacja_korpusu.py --output docs/wyniki_surowe/korpus_przebieg1.json
    python scripts/ewaluacja_korpusu.py --check                 # kod 1, gdy KA niespełnione
    python scripts/ewaluacja_korpusu.py --seed 2027             # korpus kontrolny (przeuczenie)

W pliku wynikowym NIE ma pełnych sekretów: tylko postać zamaskowana i szablon linii.
"""

import argparse
import base64
import json
import random
import string
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commitseal.entropy import shannon_entropy  # noqa: E402
from commitseal.masking import mask_secret  # noqa: E402
from commitseal.scanner import Finding, scan_text  # noqa: E402
from tests.helpers import fake_secrets as fs  # noqa: E402

SEED = 2026
VENDOR_PER_RULE = 40
PASSWORD_SAMPLES = 50
ENTROPY_SAMPLES = 50
NEGATIVES_PER_CATEGORY = 100

# Kryteria akceptacji (README, sekcja 3)
MIN_VENDOR_RECALL = 1.0
MIN_TOTAL_RECALL = 0.95
MAX_FPR = 0.02
MIN_POSITIVES = 300
MIN_NEGATIVES = 800
MIN_NEGATIVE_CATEGORIES = 8
MIN_PER_NEGATIVE_CATEGORY = 100

PASSWORD_ALPHABET = fs.ALNUM + "!@#$%&*?"
PLACEHOLDER_MARKERS = (
    "changeme", "example", "placeholder", "your_", "twoj", "dummy", "xxxx", "****", "todo",
)

WORDS = (
    "user account order invoice payment customer report monthly revenue region service "
    "upload download config manager handler request response session token cache queue "
    "worker retry count limit timeout default value index item product price total tax "
    "billing address shipping status update create delete fetch parse render validate "
    "export import format string number buffer stream reader writer client server proxy"
).split()
POLISH_WORDS = (
    "zażółć gęślą jaźń raport kwartalny został zatwierdzony przez zarząd spółki faktura "
    "płatność użytkownik hasło zmieniono pomyślnie błąd połączenia źródło dane wejściowe "
    "sprawdź poprawność wartości łączna kwota podatku należy uzupełnić pole żądanie "
    "odrzucone ponieważ ścieżka nie istnieje środowisko testowe wdrożenie zakończone"
).split()
HOSTS = ("example.com", "api.example.org", "docs.python.org", "github.com", "uni.lodz.pl")


@dataclass(frozen=True)
class Sample:
    """Pojedynczy przykład korpusu."""

    sample_id: str
    category: str
    positive: bool
    text: str
    template: str
    expected_rule: str | None = None   # dla reguł DOSTAWCA — wymagana konkretna reguła
    secret: str | None = None          # tylko do maskowania w raporcie


# ---------------------------------------------------------------- pomocnicze


def _words(rng: random.Random, low: int, high: int, vocab: tuple | list = WORDS) -> list[str]:
    return [rng.choice(vocab) for _ in range(rng.randint(low, high))]


def _b64(rng: random.Random, low: int, high: int, urlsafe: bool = False) -> str:
    raw = rng.randbytes(rng.randint(low, high))
    encoder = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    return encoder(raw).decode("ascii")


def _digits(rng: random.Random, length: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(length))


def _password(rng: random.Random) -> str:
    while True:
        value = "".join(rng.choice(PASSWORD_ALPHABET) for _ in range(rng.randint(10, 24)))
        if not any(marker in value.lower() for marker in PLACEHOLDER_MARKERS):
            return value


# ---------------------------------------------------------------- pozytywne

VENDOR_CONTEXTS = (
    'AWS_KEY = "{s}"',
    "export SECRET_VALUE={s}",
    "credentials: {s}",
    '{{"key": "{s}"}}',
    "client = Client('{s}')",
    "# stary klucz: {s}",
    "url = f'https://api.example.com/v1?k={s}'",
    "{s}",
)


def _slack(rng: random.Random) -> str:
    kind = rng.choice("abprs")
    if rng.random() < 0.5:
        body = f"{_digits(rng, 12)}-{_digits(rng, 13)}-{fs._pick(rng, fs.ALNUM, 24)}"
        return "xox" + kind + "-" + body
    return fs.slack_token(rng, body_len=rng.randint(10, 48), kind=kind)


VENDOR_BUILDERS: dict[str, Callable[[random.Random], str]] = {
    "AWS_ACCESS_KEY": lambda rng: fs.aws_access_key(rng, prefix=rng.choice(["AKIA", "ASIA"])),
    "GITHUB_TOKEN": lambda rng: fs.github_token(rng, kind=rng.choice("pousr")),
    "SLACK_TOKEN": _slack,
    "STRIPE_LIVE_KEY": lambda rng: fs.stripe_live_key(
        rng, body_len=rng.randint(24, 99), prefix=rng.choice(["sk", "rk"])
    ),
}
PEM_KINDS = ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ")
PEM_CONTEXTS = ("{s}", "private_key: |\n{indented}", '"""\n{s}\n"""')


def _vendor_samples(rng: random.Random) -> list[Sample]:
    samples = []
    for rule_id, build in VENDOR_BUILDERS.items():
        for i in range(VENDOR_PER_RULE):
            secret, template = build(rng), rng.choice(VENDOR_CONTEXTS)
            text = template.format(s=secret)
            samples.append(
                Sample(f"{rule_id}-{i}", rule_id, True, text, template, rule_id, secret)
            )
    for i in range(VENDOR_PER_RULE):
        block = fs.private_key_block(rng, kind=rng.choice(PEM_KINDS), lines=rng.randint(2, 6))
        template = rng.choice(PEM_CONTEXTS)
        indented = "\n".join("  " + line for line in block.split("\n"))
        text = template.format(s=block, indented=indented)
        header = block.split("\n", 1)[0]
        samples.append(
            Sample(f"PRIVATE_KEY-{i}", "PRIVATE_KEY", True, text, template, "PRIVATE_KEY", header)
        )
    return samples


PASSWORD_TEMPLATES = (
    'password = "{v}"',
    "PASSWORD='{v}'",
    'db_password = "{v}"',
    'DB_PASSWORD="{v}"',
    '"password": "{v}"',
    "self.password = '{v}'",
    'export API_KEY="{v}"',
    "secret: '{v}'",
    'token = "{v}"',
    "haslo = '{v}'",
    'api_key: "{v}"',
    "pwd='{v}'",
    'hasło = "{v}"',
    'SMTP_PASSWORD: "{v}"',
    'conn.passwd = "{v}"',
)

ENTROPY_TEMPLATES = (
    "Authorization: Bearer {t}",
    "const SIGNING = '{t}';",
    "webhook_url: https://hooks.example.com/services/{t}",
    "{t}",
    "session={t}; Path=/; HttpOnly",
    'headers["X-Api"] = "{t}"',
)


def _password_samples(rng: random.Random) -> list[Sample]:
    samples = []
    for i in range(PASSWORD_SAMPLES):
        value, template = _password(rng), rng.choice(PASSWORD_TEMPLATES)
        text = template.format(v=value)
        samples.append(Sample(f"PASSWORD-{i}", "HASLO_W_PRZYPISANIU", True, text, template,
                              secret=value))
    return samples


def _entropy_samples(rng: random.Random) -> list[Sample]:
    samples = []
    for i in range(ENTROPY_SAMPLES):
        token = _b64(rng, 24, 48, urlsafe=rng.random() < 0.5)
        template = rng.choice(ENTROPY_TEMPLATES)
        samples.append(Sample(f"ENTROPY-{i}", "TOKEN_WYSOKIEJ_ENTROPII", True,
                              template.format(t=token), template, secret=token))
    return samples


# ---------------------------------------------------------------- negatywne


def _neg_git_sha(rng):
    templates = ("commit {h}", '"sha": "{h}"', "revision = {h}", "git checkout {h}",
                 "Merge: {short} {short2}")
    h = fs.hex_string(rng, 40)
    return rng.choice(templates), {"h": h, "short": h[:7], "short2": fs.hex_string(rng, 7)}


def _neg_sha256(rng):
    templates = ("{h}  dist/app-1.4.2.tar.gz", 'checksum = "sha256:{h}"',
                 "SHA256 (release.zip) = {h}", "image@sha256:{h}")
    return rng.choice(templates), {"h": fs.hex_string(rng, 64)}


def _neg_uuid(rng):
    templates = ('id = "{u}"', "request_id={u}", '"uuid": "{u}"', "GET /api/orders/{u}/items",
                 "trace-id: {u}")
    return rng.choice(templates), {"u": fs.uuid_string(rng)}


def _neg_integrity(rng):
    templates = ('"integrity": "{v}"', '<script src="app.js" integrity="{v}"></script>',
                 "integrity {v}")
    algorithm = rng.choice(["sha512", "sha512", "sha384", "sha256"])
    return rng.choice(templates), {"v": fs.sri_integrity(rng, algorithm)}


def _neg_data_uri(rng):
    templates = ("background: url(data:image/png;base64,{b});",
                 '<img src="data:image/jpeg;base64,{b}">',
                 "src: url(data:font/woff2;base64,{b}) format('woff2');",
                 'icon = "data:image/svg+xml;base64,{b}"')
    return rng.choice(templates), {"b": _b64(rng, 60, 300)}


def _neg_placeholder(rng):
    keyword = rng.choice(["password", "api_key", "token", "secret", "haslo", "PASSWORD"])
    word = rng.choice(WORDS)
    value = rng.choice([
        "${DB_PASSWORD}", f"${{{word.upper()}_SECRET}}", "{{ vault_password }}",
        f"<your-{word}-key>", "changeme", f"your_{word}_key_here", f"example-{word}-123",
        "PLACEHOLDER", f"dummy_{word}_value", "xxxxxxxxxxxx", "************",
        "TODO uzupełnić", "twoje_haslo", "",
    ])
    template = rng.choice(['{k} = "{v}"', "{k}: '{v}'", '{k}="{v}"'])
    return template, {"k": keyword, "v": value}


def _neg_identifier(rng):
    parts = _words(rng, 3, 7)
    camel = parts[0] + "".join(p.title() for p in parts[1:])
    snake = "_".join(parts)
    templates = ("def {snake}(self):", "const {camel} = require('./{camel}');",
                 "{scream} = 30", "class {pascal}(Base):", "self.{snake} = None",
                 "return {camel}({snake})")
    values = {"camel": camel, "snake": snake, "scream": snake.upper(),
              "pascal": camel[0].upper() + camel[1:]}
    return rng.choice(templates), values


def _neg_url(rng):
    path = "/".join(_words(rng, 2, 5) + [str(rng.randint(1, 99999))])
    query = "&".join(f"{w}={rng.choice(WORDS)}" for w in _words(rng, 0, 3))
    url = f"https://{rng.choice(HOSTS)}/{path}" + (f"?{query}" if query else "")
    templates = ("Dokumentacja: {url}", 'url = "{url}"', '<a href="{url}">link</a>', "curl {url}")
    return rng.choice(templates), {"url": url}


def _neg_polish(rng):
    sentence = " ".join(_words(rng, 5, 14, POLISH_WORDS)).capitalize() + "."
    templates = ("# {s}", '"""{s}"""', "print('{s}')", "{s}")
    return rng.choice(templates), {"s": sentence}


def _neg_path(rng):
    w = _words(rng, 4, 4)
    templates = (
        "/usr/local/lib/python3.12/site-packages/{a}/{b}.py",
        "src/{a}/{b}/{c}_{d}.ts",
        "C:\\Users\\{a}\\AppData\\Local\\{b}\\config.json",
        "../../assets/images/{a}-{b}@2x.png",
        "from {a}.{b}.{c} import {d}",
        "open('/var/log/{a}/{b}-{c}.log')",
    )
    return rng.choice(templates), dict(zip("abcd", w, strict=True))


NEGATIVE_CATEGORIES: dict[str, Callable] = {
    "git_sha": _neg_git_sha,
    "sha256": _neg_sha256,
    "uuid": _neg_uuid,
    "integrity_sri": _neg_integrity,
    "data_uri_base64": _neg_data_uri,
    "placeholdery": _neg_placeholder,
    "identyfikatory": _neg_identifier,
    "url": _neg_url,
    "polski_tekst": _neg_polish,
    "sciezki_plikow": _neg_path,
}


def _negative_samples(rng: random.Random) -> list[Sample]:
    samples = []
    for category, build in NEGATIVE_CATEGORIES.items():
        for i in range(NEGATIVES_PER_CATEGORY):
            template, values = build(rng)
            samples.append(
                Sample(f"{category}-{i}", category, False, template.format(**values), template)
            )
    return samples


def build_corpus(seed: int = SEED) -> list[Sample]:
    """Cały korpus — deterministyczny dla danego seeda."""
    rng = random.Random(seed)
    return [
        *_vendor_samples(rng),
        *_password_samples(rng),
        *_entropy_samples(rng),
        *_negative_samples(rng),
    ]


# ---------------------------------------------------------------- ewaluacja


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _is_hit(sample: Sample, findings: list[Finding]) -> bool:
    if sample.expected_rule:
        return any(f.rule_id == sample.expected_rule for f in findings)
    return bool(findings)


def _error_record(sample: Sample, findings: list[Finding]) -> dict:
    record = {"id": sample.sample_id, "category": sample.category, "template": sample.template}
    if sample.positive:
        record["masked"] = mask_secret(sample.secret or "", sample.expected_rule)
        record["found_rules"] = sorted({f.rule_id for f in findings})
    else:
        f = findings[0]
        record.update(rule=f.rule_id, masked=f.masked, token_length=len(f.secret),
                      entropy=round(shannon_entropy(f.secret), 3))
    return record


def evaluate(corpus: list[Sample], seed: int = SEED) -> dict:
    """Uruchamia skaner na korpusie i liczy TP/FP/FN/TN, recall, precision, FPR."""
    per_category: dict[str, dict] = {}
    errors = {"false_negatives": [], "false_positives": []}
    confusion = Counter()
    vendor = Counter()
    for sample in corpus:
        findings = scan_text(sample.text)
        hit = _is_hit(sample, findings)
        confusion[("TP" if hit else "FN") if sample.positive else ("FP" if hit else "TN")] += 1
        if sample.expected_rule:
            vendor["hit" if hit else "miss"] += 1
        empty = {"positive": sample.positive, "n": 0, "detected": 0, "rules": Counter()}
        stats = per_category.setdefault(sample.category, empty)
        stats["n"] += 1
        stats["detected"] += hit
        stats["rules"].update(f.rule_id for f in findings)
        if hit != sample.positive:
            key = "false_negatives" if sample.positive else "false_positives"
            errors[key].append(_error_record(sample, findings))
    return _report(confusion, vendor, per_category, errors, seed)


def _report(
    confusion: Counter, vendor: Counter, per_category: dict, errors: dict, seed: int
) -> dict:
    tp, fp, fn, tn = (confusion[k] for k in ("TP", "FP", "FN", "TN"))
    metrics = {
        "recall_total": _ratio(tp, tp + fn),
        "recall_vendor": _ratio(vendor["hit"], vendor["hit"] + vendor["miss"]),
        "precision": _ratio(tp, tp + fp),
        "fpr": _ratio(fp, fp + tn),
    }
    negatives = [c for c in per_category.values() if not c["positive"]]
    corpus_ok = (
        tp + fn >= MIN_POSITIVES
        and fp + tn >= MIN_NEGATIVES
        and len(negatives) >= MIN_NEGATIVE_CATEGORIES
        and all(c["n"] >= MIN_PER_NEGATIVE_CATEGORY for c in negatives)
    )
    return {
        "seed": seed,
        "criteria": {"recall_vendor_min": MIN_VENDOR_RECALL, "recall_total_min": MIN_TOTAL_RECALL,
                     "fpr_max": MAX_FPR},
        "corpus": {"positives": tp + fn, "negatives": fp + tn, "requirements_met": corpus_ok},
        "confusion": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
        "metrics": metrics,
        "acceptance": {
            "REQ-01": metrics["recall_vendor"] >= MIN_VENDOR_RECALL
            and metrics["recall_total"] >= MIN_TOTAL_RECALL,
            "REQ-02": metrics["fpr"] <= MAX_FPR,
        },
        "per_category": [
            {"category": name, "positive": c["positive"], "n": c["n"], "detected": c["detected"],
             "rate": _ratio(c["detected"], c["n"]), "rules": dict(sorted(c["rules"].items()))}
            for name, c in per_category.items()
        ],
        "errors": errors,
    }


# ---------------------------------------------------------------- CLI


def _print_stats(corpus: list[Sample]) -> None:
    counts = Counter((s.positive, s.category) for s in corpus)
    for (positive, category), n in sorted(counts.items(), key=lambda kv: (not kv[0][0], kv[0][1])):
        print(f"{'POZ' if positive else 'NEG'}  {category:<26} {n:>4}")
    print(f"Razem: {sum(s.positive for s in corpus)} pozytywnych, "
          f"{sum(not s.positive for s in corpus)} negatywnych")


def _print_report(report: dict) -> None:
    c, m = report["confusion"], report["metrics"]
    print(f"TP={c['TP']} FP={c['FP']} FN={c['FN']} TN={c['TN']}")
    print(f"recall całkowity={m['recall_total']:.2%}  recall DOSTAWCA={m['recall_vendor']:.2%}  "
          f"precision={m['precision']:.2%}  FPR={m['fpr']:.2%}")
    print(f"{'kategoria':<26} {'typ':<4} {'n':>4} {'wykryte':>8} {'odsetek':>8}")
    for row in report["per_category"]:
        kind = "POZ" if row["positive"] else "NEG"
        print(f"{row['category']:<26} {kind:<4} {row['n']:>4} {row['detected']:>8} "
              f"{row['rate']:>8.2%}")
    for req, ok in report["acceptance"].items():
        print(f"{req}: {'PASS' if ok else 'FAIL'}")
    corpus_ok = report["corpus"]["requirements_met"]
    print(f"Wymagania co do korpusu: {'spełnione' if corpus_ok else 'NIE'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--stats", action="store_true", help="tylko skład korpusu, bez skanu")
    parser.add_argument("--output", type=Path, help="zapisz pełny raport JSON")
    parser.add_argument("--check", action="store_true", help="kod 1, gdy KA niespełnione")
    parser.add_argument("--seed", type=int, default=SEED, help=f"seed korpusu (domyślnie {SEED})")
    args = parser.parse_args(argv)

    corpus = build_corpus(args.seed)
    if args.stats:
        _print_stats(corpus)
        return 0
    report = evaluate(corpus, args.seed)
    _print_report(report)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
    passed = all(report["acceptance"].values()) and report["corpus"]["requirements_met"]
    return 0 if passed or not args.check else 1


if __name__ == "__main__":
    sys.exit(main())
