"""German court file numbers, tax numbers, register and land register numbers are tokenized."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from test_regex_linearity import _hard_timeout, assert_linear, finditer  # noqa: F401

from privacy_gateway import Gateway
from privacy_gateway.config import Config

# Invented values in the formats of German courts, tax offices, registers and land registries.
DETECTED = [
    ("LG Musterstadt, Az. 12 O 3456/25, Termin", "12 O 3456/25", "CASE_NUMBER"),
    ("Urteil des FG Musterstadt vom Mai, 4 K 1234/24.", "4 K 1234/24", "CASE_NUMBER"),
    ("Revision eingelegt, IX ZR 123/24 zur Haftung", "IX ZR 123/24", "CASE_NUMBER"),
    ("Verfassungsbeschwerde 1 BvR 2345/23 erhoben", "1 BvR 2345/23", "CASE_NUMBER"),
    ("StA Musterstadt, 102 Js 12345/25", "102 Js 12345/25", "CASE_NUMBER"),
    ("Unser Zeichen: 2025/0042-PL, bitte angeben", "2025/0042-PL", "CASE_NUMBER"),
    ("Aktenzeichen 7781/25.", "7781/25", "CASE_NUMBER"),
    ("LG Musterstadt 12 O 3456/25 wegen Zahlung", "12 O 3456/25", "CASE_NUMBER"),
    ("Az. 4 K 12/24, Schriftsatz folgt", "4 K 12/24", "CASE_NUMBER"),
    ("Ihr Zeichen 7 C 88/25", "7 C 88/25", "CASE_NUMBER"),
    ("Die 3. Kammer hat in 3 K 77/24 entschieden", "3 K 77/24", "CASE_NUMBER"),
    ("vgl. II R 12/22 und XII ZB 45/23", "II R 12/22", "CASE_NUMBER"),
    ("vgl. II R 12/22 und XII ZB 45/23", "XII ZB 45/23", "CASE_NUMBER"),
    ("Sozialgericht Musterstadt S 12 KR 345/24", "12 KR 345/24", "CASE_NUMBER"),
    ("Insolvenzverfahren 1501 IN 123/24 eröffnet", "1501 IN 123/24", "CASE_NUMBER"),
    ("Erbscheinsverfahren 62 VI 1234/24 ruht", "62 VI 1234/24", "CASE_NUMBER"),
    ("Testament verwahrt unter 61 IV 567/23", "61 IV 567/23", "CASE_NUMBER"),
    ("Betreuungssache 12 XVII 345/24", "12 XVII 345/24", "CASE_NUMBER"),
    ("Freiheitsentziehung 3 XIV 12/25", "3 XIV 12/25", "CASE_NUMBER"),
    ("Landwirtschaftssache 1 Lw 23/24", "1 Lw 23/24", "CASE_NUMBER"),
    ("Kartellsache 34 Kart 5/24", "34 Kart 5/24", "CASE_NUMBER"),
    ("Strafvollstreckung 2 StVK 123/25", "2 StVK 123/25", "CASE_NUMBER"),
    ("Steuernummer 143/123/45678 beim Finanzamt", "143/123/45678", "TAX_NUMBER"),
    ("St.-Nr. 12/345/67890", "12/345/67890", "TAX_NUMBER"),
    ("Steuernummer: 9143012345678", "9143012345678", "TAX_NUMBER"),
    ("StNr. 013 815 08153 (Hessen)", "013 815 08153", "TAX_NUMBER"),
    ("Steuernummer 66815/08156 (Baden-Württemberg)", "66815/08156", "TAX_NUMBER"),
    ("Steuernummer: 97 123 01233 (Bremen)", "97 123 01233", "TAX_NUMBER"),
    ("Steuernummer 53 815 08158 (Hessen ohne 0)", "53 815 08158", "TAX_NUMBER"),
    ("StNr. 815/08152 (Bayern ohne Finanzamt)", "815/08152", "TAX_NUMBER"),
    ("Steuernummer 400/8150/8159 (NRW)", "400/8150/8159", "TAX_NUMBER"),
    ("im Handelsregister, AG Musterstadt HRB 123456", "HRB 123456", "COMMERCIAL_REGISTER_ID"),
    ("Amtsgericht Charlottenburg HRB 98765 B", "HRB 98765 B", "COMMERCIAL_REGISTER_ID"),
    ("Beispiel GmbH & Co. KG, HRA 112233", "HRA 112233", "COMMERCIAL_REGISTER_ID"),
    (
        "Partnerschaftsregister des Amtsgerichts Musterstadt PR 1234",
        "PR 1234",
        "COMMERCIAL_REGISTER_ID",
    ),
    ("Grundbuch von Musterhausen Blatt 4711", "Blatt 4711", "LAND_REGISTER_ID"),
    ("Grundbuchblatt 12345, lastenfrei", "Grundbuchblatt 12345", "LAND_REGISTER_ID"),
    ("Band 12 Blatt 345 des Grundbuchs", "Blatt 345", "LAND_REGISTER_ID"),
    ("Flurstück 123/4 mit 512 m²", "Flurstück 123/4", "PARCEL_ID"),
    ("Fl.Nr. 1234/5 der Gemarkung", "Fl.Nr. 1234/5", "PARCEL_ID"),
    ("Gemarkung Musterhausen, Flst. 77", "Musterhausen", "LAND_REGISTER_DISTRICT"),
    ("Grundbuch von Musterhausen Blatt 4711", "Musterhausen", "LAND_REGISTER_DISTRICT"),
    ("Handelsregister HRB\u00a0123456", "HRB 123456", "COMMERCIAL_REGISTER_ID"),
    ("Az.\u00a012\u00a0O\u00a03456/25", "12 O 3456/25", "CASE_NUMBER"),
]

UNCHANGED = [
    "Siehe Blatt 2 der Anlage.",
    "Die PR 2024 lief gut.",
    "§ 13 Abs. 1 Nr. 2 ErbStG",
    "Art. 3 Abs. 1 GG",
    "BStBl II 2024, 123",
    "NJW 2024, 1234",
    "Termin am 12.03.2024 um 10 Uhr.",
    "Lieferung im Zeitraum 03/2024 bis 12/2024.",
    "Version 2.4.1 vom 12/24",
    "Seite 12 von 24",
    "Rechnung über 100 Euro 12/24",
    "Lieferung 2 Stk 10/2025",
    "Version 1 RC 2/24",
    "Größe 38 EU 12/24",
    "Raum 3 B 12/24",
    "Kapitel 4 A 3/24",
    "Bestand 66815/08156 Stück",
    "Artikel 815/08152 nachbestellt",
]

FEDERAL_DECISIONS = [
    ("BFH, Urteil vom 12.03.2024 – II R 12/22, BStBl II 2024, 567", "II R 12/22"),
    ("vgl. BGH IX ZR 123/24", "IX ZR 123/24"),
    ("BVerfG, Beschluss vom 3. Mai 2023 - 1 BvR 2345/23", "1 BvR 2345/23"),
    ("BFH-Urteil VI R 5/21", "VI R 5/21"),
    ("BAG 2 AZR 99/24; BSG B 12 KR 3/23 R; BVerwG 9 C 4/22", "2 AZR 99/24"),
]

OPT_IN = "classes:\n  FEDERAL_CASE_NUMBER:\n    enabled: true\n"


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    with Gateway() as instance:
        yield instance


@pytest.fixture
def opted_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Gateway]:
    monkeypatch.setenv("PGW_SKIP_USER_CONFIG", "1")
    path = tmp_path / "config.yaml"
    path.write_text(OPT_IN, encoding="utf-8")
    with Gateway(path) as instance:
        yield instance


@pytest.mark.parametrize(("text", "value", "data_class"), DETECTED)
def test_legal_identifier_is_tokenized(
    gateway: Gateway, text: str, value: str, data_class: str
) -> None:
    session = gateway.session()
    out = session.pseudonymize(text)
    assert value not in out.replace("\u00a0", " ")
    assert f"<{data_class}_" in out
    assert any(
        entry.data_class == data_class and entry.value.replace("\u00a0", " ") == value
        for entry in session.entries().values()
    )
    assert not session.rescan(out)
    assert session.restore_text(out) == text


@pytest.mark.parametrize("text", UNCHANGED)
def test_ordinary_legal_text_stays_unchanged(gateway: Gateway, text: str) -> None:
    assert gateway.session().pseudonymize(text) == text


def test_a_short_parcel_or_sheet_number_does_not_spread(gateway: Gateway) -> None:
    session = gateway.session()
    out = session.pseudonymize(
        "Grundbuch Blatt 12, Flurstück 7. Siehe Seite 12 und Anlage 7 vom 12.03.2024."
    )
    assert "Seite 12 und Anlage 7 vom 12.03.2024." in out
    assert session.pseudonymize("Die Frist beträgt 12 Monate.") == "Die Frist beträgt 12 Monate."


def test_a_phone_number_with_slashes_is_no_tax_number(gateway: Gateway) -> None:
    assert "<TAX_NUMBER_" not in gateway.session().pseudonymize("Tel. 089/1234/56789")


@pytest.mark.parametrize(("text", "number"), FEDERAL_DECISIONS)
def test_federal_court_file_numbers_are_tokenized_by_default(
    gateway: Gateway, text: str, number: str
) -> None:
    assert number not in gateway.session().pseudonymize(text)


@pytest.mark.parametrize(("text", "number"), FEDERAL_DECISIONS)
def test_opted_in_federal_court_decisions_stay_readable(
    opted_in: Gateway, text: str, number: str
) -> None:
    assert opted_in.session().pseudonymize(text) == text


def test_own_file_number_next_to_an_opted_in_federal_decision_is_tokenized(
    opted_in: Gateway,
) -> None:
    out = opted_in.session().pseudonymize("BGH IX ZR 123/24; Unser Zeichen: 2025/0042-PL")
    assert "IX ZR 123/24" in out
    assert "2025/0042-PL" not in out


def test_the_federal_exception_ships_disabled(default_config: Config) -> None:
    assert default_config.registry.get("FEDERAL_CASE_NUMBER").enabled is False


TRIGGERS = {
    "CASE_NUMBER": [
        "Az.", "Aktenzeichen", "Unser Zeichen", "LG", "Landgericht", "IX", "12 Js", "62 VI", "1 XI",
    ],
    "FEDERAL_CASE_NUMBER": ["BGH", "BFH", "BVerfG 1 BvR"],
    "TAX_NUMBER": ["Steuernummer", "St.-Nr.", "143/123"],
    "COMMERCIAL_REGISTER_ID": ["HRB", "Amtsgericht", "Vereinsregister PR"],
    "LAND_REGISTER_ID": ["Blatt", "Blatt Nr.", "Grundbuchblatt"],
    "PARCEL_ID": ["Flurstück", "Flst.", "Fl. Nr."],
    "LAND_REGISTER_DISTRICT": ["Gemarkung", "Grundbuch von", "Grundbuch des Amtsgerichts A"],
}


def _payloads(word: str) -> list[Callable[[int], str]]:
    return [
        lambda n: word + " " * n + "x",
        lambda n: word + "\t" * n + ":",
        lambda n: (word + " 1") * (n // (len(word) + 2)),
        lambda n: word + " " + "1" * n + "/",
        lambda n: word + " " + "A" * n,
    ]


@pytest.mark.parametrize(
    ("data_class", "word"), [(c, w) for c, words in TRIGGERS.items() for w in words]
)
def test_new_rules_scan_in_linear_time(default_config: Config, data_class: str, word: str) -> None:
    for source in default_config.registry.get(data_class).patterns:
        pattern = re.compile(source, re.MULTILINE)
        for payload in _payloads(word):
            assert_linear(finditer(pattern), payload)
