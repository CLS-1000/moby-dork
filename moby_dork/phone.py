"""Offline phone-number check, plus ready-made reputation queries.

``check`` reads a number with Google's libphonenumber data (the
``phonenumbers`` package) and makes no network calls. ``queries`` builds plain
moby-dork queries that ask two questions: has this number been reported as
spam, and does a business or public agency publish it?

By design there are no people-search or social-profile queries: this module
vets a number, it does not identify a private person behind one.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, timezone

__all__ = ["DEFAULT_REGION", "PhoneError", "PhoneReport", "check", "queries"]

DEFAULT_REGION = "US"

_LINE_TYPES = {
    PhoneNumberType.FIXED_LINE: "landline",
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "landline or mobile",
    PhoneNumberType.TOLL_FREE: "toll-free",
    PhoneNumberType.PREMIUM_RATE: "premium rate",
    PhoneNumberType.SHARED_COST: "shared cost",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.PERSONAL_NUMBER: "personal number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "company number",
    PhoneNumberType.VOICEMAIL: "voicemail",
}


class PhoneError(ValueError):
    """The input can't be read as a phone number."""


@dataclass
class PhoneReport:
    raw: str
    valid: bool
    e164: str
    national: str
    international: str
    region: str
    area: str
    line_type: str
    carrier: str
    timezones: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    queries: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def queries(number: phonenumbers.PhoneNumber) -> Dict[str, str]:
    """Label -> moby-dork query, covering the common ways a number is written."""
    national = phonenumbers.format_number(number, PhoneNumberFormat.NATIONAL)
    e164 = phonenumbers.format_number(number, PhoneNumberFormat.E164)
    forms = [national, e164]
    if number.country_code == 1:
        digits = phonenumbers.national_significant_number(number)
        forms.append(f"{digits[:3]}-{digits[3:6]}-{digits[6:]}")
    any_form = "(" + " OR ".join(f'"{f}"' for f in dict.fromkeys(forms)) + ")"
    return {
        "spam reports": f"{any_form} (scam OR spam OR robocall OR telemarketer)",
        "business listing": f'{any_form} ("contact us" OR "customer service" OR "office hours")',
        "government listing": f"{any_form} site:.gov",
    }


def check(raw: str, region: str = DEFAULT_REGION) -> PhoneReport:
    """Read ``raw`` and describe it. Raises ``PhoneError`` if it can't be read."""
    region = region.upper()
    if region not in phonenumbers.SUPPORTED_REGIONS:
        raise PhoneError(f"unknown region {region!r} (use a two-letter code such as US)")
    try:
        number = phonenumbers.parse(raw, region)
    except phonenumbers.NumberParseException as exc:
        raise PhoneError(f"can't read {raw!r} as a phone number: {exc}") from exc

    valid = phonenumbers.is_valid_number(number)
    carrier_name = carrier.name_for_number(number, "en")
    notes = ["Caller ID can be faked, so a real number doesn't prove who called."]
    if not valid:
        notes.insert(0, "Not a number in service ranges: mistyped, fictional or spoofed.")
    if carrier_name:
        notes.append("Carrier is the original one; the number may have been moved since.")
    else:
        notes.append("No offline carrier data for this number.")

    return PhoneReport(
        raw=raw,
        valid=valid,
        e164=phonenumbers.format_number(number, PhoneNumberFormat.E164),
        national=phonenumbers.format_number(number, PhoneNumberFormat.NATIONAL),
        international=phonenumbers.format_number(number, PhoneNumberFormat.INTERNATIONAL),
        region=phonenumbers.region_code_for_number(number) or "",
        area=geocoder.description_for_number(number, "en"),
        line_type=_LINE_TYPES.get(phonenumbers.number_type(number), "unknown"),
        carrier=carrier_name,
        timezones=[z for z in timezone.time_zones_for_number(number) if z != "Etc/Unknown"],
        notes=notes,
        queries=queries(number) if valid else {},
    )
