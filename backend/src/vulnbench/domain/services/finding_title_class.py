"""Map an audit finding title (Code4rena High/Medium) to a scanner vulnerability class.

Audit findings carry no class, only a title. The rules below are keyword checks in a fixed order;
the first match wins and anything unmatched is `other` (business-logic bugs, the bulk of
Code4rena). The class is only used to stratify sampling and to report recall per class; the
main Code4rena metric is recall by location, which does not depend on it.
"""

import re

from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V

_RULES: tuple[tuple[V, re.Pattern[str]], ...] = tuple(
    (cls, re.compile(pattern, re.IGNORECASE))
    for cls, pattern in (
        (V.REENTRANCY, r"re-?entran"),
        (V.TX_ORIGIN, r"tx\.origin"),
        (
            V.ACCESS_CONTROL,
            r"access control|unauthori[sz]ed|anyone can|anybody can|permissionless|"
            r"privilege|only ?owner|missing modifier|without (?:any )?(?:permission|authori)|"
            r"arbitrary (?:user|caller|address)|can be called by anyone|lack of access",
        ),
        (
            V.FRONT_RUNNING,
            r"front-?run|sandwich|slippage|\bmev\b|back-?run|race condition",
        ),
        (
            V.ARITHMETIC,
            r"overflow|underflow|rounding|round(?:s|ed)? (?:down|up)|precision|truncat|"
            r"division|divide|decimal|miscalculat|incorrect(?:ly)? calculat|wrong calculat",
        ),
        (
            V.UNCHECKED_CALL,
            r"unchecked (?:return|call|transfer)|return value|low-?level call|"
            r"fails? silently|safe ?transfer|not checked",
        ),
        (V.RANDOMNESS_TIME, r"timestamp|randomness|\brandom\b|block\.number|prevrandao"),
        (
            V.DENIAL_OF_SERVICE,
            r"\bdos\b|denial of service|unbounded|gas limit|out of gas|grief|brick|"
            r"permanently (?:stuck|locked|frozen)|block(?:s|ed)? (?:all|withdraw|liquidat)",
        ),
        (
            V.INPUT_VALIDATION,
            r"validation|validate|replay|signature|zero address|missing check|"
            r"lack of check|not verif|unverified|invalid",
        ),
    )
)


def class_from_title(title: str) -> V:
    for cls, pattern in _RULES:
        if pattern.search(title):
            return cls
    return V.OTHER
