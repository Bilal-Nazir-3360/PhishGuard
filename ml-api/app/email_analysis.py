"""Offline analysis of email headers, bodies, and embedded links."""

from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from typing import Any
from urllib.parse import urlsplit

import tldextract
from bs4 import BeautifulSoup

from .url_rules import BRAND_DOMAINS


_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
_MAX_LINKS = 20
_RAW_HEADER_RE = re.compile(
    r"(?im)^(?:from|subject|to|date|reply-to|return-path|message-id|"
    r"mime-version|content-type|authentication-results|received-spf):"
)
_URL_RE = re.compile(
    r"(?i)(?<![a-z0-9_@.-])"
    r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+|"
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}"
    r"(?::\d+)?(?:/[^\s<>\"']*)?)"
)
_DOMAIN_IN_TEXT_RE = re.compile(
    r"(?i)(?:https?://)?(?:www\.)?"
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}"
    r"(?::\d+)?(?:/[^\s<>\"']*)?"
)
_ATTACHMENT_NAME_RE = re.compile(
    r"(?i)(?<![a-z0-9_.-])[a-z0-9_.-]+\."
    r"(?:exe|scr|js|vbs|bat|iso|html?|zip)(?![a-z0-9_.-])"
)
_DANGEROUS_EXTENSIONS = frozenset({
    ".exe", ".scr", ".js", ".vbs", ".bat", ".iso", ".html", ".htm", ".zip",
})
_AUTH_STATUS_RE = re.compile(r"(?i)(?:^|[\s;]){method}\s*=\s*([a-z]+)")
_SPF_STATUS_RE = re.compile(
    r"(?i)^\s*(pass|fail|softfail|none|neutral|temperror|permerror)\b"
)


def _looks_like_raw_email(value: str) -> bool:
    header_block = re.split(r"\r?\n[ \t]*\r?\n", value, maxsplit=1)[0]
    return bool(_RAW_HEADER_RE.search(header_block))


def _registered_domain(value: str) -> str:
    candidate = value.strip().strip(".,;!?()[]{}<>\"'")
    if not candidate:
        return ""
    if "://" not in candidate and not candidate.startswith("//"):
        candidate = "//" + candidate
    try:
        hostname = (urlsplit(candidate).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if not hostname:
        return ""
    extracted = _TLD_EXTRACT(hostname)
    if not extracted.suffix:
        return ""
    return ".".join(
        part for part in (extracted.domain, extracted.suffix) if part
    ).lower()


def _domain_text(value: str) -> bool:
    candidate = value.strip().strip(".,;!?()[]{}<>\"'")
    return bool(_DOMAIN_IN_TEXT_RE.fullmatch(candidate))


def _defang_url(value: str) -> str:
    result = value.strip()
    scheme_match = re.match(r"(?i)^([a-z][a-z0-9+.-]*://)", result)
    authority_start = len(scheme_match.group(1)) if scheme_match else 0
    if result.startswith("//") and not scheme_match:
        authority_start = 2
    authority_end = min(
        (position for position in (
            result.find("/", authority_start),
            result.find("?", authority_start),
            result.find("#", authority_start),
        ) if position != -1),
        default=len(result),
    )
    authority = result[authority_start:authority_end]
    host_start = authority.rfind("@") + 1
    host_port = authority[host_start:]
    if host_port.startswith("["):
        closing_bracket = host_port.find("]")
        host_end = closing_bracket + 1 if closing_bracket != -1 else len(host_port)
    else:
        colon = host_port.find(":")
        host_end = colon if colon != -1 else len(host_port)
    hostname = host_port[:host_end]
    defanged_hostname = hostname.replace(".", "[.]")
    defanged_authority = (
        authority[:host_start]
        + defanged_hostname
        + authority[host_start + len(hostname):]
    )
    result = (
        result[:authority_start]
        + defanged_authority
        + result[authority_end:]
    )
    result = re.sub(r"(?i)^https://", "hxxps://", result)
    return re.sub(r"(?i)^http://", "hxxp://", result)


def _add_finding(
    findings: list[dict[str, str]], rule: str, severity: str, message: str
) -> None:
    findings.append({"rule": rule, "severity": severity, "message": message})


def _auth_status(message: Any, method: str) -> str:
    statuses: list[str] = []
    auth_results = [str(value) for value in message.get_all("Authentication-Results", [])]
    for value in auth_results:
        pattern = re.compile(_AUTH_STATUS_RE.pattern.format(method=re.escape(method)), re.I)
        statuses.extend(
            _normalize_auth_status(status)
            for status in pattern.findall(value)
        )

    if method == "spf":
        received_spf = [str(value) for value in message.get_all("Received-SPF", [])]
        for value in received_spf:
            match = _SPF_STATUS_RE.match(value)
            statuses.append(
                _normalize_auth_status(match.group(1)) if match else "unknown"
            )

    if "fail" in statuses:
        return "fail"
    if "pass" in statuses:
        return "pass"
    if statuses and all(status == "none" for status in statuses):
        return "none"
    if statuses:
        return "unknown"
    return "none"


def _normalize_auth_status(status: str) -> str:
    status = status.lower()
    if status == "pass":
        return "pass"
    if status in {"fail", "softfail"}:
        return "fail"
    if status == "none":
        return "none"
    return "unknown"


def _addresses(message: Any, header: str) -> list[tuple[str, str]]:
    return getaddresses([str(value) for value in message.get_all(header, [])])


def _first_address_domain(addresses: list[tuple[str, str]]) -> str:
    for _, address in addresses:
        if "@" in address:
            domain = address.rsplit("@", 1)[1].strip().strip(">")
            registered_domain = _registered_domain(domain)
            if registered_domain:
                return registered_domain
    return ""


def _contains_brand(value: str, brand: str) -> bool:
    return bool(re.search(
        rf"(?i)(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])",
        value,
    ))


def _add_header_findings(
    message: Any,
    findings: list[dict[str, str]],
    auth: dict[str, str],
    raw: str,
    visible_text: str,
) -> str:
    for method in ("spf", "dkim", "dmarc"):
        auth[method] = _auth_status(message, method)
        if auth[method] == "fail":
            severity = "medium" if method == "spf" else "high"
            _add_finding(
                findings,
                f"{method}_fail",
                severity,
                f"The message's {method.upper()} authentication check failed.",
            )

    from_addresses = _addresses(message, "From")
    from_domain = _first_address_domain(from_addresses)
    reply_to_domain = _first_address_domain(_addresses(message, "Reply-To"))
    if from_domain and reply_to_domain and from_domain != reply_to_domain:
        _add_finding(
            findings,
            "reply_to_mismatch",
            "medium",
            f"Reply-To uses {reply_to_domain}, which differs from the From domain {from_domain}.",
        )

    return_path_domain = _first_address_domain(_addresses(message, "Return-Path"))
    if from_domain and return_path_domain and from_domain != return_path_domain:
        _add_finding(
            findings,
            "return_path_mismatch",
            "low",
            f"Return-Path uses {return_path_domain}, which differs from the From domain {from_domain}.",
        )

    for display_name, sender_address in from_addresses:
        sender_domain = (
            _registered_domain(sender_address.rsplit("@", 1)[1])
            if "@" in sender_address
            else ""
        )
        if not display_name or not sender_domain:
            continue
        spoofed_brand = any(
            _contains_brand(display_name, brand)
            and sender_domain not in {
                _registered_domain(domain) for domain in real_domains
            }
            for brand, real_domains in BRAND_DOMAINS.items()
        )
        spoofed_domain = any(
            domain := _registered_domain(candidate)
            for candidate in _DOMAIN_IN_TEXT_RE.findall(display_name)
            if domain and domain != sender_domain
        )
        if spoofed_brand or spoofed_domain:
            _add_finding(
                findings,
                "display_name_spoofing",
                "high",
                f'The display name "{display_name}" does not match the sender domain {sender_domain}.',
            )
            break

    header_values = "\n".join(
        f"{name}: {value}" for name, value in message.items()
    )
    attachment_values = list(_ATTACHMENT_NAME_RE.findall(header_values))
    for part in message.walk():
        filename = part.get_filename()
        if filename:
            attachment_values.append(filename)
    password_mentioned = bool(re.search(
        r"\b(?:password|passcode)\b",
        f"{raw}\n{visible_text}",
        re.IGNORECASE,
    ))
    risky_filename = next(
        (
            filename
            for filename in attachment_values
            if any(
                filename.lower().endswith(extension)
                and (extension != ".zip" or password_mentioned)
                for extension in _DANGEROUS_EXTENSIONS
            )
        ),
        None,
    )
    if risky_filename:
        _add_finding(
            findings,
            "risky_attachment",
            "high",
            f"The message includes a potentially dangerous attachment: {risky_filename}.",
        )
    return from_domain


def _extract_html(
    content: str,
) -> tuple[str, str, list[dict[str, Any]]]:
    soup = BeautifulSoup(content, "lxml")
    for hidden in soup(["script", "style", "noscript"]):
        hidden.decompose()
    visible_text = soup.get_text(" ", strip=True)
    links: list[dict[str, Any]] = []
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", "")).strip()
        if href:
            links.append({
                "url": href,
                "display_url": _defang_url(href),
                "visible_text": anchor.get_text(" ", strip=True),
                "html": True,
            })

    link_free_soup = BeautifulSoup(content, "lxml")
    for hidden in link_free_soup(["script", "style", "noscript", "a"]):
        hidden.decompose()
    non_link_text = link_free_soup.get_text(" ", strip=True)
    return visible_text, non_link_text, links


def _plain_text_links(text: str) -> list[dict[str, Any]]:
    links: list[dict[str, Any]] = []
    for match in _URL_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?)]}")
        if value:
            links.append({
                "url": value,
                "display_url": _defang_url(value),
                "visible_text": "",
                "html": False,
            })
    return links


def _is_html(value: str) -> bool:
    return bool(re.search(
        r"(?is)<\s*(?:html|body|a|div|p|table|br)\b",
        value,
    ))


def analyze_email(raw_or_text: str) -> dict[str, Any]:
    """Extract visible body text, offline link metadata, auth status, and findings."""
    raw_or_text = raw_or_text.lstrip("\ufeff")
    has_headers = _looks_like_raw_email(raw_or_text)
    message = (
        BytesParser(policy=policy.default).parsebytes(raw_or_text.encode("utf-8"))
        if has_headers
        else None
    )
    findings: list[dict[str, str]] = []
    auth = {"spf": "none", "dkim": "none", "dmarc": "none"}
    visible_parts: list[str] = []
    links: list[dict[str, Any]] = []

    if message is None:
        if _is_html(raw_or_text):
            visible, non_link_text, html_links = _extract_html(raw_or_text)
            visible_parts.append(visible)
            links.extend(html_links)
            links.extend(_plain_text_links(non_link_text))
        else:
            visible_parts.append(raw_or_text)
            links.extend(_plain_text_links(raw_or_text))
    else:
        for part in message.walk():
            if part.is_multipart() or part.get_content_disposition() == "attachment":
                continue
            content_type = part.get_content_type()
            if content_type not in {"text/plain", "text/html"}:
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                content = part.get_content()
            elif isinstance(payload, bytes):
                charset = part.get_content_charset() or "utf-8"
                content = payload.decode(charset, errors="replace")
            else:
                content = payload
            content = str(content)
            if content_type == "text/html" or _is_html(content):
                visible, non_link_text, html_links = _extract_html(content)
                visible_parts.append(visible)
                links.extend(html_links)
                links.extend(_plain_text_links(non_link_text))
            else:
                visible_parts.append(content)
                links.extend(_plain_text_links(content))

    links = links[:_MAX_LINKS]
    visible_text = "\n".join(part for part in visible_parts if part)
    from_domain = ""

    for link in links:
        if not link["html"]:
            continue
        visible_label = link["visible_text"].strip()
        target_url = link["url"]
        if not _domain_text(visible_label):
            continue
        visible_domain = _registered_domain(visible_label)
        target_domain = _registered_domain(target_url)
        if visible_domain and target_domain and visible_domain != target_domain:
            _add_finding(
                findings,
                "link_text_mismatch",
                "high",
                f"The link text says {visible_label} but it actually goes to {target_domain}.",
            )

    if message is not None:
        from_domain = _add_header_findings(
            message, findings, auth, raw_or_text, visible_text
        )

    return {
        "visible_text": visible_text,
        "links": links,
        "findings": findings,
        "auth": auth,
        "from_domain": from_domain,
    }
