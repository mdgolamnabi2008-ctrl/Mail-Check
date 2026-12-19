"""analyzer.py: reads an email and lists the signs that it may be phishing, with a risk score.

Done for you: reading .eml files, the route the email took (Received), its text, links and attachments,
registered_domain(), edit_distance(), skeleton(), header_findings(), attachment_findings() and analyse(),
which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.

It never opens a link or an attachment: it only reads the email file.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

TRUSTED_SERVER = 'mx.inbox.example'    # your own mail server: only its Authentication-Results count

# Organisations you deal with: their real domains and names. A look-alike of one of these is a strong sign.
KNOWN_DOMAINS = {
    'kestrelbank.example': 'Kestrel Bank',
    'parcelo.example': 'Parcelo',
    'cloudvault.example': 'CloudVault',
    'university.example': 'Greenfield University',
}
FREE_MAIL = {'freemail.test', 'gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com', 'proton.me', 'rediffmail.com'}
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'tinylink.example'}
# Endings that belong to a registry, not to one organisation: kestrelbank.co.in is registered as a whole.
# The full list is the Public Suffix List (publicsuffix.org).
TWO_PART_SUFFIXES = {'co.in', 'ac.in', 'gov.in', 'org.in', 'net.in', 'edu.in', 'co.uk', 'ac.uk', 'com.au'}
# Characters that look like others: digits and signs, and Cyrillic letters that look like Latin ones.
LOOK_ALIKE = {'0': 'o', '1': 'l', '3': 'e', '5': 's', '@': 'a', '$': 's', '|': 'l',
              chr(0x430): 'a', chr(0x435): 'e', chr(0x43E): 'o', chr(0x440): 'p', chr(0x441): 'c',
              chr(0x445): 'x', chr(0x456): 'i'}
RISKY_EXTENSIONS = {'.exe', '.scr', '.com', '.bat', '.cmd', '.js', '.vbs', '.ps1', '.hta', '.html', '.htm',
                    '.iso', '.img', '.lnk', '.jar', '.msi'}

# How many points each sign adds to the risk score. Each sign counts once, and the score stops at 100.
POINTS = {
    'spf fail': 20, 'spf softfail': 10, 'spf none': 5,
    'dkim fail': 20, 'dkim none': 5,
    'dmarc fail': 25,
    'reply elsewhere': 15, 'bounce elsewhere': 5, 'name mismatch': 20, 'free mail title': 15,
    'look-alike sender': 30,
    'link mismatch': 25, 'ip link': 20, 'shortener': 10, 'punycode': 20, 'look-alike link': 30, 'http link': 5,
    'urgent': 15, 'asks': 20, 'generic greeting': 5,
    'risky attachment': 25,
}
LEVELS = [(80, 'Very high'), (50, 'High'), (20, 'Medium'), (0, 'Low')]

# Wording that rushes the reader, and wording that asks for something an attacker wants (lower case).
URGENT = [r'within (?:\d+ hours?|the hour)', r'immediately', r'urgent(?:ly)?', r'\bact now', r'final notice',
          r'will be (?:suspended|deleted|closed|blocked|returned)', r'unusual (?:sign-in|activity)',
          r'legal action', r'late fee']
ASKS = [r'(?:enter|confirm|type|update) your (?:password|pin|card|bank)',
        r'(?:share|send|enter|tell us) (?:the|your|this) (?:otp|one-time code|code|pin)', r'the otp we send',
        r'verify your account', r'(?:pay|clear) the (?:fee|charge|amount)', r'gift cards?', r'send me the codes',
        r'open the attach(?:ed|ment)', r'keep this (?:confidential|between us)']
GREETING = r'\bdear (?:customer|user|member|client|account holder|sir|madam|valued customer)\b'
TITLES = r'\b(?:principal|director|dean|ceo|cfo|manager|head|professor|hr)\b'


@dataclass
class Sender:
    """Who the email says it is from."""
    name: str                  # the display name, such as Kestrel Bank Security
    address: str               # security@kestre1bank.example
    domain: str                # kestre1bank.example, in lower case
    reply_domain: str          # the Reply-To domain, or '' when there is none
    return_domain: str         # the Return-Path domain (where bounces go), or ''


@dataclass
class Link:
    text: str                  # what the reader sees
    href: str                  # where it really goes


@dataclass
class Finding:
    sign: str                  # a key of POINTS
    message: str               # plain words for the report
    evidence: str = ''         # the part of the email that shows it

    @property
    def points(self) -> int:
        return POINTS[self.sign]


@dataclass
class Analysis:
    file: str
    subject: str
    sender: Sender
    auth: dict
    route: list[str]
    links: list[Link]
    attachments: list[str]
    findings: list[Finding]
    score: int
    level: str


# ------------------------------------------------------------------------------ reading an email (done)
def read_email(path) -> EmailMessage:
    with open(path, 'rb') as f:
        return BytesParser(policy=policy.default).parse(f)


def body_text(msg: EmailMessage) -> str:
    """The plain text of the email, or its HTML with the tags taken out."""
    part = msg.get_body(preferencelist=('plain', 'html'))
    if part is None:
        return ''
    text = part.get_content()
    if part.get_content_type() == 'text/html':
        text = re.sub(r'<[^>]+>', ' ', text)
    return text


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self._href, self._text = dict(attrs).get('href') or '', []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self._href is not None:
            self.found.append(Link(' '.join(''.join(self._text).split()), self._href.strip()))
            self._href = None


def links(msg: EmailMessage) -> list[Link]:
    """Every link: <a href> in the HTML (text and target), then web addresses written in the plain text."""
    found: list[Link] = []
    html = msg.get_body(preferencelist=('html',))
    if html is not None:
        parser = _Anchors()
        parser.feed(html.get_content())
        found += parser.found
    plain = msg.get_body(preferencelist=('plain',))
    if plain is not None:
        for url in re.findall(r'https?://[^\s<>"]+', plain.get_content()):
            url = url.rstrip('.,;:!?)')
            if all(url != link.href for link in found):
                found.append(Link(url, url))
    return found


def attachments(msg: EmailMessage) -> list[str]:
    return [part.get_filename() or '(no name)' for part in msg.iter_attachments()]


def route(msg: EmailMessage) -> list[str]:
    """The servers the email passed through, first to last, from its Received headers (newest is on top)."""
    hops = []
    for header in reversed(msg.get_all('Received', [])):
        text = ' '.join(str(header).split())
        sent = re.search(r'from (\S+)', text)
        ip = re.search(r'\[([0-9a-fA-F.:]+)\]', text)
        by = re.search(r'by (\S+)', text)
        hops.append(f'{sent.group(1) if sent else "?"} [{ip.group(1) if ip else "?"}] -> {by.group(1) if by else "?"}')
    return hops


# ------------------------------------------------------------------------------ domains (done)
def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or '').lower()
    except ValueError:
        return ''


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """The part of a name its owner registered: mail.kestrelbank.example -> kestrelbank.example,
    portal.kestrelbank.co.in -> kestrelbank.co.in. An IP address stays as it is."""
    host = host.lower().rstrip('.')
    if is_ip(host):
        return host
    labels = host.split('.')
    keep = 3 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    return '.'.join(labels[-keep:])


def shown_host(text: str) -> str:
    """The web address a link's text shows, such as www.kestrelbank.example, or '' (for 'Pay now')."""
    m = re.search(r'(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/:\s.,;!?)]|$)', text.lower())
    return m.group(1) if m else ''


def edit_distance(a: str, b: str) -> int:
    """How many single letters to add, remove or change to turn a into b."""
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def skeleton(text: str) -> str:
    """What text looks like to a reader: look-alike characters swapped back, rn read as m, vv as w."""
    text = ''.join(LOOK_ALIKE.get(ch, ch) for ch in text.lower())
    return text.replace('rn', 'm').replace('vv', 'w')


def decode_punycode(host: str) -> str:
    """xn--kstrelbank-ksi.example -> the name as it really is, letters from other alphabets included."""
    labels = []
    for label in host.split('.'):
        try:
            labels.append(label.encode('ascii').decode('idna') if label.startswith('xn--') else label)
        except (UnicodeError, ValueError):
            labels.append(label)
    return '.'.join(labels)


# ------------------------------------------------------------------------------ TODO 1: the sender
def sender(msg: EmailMessage) -> Sender:
    """Who the email says it is from. msg['From'].addresses[0] has .display_name, .addr_spec and .domain, and
    msg['Reply-To'] works the same way when it is there. Return-Path is '<address>': email.utils.parseaddr()
    splits it. Addresses and domains in lower case; '' for anything that is missing."""

def sender(msg: EmailMessage) -> Sender:
    """Read sender, Reply-To and Return-Path information from email headers."""

    # From header
    from_header = msg['From']
    if from_header and from_header.addresses:
        address_info = from_header.addresses[0]
        name = address_info.display_name or ''
        address = address_info.addr_spec.lower()
        domain = address_info.domain.lower()
    else:
        name = ''
        address = ''
        domain = ''

    # Reply-To header
    reply_header = msg['Reply-To']
    if reply_header and reply_header.addresses:
        reply_domain = reply_header.addresses[0].domain.lower()
    else:
        reply_domain = ''

    # Return-Path header
    return_header = str(msg['Return-Path'] or '')
    _, return_address = parseaddr(return_header)

    if '@' in return_address:
        return_domain = return_address.rsplit('@', 1)[1].lower()
    else:
        return_domain = ''

    return Sender(
        name=name,
        address=address,
        domain=domain,
        reply_domain=reply_domain,
        return_domain=return_domain
    )
# ------------------------------------------------------------------------------ TODO 2: SPF, DKIM and DMARC
def auth_results(msg: EmailMessage, trusted: str = TRUSTED_SERVER) -> dict[str, str]:
    """{'spf': ..., 'dkim': ..., 'dmarc': ...} from the Authentication-Results headers your own server added:
    the text before the first ';' is the name of the server that wrote the header. Anyone can put an
    Authentication-Results header in an email they send, so ignore every other one. Results in lower case;
    'none' for a check that is not there."""
def auth_results(msg: EmailMessage, trusted: str = TRUSTED_SERVER) -> dict[str, str]:
    """Read authentication results only from the trusted mail server."""

    results = {
        'spf': 'none',
        'dkim': 'none',
        'dmarc': 'none'
    }

    headers = msg.get_all('Authentication-Results', [])

    for header in headers:
        header_text = str(header).strip()

        # The server name appears before the first semicolon.
        if ';' not in header_text:
            continue

        server, details = header_text.split(';', 1)

        if server.strip().lower() != trusted.lower():
            continue

        # Extract SPF, DKIM and DMARC results.
        for method in ('spf', 'dkim', 'dmarc'):
            match = re.search(
                rf'\b{method}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b',
                details,
                re.IGNORECASE
            )

            if match:
                results[method] = match.group(1).lower()

        # Use the first matching trusted header.
        break

    return results
# ------------------------------------------------------------------------------ TODO 3: look-alike domains
def lookalike(domain: str) -> str:
    """The known domain that `domain` imitates, or ''. A domain whose registered domain is a known one is the
    real thing (mail.kestrelbank.example is fine). Otherwise decode its punycode first, then it imitates a
    known domain when:
      - its registered domain reads the same once look-alike characters are swapped back (skeleton()),
      - or its registered domain is one edit away from the known one (edit_distance() is 1),
      - or the first part of the known domain (kestrelbank) appears anywhere in it."""
def lookalike(domain: str) -> str:
    """Return the known domain that this domain appears to imitate."""

    domain = (domain or '').strip().lower().rstrip('.')
    if not domain:
        return ''
    decoded = decode_punycode(domain)
    candidate = registered_domain(decoded)
    for known in KNOWN_DOMAINS:
        known = known.lower()

        if candidate == known or decoded == known or decoded.endswith('.' + known):
            return ''
    candidate_skeleton = skeleton(candidate)

    for known in KNOWN_DOMAINS:
        known = known.lower()
        known_root = known.split('.')[0]
        if candidate_skeleton == skeleton(known):
            return known
        if edit_distance(candidate, known) == 1:
            return known
        if known_root in decoded:
            return known

    return ''
# ------------------------------------------------------------------------------ the headers (done)
AUTH_MESSAGES = {
    'spf fail': 'SPF failed: this server may not send for the domain',
    'spf softfail': 'SPF soft-failed: this server probably may not send for the domain',
    'spf none': 'No SPF result: the domain lists no servers that may send for it',
    'dkim fail': 'DKIM failed: the signature does not match, so it may have been changed',
    'dkim none': 'No DKIM signature: nothing proves which domain sent it',
    'dmarc fail': 'DMARC failed: neither SPF nor DKIM passed for the From domain',
}


def header_findings(s: Sender, auth: dict[str, str]) -> list[Finding]:
    found = []
    for method in ('spf', 'dkim', 'dmarc'):
        sign = f'{method} {auth.get(method, "none")}'
        if sign in AUTH_MESSAGES:
            found.append(Finding(sign, AUTH_MESSAGES[sign], f'{method}={auth.get(method, "none")}'))
    mine = registered_domain(s.domain)
    if s.reply_domain and registered_domain(s.reply_domain) != mine:
        found.append(Finding('reply elsewhere', f'Replies go to another domain: {s.reply_domain}', s.reply_domain))
    if s.return_domain and registered_domain(s.return_domain) != mine:
        found.append(Finding('bounce elsewhere', f'Bounces go to another domain: {s.return_domain}', s.return_domain))
    known = lookalike(s.domain)
    if known:
        found.append(Finding('look-alike sender', f"The sender's domain imitates {known}", s.address))
    for domain, brand in KNOWN_DOMAINS.items():
        if brand.lower() in s.name.lower() and mine not in KNOWN_DOMAINS:
            found.append(Finding('name mismatch', f'Uses the name {brand}, but comes from another domain', s.name))
            break
    else:
        shown = re.search(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', s.name)
        if shown and shown.group(0).lower() != s.address:
            found.append(Finding('name mismatch', f'The name shows another address: {shown.group(0)}', s.name))
    if re.search(TITLES, s.name, re.IGNORECASE) and mine in FREE_MAIL:
        found.append(Finding('free mail title', f'"{s.name}" uses a free email service', s.address))
    return found


# ------------------------------------------------------------------------------ TODO 4: the links
def link_findings(found_links: list[Link]) -> list[Finding]:
    """The signs in the links. For each link, with host = host_of(link.href):
      - its text shows a web address (shown_host()) with another registered domain: 'link mismatch'
      - host is an IP address: 'ip link'      - host is in SHORTENERS: 'shortener'
      - a part of host starts with xn--: 'punycode'      - lookalike(host) finds one: 'look-alike link'
      - href starts with http:// : 'http link'
    Put the address in each message and the href in evidence. The same message twice counts once."""
def lure_findings(subject: str, text: str) -> list[Finding]:
    """Find urgent wording, requests for secrets and generic greetings."""

    content = re.sub(
        r'\s+',
        ' ',
        f'{subject or ""} {text or ""}'
    ).strip().lower()

    findings = {}

    def is_negated(start: int) -> bool:
        previous = content[max(0, start - 20):start]
        return bool(re.search(r"\b(?:not|never)\b|n't", previous))

    def collect(sign: str, patterns: list[str], message: str):
        matches = []

        for pattern in patterns:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                if not is_negated(match.start()):
                    matches.append(match.group(0))

        if matches:
            evidence = '; '.join(dict.fromkeys(matches))
            findings[sign] = Finding(
                sign=sign,
                message=message,
                evidence=evidence
            )

    collect(
        'urgent',
        URGENT,
        'The email uses urgent or pressuring language.'
    )

    collect(
        'asks',
        ASKS,
        'The email asks the recipient to take a potentially risky action.'
    )

    match = re.search(GREETING, content, re.IGNORECASE)

    if match and not is_negated(match.start()):
        findings['generic greeting'] = Finding(
            sign='generic greeting',
            message='The email uses a generic greeting.',
            evidence=match.group(0)
        )

    return list(findings.values())
# ------------------------------------------------------------------------------ TODO 4: the links
def link_findings(found_links: list[Link]) -> list[Finding]:
    """Find suspicious signs in email links."""

    findings = {}

    for link in found_links:
        href = (link.href or '').strip()

        if not href:
            continue

        host = host_of(href)

        if not host:
            continue

        def add(sign: str, message: str):
            if sign not in findings:
                findings[sign] = Finding(
                    sign=sign,
                    message=message,
                    evidence=href
                )

        displayed = shown_host(link.text)

        if displayed and registered_domain(displayed) != registered_domain(host):
            add(
                'link mismatch',
                f'Link text shows {displayed}, but destination is {host}'
            )

        if is_ip(host):
            add('ip link', f'Link uses an IP address: {host}')

        if host in SHORTENERS:
            add('shortener', f'Link uses a URL shortener: {host}')

        if any(label.startswith('xn--') for label in host.split('.')):
            add('punycode', f'Link uses a punycode domain: {host}')

        imitation = lookalike(host)

        if imitation:
            add(
                'look-alike link',
                f'Link domain {host} imitates {imitation}'
            )

        if href.lower().startswith('http://'):
            add('http link', f'Link uses unencrypted HTTP: {host}')

    return list(findings.values())
# ------------------------------------------------------------------------------ attachments (done)
def attachment_findings(names: list[str]) -> list[Finding]:
    found = []
    for name in names:
        lower = name.lower()
        ext = Path(lower).suffix
        if ext in RISKY_EXTENSIONS and len(Path(lower).suffixes) > 1:
            found.append(Finding('risky attachment', f'A double extension hides the real file type: {name}', name))
        elif ext in RISKY_EXTENSIONS:
            found.append(Finding('risky attachment', f'An attachment can run as a program or a web page: {name}',
                                 name))
    return found


# ------------------------------------------------------------------------------ TODO 6: the score
def risk(findings: list[Finding]) -> tuple[int, str]:
    """(score, level): add the POINTS of every different sign once (two link mismatches count once), stop at
    100, and take the level from LEVELS: the first whose lowest score the score reaches."""
def risk(findings: list[Finding]) -> tuple[int, str]:
    """Calculate risk score and determine its level."""

    unique_signs = {finding.sign for finding in findings}

    score = sum(
        POINTS[sign]
        for sign in unique_signs
        if sign in POINTS
    )

    score = min(score, 100)

    level = 'Low'

    for minimum, name in LEVELS:
        if score >= minimum:
            level = name
            break

    return score, level
# ------------------------------------------------------------------------------ everything together (done)
def analyse(path) -> Analysis:
    msg = read_email(path)
    subject = str(msg['Subject'] or '')
    s = sender(msg)
    auth = auth_results(msg)
    found_links, names = links(msg), attachments(msg)
    findings = (header_findings(s, auth) + link_findings(found_links) + lure_findings(subject, body_text(msg))
                + attachment_findings(names))
    findings.sort(key=lambda f: -f.points)
    score, level = risk(findings)
    return Analysis(Path(path).name, subject, s, auth, route(msg), found_links, names, findings, score, level)
