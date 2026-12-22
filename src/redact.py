"""Mask passwords, keys and SNMP communities in device output, before it goes into a checklist, a package, an exported
rule or an AI prompt. The untouched output stays in data/evidence and in the run.

A best effort based on the IOS / IOS-XE / NX-OS commands that carry secrets: read what you send outside the team.
"""
import re

MASK = "<MASKED>"
_ENC = r"(?:(?:encrypted|\d{1,2})[ \t]+(?=\S)|(?!(?:encrypted|\d{1,2})[ \t]+\S))"  # the type number in front of a stored secret
# The start of a command: a line's start, also behind what the tool's own notes put in front ("  !! ", "extra: '...",
# "tacacs server A > key ...") or a prompt.
_START = r"(?:^|(?<=['\">#|^])|(?<=!!))[ \t]*"
SECRET_RES = [re.compile(p, re.I | re.M) for p in (
    # enable secret 9 X / username u privilege 15 secret 9 X / password 7 X / snmp ... password X / ppp chap password
    r"((?<!no )(?<!-)\b(?:secret|password)[ \t]+(?:level[ \t]+\d+[ \t]+|role[ \t]+\S+[ \t]+)?" + _ENC + r")(?!encryption\b|strength|policy|peer\b|\d{1,2}[ \t]*$)[^\s:]\S*",
    # key chains / tacacs / radius: key 7 X, key-string 7 X, server-key X, pre-shared-key X (not 'key chain N', 'key 1')
    r"(" + _START + r"(?:key|key-string|server-key|pre-shared-key)[ \t]+(?:address[ \t]+\S+(?:[ \t]+[\d.]+)?[ \t]+key[ \t]+"
    r"|local[ \t]+|remote[ \t]+)?(?!chain\b|config-key\b)(?!\d+[ \t]*(?:$|['\">]))" + _ENC + r")\S+",
    r"(" + _START + r"(?:tacacs|radius)-server[ \t]+(?:host[ \t]+\S+[ \t]+.*?)?key[ \t]+" + _ENC + r")\S+",
    r"(" + _START + r"server-private[ \t]+.*?\bkey[ \t]+" + _ENC + r")\S+",
    r"(" + _START + r"client[ \t]+\S+[ \t]+.*?\bserver-key[ \t]+" + _ENC + r")\S+",
    r"(" + _START + r"key[ \t]+config-key[ \t]+\S+[ \t]+)\S+",
    # ntp authentication-key 1 md5 X 7 / hmac-sha2-256 X ; ip ospf authentication-key 7 X
    r"(\bauthentication-key[ \t]+\d+[ \t]+(?:md5|sha\S*|hmac\S*|cmac\S*)[ \t]+)\S+",
    r"(\bauthentication-key[ \t]+" + _ENC + r")(?!\d+[ \t]+(?:md5|sha|hmac|cmac)|<MASKED>|md5|sha|hmac|cmac)\S+",
    r"(\bmessage-digest-key[ \t]+\d+[ \t]+md5[ \t]+" + _ENC + r")\S+",
    # first-hop redundancy, NHRP, IS-IS / area passwords
    r"(" + _START + r"(?:standby|vrrp|glbp)[ \t]+(?:\d+[ \t]+)?authentication[ \t]+(?:md5[ \t]+key-string[ \t]+|text[ \t]+)?"
    + _ENC + r")(?!md5\b|text\b)\S+",
    r"(\bnhrp[ \t]+authentication[ \t]+)\S+",
    r"(\bmsdp[ \t]+password[ \t]+peer[ \t]+\S+[ \t]+" + _ENC + r")\S+",
    # SNMP: communities, trap hosts, v3 users
    r"(" + _START + r"snmp-server[ \t]+community[ \t]+)\S+",
    r"(" + _START + r"snmp-server[ \t]+host[ \t]+\S+[ \t]+(?:vrf[ \t]+\S+[ \t]+)?(?:(?:traps|informs)[ \t]+)?"
    r"(?:version[ \t]+(?:1|2c)[ \t]+)?)(?!version\b|traps\b|informs\b|vrf\b|use-vrf\b|filter-vrf\b|source-interface\b)\S+",
    r"(" + _START + r"Community name:[ \t]*)\S+",
    r"(" + _START + r"Community(?: SecurityName|Index)?:[ \t]*)\S+",
    r"(\bauth[ \t]+(?:md5|sha\S*)[ \t]+)\S+",
    r"(\bpriv[ \t]+(?:(?:aes(?:-\d+)?|des|3des)(?:[ \t]+(?:128|192|256))?)[ \t]+)\S+",
    r"(\bpriv[ \t]+)(?!aes|des|3des|<MASKED>)\S+(?=[ \t]+localizedkey|[ \t]*$)",
    r"(" + _START + r"snmp-server[ \t]+group[ \t]+)\S+(?=[ \t]+v(?:1|2c)\b)",
    # NX-OS HSRP, key chains, IS-IS, EIGRP, TrustSec, MSDP, addresses with a login, EEM variables
    r"(\bauthentication[ \t]+(?:md5[ \t]+key-string|text)[ \t]+" + _ENC + r")\S+",
    r"(" + _START + r"(?:key-octet-string|area-password|domain-password)[ \t]+" + _ENC + r")\S+",
    r"(\bkey[ \t]+\d+[ \t]+--[ \t]+text[ \t]+)\S+",
    r"(\bpac[ \t]+key[ \t]+" + _ENC + r")\S+",
    r"(\bset-key[ \t]+(?:ascii|hex)[ \t]+" + _ENC + r")\S+",
    r"(\bauthentication[ \t]+mode[ \t]+hmac-sha-256[ \t]+" + _ENC + r")\S+",
    r"(\bmsdp[ \t]+password[ \t]+(?!peer\b)\S+[ \t]+" + _ENC + r")\S+",
    r"(\b[a-z]+://[^\s:/@]+:)[^\s@]+(?=@)",
    r"(" + _START + r"event[ \t]+manager[ \t]+environment[ \t]+\S*(?:pw|pass|secret|key)\S*[ \t]+)\S+",
    # VPN, VTP, wireless / 802.1x supplicant
    r"(\bisakmp[ \t]+key[ \t]+" + _ENC + r")\S+",
    r"(" + _START + r"VTP Password[ \t]*:[ \t]*)\S+",
    r"(" + _START + r"(?:wpa-psk|wpa-psk ascii|psk set-key ascii)[ \t]+" + _ENC + r")\S+",
)]


def redact(text):
    for rx in SECRET_RES:
        text = rx.sub(lambda m: m.group(1) + MASK, text)
    return text


def redact_regex(text):
    """For a rule's regular expression: a plain value goes, a pattern for one (community \\S+) stays."""
    for rx in SECRET_RES:
        text = rx.sub(lambda m: m.group(0) if re.search(r"[\\\[\](){}*+?|]", m.group(0)[len(m.group(1)):])
                      else m.group(1) + MASK, text)
    return text


def redact_prose(text):
    """For sentences people type ("the password must be hashed"): only values that do not look like words go."""
    for rx in SECRET_RES:
        text = rx.sub(lambda m: m.group(0) if m.group(0)[len(m.group(1)):].strip(".,;:!?)'\"").replace("-", "").isalpha()
                      else m.group(1) + MASK, text)
    return text
