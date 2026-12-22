"""Hardening scripts: fix commands per rule, and the scripts generated from them.

Every rule can carry two blocks of fix commands (rule["fix"] = {"low": text, "high": text}):
  low   - low impact: banners, logging, archive, timestamps, disabling legacy services...
  high  - impactful: AAA, SSH algorithms, vty access, port / STP / 802.1x settings, SNMP, routing...
Scripts are always written as two separate files so the low-impact one can be pushed on its own.

Inside fix commands:
  <SOMETHING>              a site value (Team settings > Site values). A fix with a value that is not set is left out
                           of the script until it is
  {each failing section}   on its own line, followed by indented commands: repeat those commands under every
                           section (usually an interface) that failed on the device. Only possible with assessment
                           results, so a baseline script leaves such a fix out.
  {each failing section of condition 2}
                           the same, but only for sections that failed condition 2 of the rule (numbered as in the
                           rule editor). Lets one rule add a command where it is missing (e.g. trust on uplinks)
                           and remove it where it must not be (e.g. trust on access ports).
  ! text                   a comment, copied into the script

Fix commands are reviewed separately from the rule check (Fix commands page): rule tests prove the check works,
not that the fix is right. Only reviewed fixes go into scripts. The review covers the fix AND the rule logic it
depends on ({each failing section of condition 2} points at a condition by number), so changing either sends the
fix back for review.

A script can always be run as it is written. Whatever cannot be complete is left out as a whole and listed, with the
reason, at the top of the script and in <name>_NOT_INCLUDED.txt: values that are not set, ports that could not be
found, a rule that changed since the assessment. Fixes that control logging in to the device are kept together: if
one of them has to be left out, all of them are (a login method without its servers would lock everybody out).
"""
import datetime
import hashlib
import json
import re

import assess
import rules as engine
import store

EACH = "{each failing section}"
EACH_RE = re.compile(r"^\{each failing section(?: of condition (\d+))?\}$", re.I)
PLACEHOLDER_RE = re.compile(r"<[A-Z0-9_ /.-]+>")
IMPACT = {"low": "LOW IMPACT", "high": "IMPACTFUL"}
HEADER_WARNING = {
    "low": ["! Low-impact changes (banners, logging, archive, timestamps, legacy services).",
            "! Still review before use and test on one device first."],
    "high": ["! *** IMPACTFUL CHANGES - these can disconnect management sessions, lock out accounts or change how",
             "! *** traffic is forwarded. Apply in a maintenance window, on ONE device first, with console or",
             "! *** out-of-band access available. Review every line."],
}

DOD_BANNER = """You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.
By using this IS (which includes any device attached to this IS), you consent to the following conditions:
-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.
-At any time, the USG may inspect and seize data stored on this IS.
-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.
-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.
-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."""


def F(low=(), high=()):
    return {"low": "\n".join(low), "high": "\n".join(high)}


def each(*cmds):
    return [EACH] + [f" {c}" for c in cmds]


# ---------------------------------------------------------------- IOS-XE fix commands (Catalyst 9300 / 8300)

ARCHIVE = ["archive", " log config", "  logging enable", "  logging size 1000"]
IOS_LEGACY = ["no service pad", "no service finger", "no service tcp-small-servers", "no service udp-small-servers",
              "no ip finger", "no ip identd", "no ip bootp server", "no ip dns server", "no ip rcmd rcp-enable",
              "no ip rcmd rsh-enable", "no service config", "no ip boot server"]
ACL_LOG = each("! add 'log-input' to every deny statement in this ACL, e.g. <SEQ> deny ip any any log-input")

FIX_IOSXE = {
    "CISC-ND-000010": F(low=["ip http max-connections 2"], high=["line vty 0 4", " session-limit 2"]),
    **{k: F(low=ARCHIVE) for k in ("CISC-ND-000090", "CISC-ND-000100", "CISC-ND-000110", "CISC-ND-000120",
                                   "CISC-ND-000330", "CISC-ND-000880", "CISC-ND-001250", "CISC-ND-001270")},
    "CISC-ND-000140": F(high=["ip access-list extended MGMT_NET", " permit ip <MGMT_SUBNET> <MGMT_WILDCARD> any",
                              " deny ip any any log-input", "line vty 0 4", " access-class MGMT_NET in"]),
    "CISC-ND-000150": F(high=["login block-for 900 attempts 3 within 120"]),
    "CISC-ND-000160": F(low=["banner login ^C", "<DOD_BANNER>", "^C"]),
    "CISC-ND-000210": F(low=["logging userinfo"] + ARCHIVE),
    "CISC-ND-000280": F(low=["service timestamps log datetime msec localtime show-timezone"]),
    "CISC-ND-000290": F(high=ACL_LOG),
    **{k: F(low=["file privilege 15"]) for k in ("CISC-ND-000380", "CISC-ND-000390", "CISC-ND-000460")},
    "CISC-ND-000470": F(low=IOS_LEGACY, high=["no ip http server", "no service call-home"]),
    "CISC-ND-000490": F(high=["! remove every local account except the account of last resort:",
                              "! no username <EXTRA_ACCOUNT>",
                              "aaa authentication login default group <AAA_GROUP> local"]),
    "CISC-ND-000550": F(low=["aaa common-criteria policy PASSWORD_POLICY", " min-length 15"]),
    "CISC-ND-000570": F(low=["aaa common-criteria policy PASSWORD_POLICY", " upper-case 1"]),
    "CISC-ND-000580": F(low=["aaa common-criteria policy PASSWORD_POLICY", " lower-case 1"]),
    "CISC-ND-000590": F(low=["aaa common-criteria policy PASSWORD_POLICY", " numeric-count 1"]),
    "CISC-ND-000600": F(low=["aaa common-criteria policy PASSWORD_POLICY", " special-case 1"]),
    "CISC-ND-000610": F(low=["aaa common-criteria policy PASSWORD_POLICY", " char-changes 8"]),
    "CISC-ND-000620": F(low=["service password-encryption"],
                        high=["no enable password", "enable algorithm-type scrypt secret <ENABLE_SECRET>"]),
    "CISC-ND-000720": F(low=["line con 0", " exec-timeout 5 0", "line vty 0 4", " exec-timeout 5 0",
                             "ip http timeout-policy idle 300 life 86400 requests 10000"]),
    "CISC-ND-000980": F(low=["logging buffered 64000 informational"]),
    "CISC-ND-001000": F(low=["logging trap critical"]),
    "CISC-ND-001030": F(low=["ntp server <NTP_SERVER_1>", "ntp server <NTP_SERVER_2>"]),
    "CISC-ND-001130": F(high=["snmp-server group <SNMP_GROUP> v3 priv read <SNMP_VIEW>",
                              "snmp-server user <SNMP_USER> <SNMP_GROUP> v3 auth sha <AUTH_PASSWORD> priv aes 256 "
                              "<PRIV_PASSWORD>", "no snmp-server community <OLD_COMMUNITY>"]),
    "CISC-ND-001140": F(high=["snmp-server group <SNMP_GROUP> v3 priv read <SNMP_VIEW>",
                              "snmp-server user <SNMP_USER> <SNMP_GROUP> v3 auth sha <AUTH_PASSWORD> priv aes 256 "
                              "<PRIV_PASSWORD>"]),
    "CISC-ND-001150": F(high=["ntp authentication-key 1 hmac-sha2-256 <NTP_KEY>", "ntp authenticate",
                              "ntp trusted-key 1", "ntp server <NTP_SERVER_1> key 1", "ntp server <NTP_SERVER_2> key 1"]),
    "CISC-ND-001200": F(high=["ip ssh version 2", "ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256"]),
    "CISC-ND-001210": F(high=["ip ssh server algorithm encryption aes256-ctr aes192-ctr aes128-ctr"]),
    "CISC-ND-001260": F(low=["login on-failure log", "login on-success log"]),
    "CISC-ND-001370": F(high=["tacacs server <AAA_SERVER_1>", " address ipv4 <AAA_IP_1>", " key <AAA_KEY>",
                              "tacacs server <AAA_SERVER_2>", " address ipv4 <AAA_IP_2>", " key <AAA_KEY>",
                              "aaa group server tacacs+ <AAA_GROUP>", " server name <AAA_SERVER_1>",
                              " server name <AAA_SERVER_2>", "aaa authentication login default group <AAA_GROUP> local"]),
    "CISC-ND-001410": F(low=["file prompt quiet", "event manager applet BACKUP_CONFIG authorization bypass",
                             " event syslog pattern \"%SYS-5-CONFIG_I\"", " action 1 cli command \"enable\"",
                             " action 2 info type routername",
                             " action 3 cli command \"copy running-config scp://<SCP_USER>@<SCP_SERVER>/<SCP_PATH>/"
                             "$_info_routername-running-config\""]),
    "CISC-ND-001440": F(high=["! enroll with a DoD / DoD-approved CA and remove self-signed trustpoints:",
                              "crypto pki trustpoint <DOD_CA_TRUSTPOINT>", " enrollment url <CA_ENROLLMENT_URL>",
                              " revocation-check crl", "! no crypto pki trustpoint <SELF_SIGNED_TRUSTPOINT>"]),
    "CISC-ND-001450": F(low=["logging host <SYSLOG_SERVER_1>", "logging host <SYSLOG_SERVER_2>"]),
    "CISC-ND-001470": F(high=["! upgrade the device to a Cisco-supported IOS-XE release (not a config change)"]),
    "CISC-RT-000050": F(high=["key chain <KEY_CHAIN>", " key 1", "  key-string <ROUTING_KEY>",
                              "  cryptographic-algorithm hmac-sha-256",
                              "  send-lifetime 00:00:00 <START_DATE> duration 180",
                              "  accept-lifetime 00:00:00 <START_DATE> duration 180",
                              "interface <ROUTING_INTERFACE>", " ip ospf authentication key-chain <KEY_CHAIN>"]),
    "CISC-RT-000060": F(high=["! shut down routed interfaces that are not in use:",
                              "interface <UNUSED_INTERFACE>", " shutdown"]),
    "CISC-RT-000090": F(low=["no service config", "! also remove any 'boot network' and 'cns' lines"]),
    "CISC-RT-000120": F(high=["! Catalyst 9300: keep the built-in 'policy-map system-cpp-policy' and tune rates;",
                              "! Catalyst 8300: build a CoPP policy-map and apply it:",
                              "control-plane", " service-policy input <COPP_POLICY>"]),
    "CISC-RT-000150": F(high=["no ip gratuitous-arps"]),
    "CISC-RT-000160": F(low=each("no ip directed-broadcast")),
    "CISC-RT-000170": F(low=each("no ip unreachables")),
    "CISC-RT-000180": F(low=each("no ip mask-reply")),
    "CISC-RT-000190": F(low=each("no ip redirects")),
    "CISC-RT-000200": F(high=each("! add 'log' or 'log-input' to every deny statement in this ACL")),
    "CISC-RT-000210": F(high=ACL_LOG),
    "CISC-RT-000220": F(high=ACL_LOG),
    "CISC-RT-000230": F(low=["line aux 0", " no exec", " transport input none"]),
    "CISC-RT-000235": F(low=["ip cef", "ipv6 cef"]),
    "CISC-RT-000236": F(low=["ipv6 hop-limit 64"]),
    "CISC-RT-000237": F(high=["! replace any FEC0::/10 (site-local) IPv6 addresses with global or ULA addresses"]),
    "CISC-RT-000360": F(high=["no lldp run"]),
    "CISC-RT-000370": F(high=["no cdp run", "! (IP phones use CDP for the voice VLAN - use per-interface "
                                            "'no cdp enable' on external interfaces instead if needed)"]),
    "CISC-RT-000380": F(high=each("no ip proxy-arp")),
    "CISC-RT-000470": F(high=["router bgp <ASN>", " neighbor <EBGP_PEER> ttl-security hops 1"]),
    "CISC-RT-000490": F(high=["! build the Bogon prefix list (see check text) and apply it inbound to every eBGP peer:",
                              "router bgp <ASN>", " neighbor <EBGP_PEER> prefix-list <BOGON_PREFIX_LIST> in"]),
    "CISC-RT-000500": F(high=["ip prefix-list <INBOUND_FILTER> seq <SEQ> deny <LOCAL_AS_PREFIX> le 32",
                              "router bgp <ASN>", " neighbor <EBGP_PEER> prefix-list <INBOUND_FILTER> in"]),
    "CISC-RT-000510": F(high=["router bgp <ASN>", " neighbor <CE_PEER> prefix-list <CUSTOMER_PREFIX_LIST> in"]),
    "CISC-RT-000520": F(high=["router bgp <ASN>", " neighbor <CE_PEER> prefix-list <ADVERTISE_PREFIX_LIST> out"]),
    "CISC-RT-000530": F(high=["router bgp <ASN>", " neighbor <EBGP_PEER> prefix-list <FILTER_CORE_PREFIXES> out"]),
    "CISC-RT-000540": F(high=["router bgp <ASN>", " bgp enforce-first-as"]),
    "CISC-RT-000550": F(high=["ip as-path access-list <AS_PATH_ACL> permit ^<CUSTOMER_AS>$",
                              "router bgp <ASN>", " neighbor <CE_PEER> filter-list <AS_PATH_ACL> in"]),
    "CISC-RT-000560": F(high=["router bgp <ASN>", " neighbor <EBGP_PEER> maximum-prefix <MAX_PREFIXES>"]),
    "CISC-RT-000570": F(high=["ip prefix-list FILTER_PREFIX_LENGTH seq 5 permit 0.0.0.0/0 ge 8 le 24",
                              "ip prefix-list FILTER_PREFIX_LENGTH seq 10 deny 0.0.0.0/0 le 32",
                              "router bgp <ASN>", " neighbor <EBGP_PEER> prefix-list FILTER_PREFIX_LENGTH in"]),
    "CISC-RT-000580": F(high=["router bgp <ASN>", " neighbor <IBGP_PEER> update-source Loopback0"]),
    "CISC-RT-000590": F(high=["mpls ldp router-id Loopback0 force"]),
    "CISC-RT-000600": F(high=["router ospf <OSPF_PROCESS>", " mpls ldp sync"]),
    "CISC-RT-000610": F(high=["ip rsvp signalling rate-limit period 30 burst 9 maxsize 2100 limit 50"]),
    "CISC-RT-000620": F(high=["no mpls ip propagate-ttl"]),
    "CISC-RT-000690": F(high=["! remove 'no-split-horizon' from VFI neighbor statements (mesh VPLS only)"]),
    "CISC-RT-000700": F(high=each("storm-control broadcast cir <STORM_CIR>")),
    "CISC-RT-000710": F(low=["ip igmp snooping"]),
    "CISC-RT-000720": F(high=["bridge-domain <BRIDGE_DOMAIN>", " mac limit maximum addresses <MAX_MACS>"]),
    "CISC-RT-000750": F(high=["ip options drop"]),
    "CISC-RT-000760": F(high=["! build the QoS class-maps / policy-map per the GIG QoS profile, then on each interface:",
                              "interface <INTERFACE>", " service-policy output <QOS_POLICY>"]),
    "CISC-RT-000770": F(high=["! build the QoS class-maps / policy-map per the GIG QoS profile, then on each interface:",
                              "interface <INTERFACE>", " service-policy output <QOS_POLICY>"]),
    "CISC-RT-000780": F(high=["class-map match-all SCAVENGER", " match ip dscp cs1", "policy-map <QOS_POLICY>",
                              " class SCAVENGER", "  bandwidth percent 5"]),
    "CISC-RT-000800": F(high=each("ip pim neighbor-filter <PIM_NEIGHBOR_ACL>")),
    "CISC-RT-000810": F(high=["interface <EDGE_INTERFACE>", " ip multicast boundary <MULTICAST_SCOPE_ACL>"]),
    "CISC-RT-000820": F(high=["ip pim accept-register list <PIM_REGISTER_ACL>", "ip pim register-rate-limit <RATE>"]),
    "CISC-RT-000830": F(high=["ip pim accept-register list <PIM_REGISTER_ACL>"]),
    "CISC-RT-000840": F(high=["ip pim accept-rp <RP_ADDRESS> <PIM_JOIN_ACL>"]),
    "CISC-RT-000850": F(high=["ip pim register-rate-limit <RATE>"]),
    "CISC-RT-000860": F(high=each("ip igmp access-group <IGMP_JOIN_ACL>")),
    "CISC-RT-000870": F(high=each("ip igmp access-group <IGMP_JOIN_ACL>")),
    "CISC-RT-000880": F(high=["ip igmp limit <IGMP_LIMIT>"]),
    "CISC-RT-000890": F(high=["ip pim spt-threshold infinity"]),
    "CISC-RT-000910": F(high=["ip msdp password peer <MSDP_PEER> <MSDP_KEY>"]),
    "CISC-RT-000920": F(high=["ip msdp sa-filter in <MSDP_PEER> list <INBOUND_SA_ACL>"]),
    "CISC-RT-000930": F(high=["ip msdp sa-filter out <MSDP_PEER> list <OUTBOUND_SA_ACL>"]),
    "CISC-RT-000940": F(high=["ip msdp sa-limit <MSDP_PEER> <SA_LIMIT>"]),
    "CISC-RT-000950": F(high=["ip msdp peer <MSDP_PEER> connect-source Loopback0"]),
    # ---- L2S (Catalyst 9300)
    "CISC-L2-000020": F(high=["dot1x system-auth-control", "{each failing section of condition 1}",
                              " dot1x pae authenticator", " mab", "{each failing section of condition 2}",
                              " authentication port-control auto", "{each failing section of condition 4}",
                              " no authentication open", " authentication port-control auto"],
                        low=["{each failing section of condition 3}", " switchport access vlan <PARKING_VLAN>"]),
    "CISC-L2-000030": F(high=["vtp mode off"]),
    "CISC-L2-000040": F(high=["! build the QoS policy per the site QoS design, then on each port:",
                              "interface <INTERFACE>", " service-policy output <QOS_POLICY>"]),
    "CISC-L2-000090": F(high=each("spanning-tree guard root")),
    "CISC-L2-000100": F(high=["spanning-tree portfast edge bpduguard default"]),
    "CISC-L2-000110": F(high=["spanning-tree loopguard default"]),
    "CISC-L2-000120": F(high=each("switchport block unicast")),
    "CISC-L2-000130": F(high=["{each failing section of condition 3}", " ip dhcp snooping trust",
                              "{each failing section of condition 4}", " no ip dhcp snooping trust",
                              "ip dhcp snooping vlan <USER_VLANS>", "ip dhcp snooping"]),
    "CISC-L2-000140": F(high=each("ip verify source")),
    "CISC-L2-000150": F(high=["{each failing section of condition 2}", " ip arp inspection trust",
                              "{each failing section of condition 3}", " no ip arp inspection trust",
                              "ip arp inspection vlan <USER_VLANS>"]),
    "CISC-L2-000160": F(high=each("storm-control broadcast level <STORM_LEVEL_PERCENT>")),
    "CISC-L2-000170": F(low=["ip igmp snooping"]),
    "CISC-L2-000180": F(high=["spanning-tree mode rapid-pvst"]),
    "CISC-L2-000190": F(high=["udld enable"]),
    "CISC-L2-000200": F(high=["! for every port showing 'Negotiation of Trunking: On':",
                              "interface <PORT>", " switchport mode <ACCESS_OR_TRUNK>", " switchport nonegotiate"]),
    "CISC-L2-000210": F(low=each("switchport access vlan <PARKING_VLAN>")),
    "CISC-L2-000220": F(high=["! move every port listed under VLAN 1 to its proper VLAN:",
                              "interface <PORT>", " switchport access vlan <USER_VLAN>"]),
    "CISC-L2-000230": F(high=each("switchport trunk allowed vlan remove 1")),
    "CISC-L2-000240": F(high=["! move management to a dedicated VLAN first, then:",
                              "interface Vlan1", " no ip address", " shutdown"]),
    "CISC-L2-000260": F(high=each("switchport trunk native vlan <NATIVE_VLAN>")),
    "CISC-L2-000250": F(high=["{each failing section of condition 1}", " switchport mode access",
                              " switchport nonegotiate"],
                        low=["{each failing section of condition 2}",
                             " ! label this port: description UPLINK - ... / DOWNLINK - ... / ACCESS - ... / TRUSTED - ..."]),
}


# ---------------------------------------------------------------- NX-OS fix commands (Nexus 9000)

NX_ACCT = F(low=["aaa accounting default group <AAA_GROUP>"])

FIX_NXOS = {
    "CISC-ND-000010": F(high=["line vty", "  session-limit 2"]),
    **{k: NX_ACCT for k in ("CISC-ND-000090", "CISC-ND-000100", "CISC-ND-000110", "CISC-ND-000120", "CISC-ND-000210",
                            "CISC-ND-000330", "CISC-ND-000880", "CISC-ND-000940", "CISC-ND-001240", "CISC-ND-001250",
                            "CISC-ND-001270")},
    "CISC-ND-000140": F(high=["ip access-list MGMT_NET", "  10 permit ip <MGMT_SUBNET_CIDR> any",
                              "  20 deny ip any any log", "interface mgmt0", "  ip access-group MGMT_NET in",
                              "line vty", "  access-class MGMT_NET in"]),
    "CISC-ND-000150": F(high=["ssh login-attempts 3"]),
    "CISC-ND-000160": F(low=["banner motd ^", "<DOD_BANNER>", "^"]),
    "CISC-ND-000290": F(low=["logging ip access-list cache entries 8000"],
                        high=each("! add 'log' to every deny statement in this ACL")),
    "CISC-ND-000470": F(high=["no feature telnet"]),
    "CISC-ND-000490": F(high=["! remove every local account except the account of last resort:",
                              "! no username <EXTRA_ACCOUNT>",
                              "! and remove any 'no aaa authentication login default fallback error local'"]),
    "CISC-ND-000530": F(high=["ssh macs hmac-sha2-256 hmac-sha2-512"]),
    **{k: F(low=["password strength-check"]) for k in ("CISC-ND-000570", "CISC-ND-000580", "CISC-ND-000590",
                                                         "CISC-ND-000600")},
    "CISC-ND-000720": F(low=["line console", "  exec-timeout 5", "line vty", "  exec-timeout 5"]),
    "CISC-ND-000980": F(low=["logging logfile messages 6 size 4194304"]),
    "CISC-ND-001000": F(low=["logging server <SYSLOG_SERVER_1> 6 use-vrf management"]),
    "CISC-ND-001030": F(low=["ntp server <NTP_SERVER_1> use-vrf management", "ntp server <NTP_SERVER_2> use-vrf management"]),
    "CISC-ND-001130": F(high=["snmp-server user <SNMP_USER> network-operator auth sha <AUTH_PASSWORD> priv aes-128 "
                              "<PRIV_PASSWORD>", "! remove or re-key the default 'admin' SNMP user (auth md5)",
                              "no snmp-server community <OLD_COMMUNITY>"]),
    "CISC-ND-001140": F(high=["snmp-server user <SNMP_USER> network-operator auth sha <AUTH_PASSWORD> priv aes-128 "
                              "<PRIV_PASSWORD>"]),
    "CISC-ND-001200": F(high=["ssh macs hmac-sha2-256 hmac-sha2-512"]),
    "CISC-ND-001210": F(high=["ssh ciphers aes256-ctr aes128-ctr"]),
    "CISC-ND-001220": F(high=["copp profile strict"]),
    "CISC-ND-001260": F(low=["logging level authpri 6", "logging logfile messages 6"]),
    "CISC-ND-001280": F(low=["logging level authpri 6"]),
    "CISC-ND-001310": F(low=["logging server <SYSLOG_SERVER_1> 6 use-vrf management"]),
    "CISC-ND-001370": F(high=["tacacs-server host <AAA_IP_1> key <AAA_KEY>", "tacacs-server host <AAA_IP_2> key <AAA_KEY>",
                              "aaa group server tacacs+ <AAA_GROUP>", "    server <AAA_IP_1>", "    server <AAA_IP_2>",
                              "    use-vrf management", "aaa authentication login default group <AAA_GROUP>",
                              "aaa authentication login console group <AAA_GROUP>"]),
    "CISC-ND-001410": F(low=["event manager applet BACKUP_CONFIG", "  event syslog pattern \"VSHD_SYSLOG_CONFIG_I\"",
                             "  action 1 cli copy running-config scp://<SCP_USER>@<SCP_SERVER>/<SCP_PATH>/nx-config "
                             "vrf management"]),
    "CISC-ND-001440": F(high=["! enroll with a DoD / DoD-approved CA (NX-OS uses cut-and-paste enrollment):",
                              "crypto ca trustpoint <DOD_CA_TRUSTPOINT>", "  enrollment terminal"]),
    "CISC-ND-001450": F(low=["logging server <SYSLOG_SERVER_1> 6 use-vrf management",
                             "logging server <SYSLOG_SERVER_2> 6 use-vrf management"]),
    "CISC-ND-001470": F(high=["! upgrade the switch to a Cisco-supported NX-OS release (not a config change)"]),
    # ---- L2S
    "CISC-L2-000020": F(high=["feature dot1x", "{each failing section of condition 1}", "  dot1x port-control auto"]),
    "CISC-L2-000080": F(high=["feature dot1x", "{each failing section of condition 1}", "  dot1x port-control auto"]),
    "CISC-L2-000030": F(high=["no feature vtp", "! or: vtp mode transparent"]),
    "CISC-L2-000060": F(low=["! confirm SPAN is available: monitor session <N> / source interface <PORT> both / "
                             "destination interface <PORT>"]),
    "CISC-L2-000070": F(low=["! confirm SPAN is available: monitor session <N> / source interface <PORT> both / "
                             "destination interface <PORT>"]),
    "CISC-L2-000090": F(high=each("spanning-tree guard root")),
    "CISC-L2-000100": F(high=["spanning-tree port type edge bpduguard default"]),
    "CISC-L2-000110": F(high=["spanning-tree loopguard default"]),
    "CISC-L2-000120": F(high=each("switchport block unicast")),
    "CISC-L2-000130": F(high=["feature dhcp",
                              "{each failing section of condition 3}", "  ip dhcp snooping trust",
                              "{each failing section of condition 4}", "  no ip dhcp snooping trust",
                              "ip dhcp snooping", "ip dhcp snooping vlan <USER_VLANS>"]),
    "CISC-L2-000140": F(high=each("ip verify source dhcp-snooping-vlan")),
    "CISC-L2-000150": F(high=["{each failing section of condition 2}", "  ip arp inspection trust",
                              "{each failing section of condition 3}", "  no ip arp inspection trust",
                              "ip arp inspection vlan <USER_VLANS>"]),
    "CISC-L2-000160": F(high=each("storm-control broadcast level <STORM_LEVEL_PERCENT>")),
    "CISC-L2-000170": F(low=["ip igmp snooping"]),
    "CISC-L2-000190": F(high=["feature udld"]),
    "CISC-L2-000210": F(low=each("switchport access vlan <PARKING_VLAN>")),
    "CISC-L2-000220": F(high=each("switchport access vlan <USER_VLAN>")),
    "CISC-L2-000230": F(high=each("switchport trunk allowed vlan remove 1")),
    "CISC-L2-000240": F(high=["! move management to a dedicated VLAN first, then:",
                              "interface Vlan1", "  no ip address", "  shutdown"]),
    "CISC-L2-000260": F(high=each("switchport trunk native vlan <NATIVE_VLAN>")),
    # ---- RTR
    "CISC-RT-000020": F(high=["! configure authentication for every routing protocol, e.g. OSPF:",
                              "interface <ROUTING_INTERFACE>", "  ip ospf authentication key-chain <KEY_CHAIN>",
                              "! BGP: router bgp <ASN> / neighbor <PEER> / password 3 <KEY>"]),
    "CISC-RT-000030": F(high=["! set accept-lifetime / send-lifetime of 180 days or less on every key in the key chains"]),
    "CISC-RT-000040": F(high=["interface <ROUTING_INTERFACE>", "  ip ospf authentication message-digest",
                              "  ip ospf message-digest-key 1 md5 3 <KEY>"]),
    "CISC-RT-000050": F(high=["key chain <KEY_CHAIN>", "  key 1", "    key-string <ROUTING_KEY>",
                              "    cryptographic-algorithm hmac-sha-256",
                              "interface <ROUTING_INTERFACE>", "  ip ospf authentication key-chain <KEY_CHAIN>"]),
    "CISC-RT-000060": F(high=["! shut down routed interfaces that are not in use:",
                              "interface <UNUSED_INTERFACE>", "  shutdown"]),
    "CISC-RT-000080": F(high=["! disable Smart Call Home: callhome / no enable (confirm syntax for the release)"]),
    "CISC-RT-000120": F(high=["copp profile strict"]),
    "CISC-RT-000140": F(high=["! in the external and internal ACLs, before any ICMP permit:",
                              "ip access-list <ACL>", "  <SEQ> deny icmp any <DEVICE_ADDRESS>/32 fragments log"]),
    "CISC-RT-000150": F(high=each("no ip arp gratuitous request")),
    "CISC-RT-000160": F(low=each("no ip directed-broadcast")),
    "CISC-RT-000170": F(low=each("no ip unreachables")),
    "CISC-RT-000190": F(low=each("no ip redirects")),
    "CISC-RT-000200": F(high=each("! add 'log' to every deny statement in this ACL")),
    "CISC-RT-000236": F(low=["! on every IPv6 interface:", "interface <IPV6_INTERFACE>", "  ipv6 nd hop-limit 64"]),
    "CISC-RT-000237": F(high=["! replace any FEC0::/10 (site-local) IPv6 addresses"]),
    "CISC-RT-000350": F(low=["no ip source-route"]),
    "CISC-RT-000360": F(high=["no feature lldp"]),
    "CISC-RT-000370": F(high=["no cdp enable"]),
    "CISC-RT-000380": F(high=each("no ip proxy-arp")),
    "CISC-RT-000470": F(high=["router bgp <ASN>", "  neighbor <EBGP_PEER>", "    no disable-connected-check"]),
    "CISC-RT-000490": F(high=["! build the Bogon prefix list (see check text), then for every eBGP peer:",
                              "router bgp <ASN>", "  neighbor <EBGP_PEER>", "    address-family ipv4 unicast",
                              "      prefix-list <BOGON_PREFIX_LIST> in"]),
    "CISC-RT-000500": F(high=["ip prefix-list <INBOUND_FILTER> seq <SEQ> deny <LOCAL_AS_PREFIX> le 32",
                              "router bgp <ASN>", "  neighbor <EBGP_PEER>", "    address-family ipv4 unicast",
                              "      prefix-list <INBOUND_FILTER> in"]),
    "CISC-RT-000510": F(high=["router bgp <ASN>", "  neighbor <CE_PEER>", "    address-family ipv4 unicast",
                              "      prefix-list <CUSTOMER_PREFIX_LIST> in"]),
    "CISC-RT-000520": F(high=["router bgp <ASN>", "  neighbor <CE_PEER>", "    address-family ipv4 unicast",
                              "      prefix-list <ADVERTISE_PREFIX_LIST> out"]),
    "CISC-RT-000530": F(high=["router bgp <ASN>", "  neighbor <EBGP_PEER>", "    address-family ipv4 unicast",
                              "      prefix-list <FILTER_CORE_PREFIXES> out"]),
    "CISC-RT-000540": F(high=["router bgp <ASN>", "  enforce-first-as"]),
    "CISC-RT-000550": F(high=["ip as-path access-list <AS_PATH_ACL> permit ^<CUSTOMER_AS>$", "router bgp <ASN>",
                              "  neighbor <CE_PEER>", "    address-family ipv4 unicast",
                              "      filter-list <AS_PATH_ACL> in"]),
    "CISC-RT-000560": F(high=["router bgp <ASN>", "  neighbor <EBGP_PEER>", "    address-family ipv4 unicast",
                              "      maximum-prefix <MAX_PREFIXES>"]),
    "CISC-RT-000570": F(high=["ip prefix-list FILTER_PREFIX_LENGTH seq 5 permit 0.0.0.0/0 ge 8 le 24",
                              "ip prefix-list FILTER_PREFIX_LENGTH seq 10 deny 0.0.0.0/0 le 32",
                              "router bgp <ASN>", "  neighbor <EBGP_PEER>", "    address-family ipv4 unicast",
                              "      prefix-list FILTER_PREFIX_LENGTH in"]),
    "CISC-RT-000580": F(high=["router bgp <ASN>", "  neighbor <IBGP_PEER>", "    update-source loopback0"]),
    "CISC-RT-000590": F(high=["mpls ldp configuration", "  router-id loopback0 force"]),
    "CISC-RT-000600": F(high=["router ospf <OSPF_PROCESS>", "  mpls ldp sync"]),
    "CISC-RT-000620": F(high=["no mpls ip propagate-ttl"]),
    "CISC-RT-000710": F(low=["ip igmp snooping"]),
    "CISC-RT-000750": F(low=["no ip source-route"]),
    "CISC-RT-000760": F(high=["! build the QoS policy per the GIG QoS profile, then on each interface:",
                              "interface <INTERFACE>", "  service-policy type qos output <QOS_POLICY>"]),
    "CISC-RT-000770": F(high=["! build the QoS policy per the GIG QoS profile, then on each interface:",
                              "interface <INTERFACE>", "  service-policy type qos output <QOS_POLICY>"]),
    "CISC-RT-000780": F(high=["class-map type qos match-all SCAVENGER", "  match dscp 8",
                              "! add the SCAVENGER class with low bandwidth to <QOS_POLICY>"]),
    "CISC-RT-000800": F(high=each("ip pim neighbor-policy prefix-list <PIM_NEIGHBOR_LIST>")),
    "CISC-RT-000810": F(high=["interface <EDGE_INTERFACE>", "  ip pim border"]),
    "CISC-RT-000820": F(high=["ip pim register-policy <PIM_REGISTER_FILTER>"]),
    "CISC-RT-000830": F(high=["ip pim register-policy <PIM_REGISTER_FILTER>"]),
    "CISC-RT-000840": F(high=each("ip pim jp-policy <PIM_JOIN_FILTER> in")),
    "CISC-RT-000860": F(high=each("ip igmp report-policy <ALLOWED_GROUPS>")),
    "CISC-RT-000870": F(high=each("ip igmp report-policy <ALLOWED_SOURCES>")),
    "CISC-RT-000880": F(high=each("ip igmp state-limit <IGMP_LIMIT>")),
    "CISC-RT-000890": F(high=["ip pim spt-threshold infinity group-list <SPT_GROUPS>"]),
    "CISC-RT-000910": F(high=["ip msdp password <MSDP_PEER> <MSDP_KEY>"]),
    "CISC-RT-000920": F(high=["ip msdp sa-policy <MSDP_PEER> <INBOUND_SA_FILTER> in"]),
    "CISC-RT-000930": F(high=["ip msdp sa-policy <MSDP_PEER> <OUTBOUND_SA_FILTER> out"]),
    "CISC-RT-000940": F(high=["ip msdp sa-limit <MSDP_PEER> <SA_LIMIT>"]),
    "CISC-RT-000950": F(high=["ip msdp peer <MSDP_PEER> connect-source loopback0 remote-as <ASN>"]),
    "CISC-L2-000250": F(high=["{each failing section of condition 1}", "  switchport mode access"],
                        low=["{each failing section of condition 2}",
                             "  ! label this port: description UPLINK - ... / DOWNLINK - ... / ACCESS - ... / TRUSTED - ..."]),
}

FIX_LIBRARY = {"IOSXE_SW": FIX_IOSXE, "IOSXE_RTR": FIX_IOSXE, "NXOS": FIX_NXOS}


def starter_fix(platform, rule_ver):
    return dict(FIX_LIBRARY.get(platform, {}).get(rule_ver) or {"low": "", "high": ""})


# ---------------------------------------------------------------- script generation

def _header_for(cond):
    section = cond.get("section", "")
    only = next((f.lower() for f in (cond.get("only") or "").split("\n") if f.strip().lower().startswith("role:")), "")
    if "interface" in section:
        role = "_".join(n.strip() for n in only.strip()[5:].split(",") if n.strip()).upper() if only else ""
        return f"interface <{role + '_' if role else ''}INTERFACE>"
    if cond.get("section_how") == "regex" or not section.strip():
        return "<SECTION>"
    return f"{section.strip()} <{section.strip().split()[-1].upper().replace('-', '_')}>"


def _placeholder_header(rule, condition=None):
    """Header used for {each failing section ...} when there are no assessment results."""
    conds = (rule.get("pass_logic") or {}).get("conditions", [])
    if condition and 0 < condition <= len(conds):
        return _header_for(conds[condition - 1])
    for cond in conds:
        if cond.get("scope") == "every":
            return _header_for(cond)
    return "interface <INTERFACE>"


class NotComplete(Exception):
    """This fix cannot be written for this device as something that is safe to run; the text says why."""


def _what_is_missing(conditions, n):
    cond = conditions[int(n) - 1] if 0 < int(n) <= len(conditions) else {}
    roles = [f for f in engine.filter_lines(cond.get("only")) if engine.is_role(f)]
    if roles:
        return "port with the role " + " / ".join(engine.role_names(roles[0]))
    return f"section matching '{cond.get('section') or 'the condition'}'"


# A site value's name is strict (PLACEHOLDER_RE); anything else that looks like text somebody still has to replace:
# <ntp_server>, <YOUR KEY, HERE>, {NTP_SERVER}. (<189> is a syslog priority.)
TO_REPLACE_RE = re.compile(r"<[^<>\n]*\b(your|here|insert|replace|enter)\b[^<>\n]*>", re.I)  # in a banner's text
UNFILLED_RE = re.compile(r"<(?!\d+>)[^<>\n@]{1,60}>|\{[^{}\n]{1,60}\}")
BANNER_RE = re.compile(r"^\s*banner\s+(?:(?:motd|login|exec|incoming|slip-ppp|prompt-timeout|config-save)\s+)?(\S)", re.I)


def banner_lines(lines):
    """[(line, the banner's delimiter when this line is text inside a banner, else '')]. NotComplete when a banner is
    never closed: every command after it would become banner text."""
    out, delim = [], ""
    for line in lines:
        if delim:
            out.append((line, delim))
            if delim in line:
                delim = ""
            continue
        out.append((line, ""))
        m = BANNER_RE.match(line)
        if m and m.group(1) not in line[m.end(1):] and not PLACEHOLDER_RE.match(line[m.start(1):]):
            delim = m.group(1)
    if delim:
        raise NotComplete(f"its banner is not closed (no line with the end character {delim})")
    return out


def commands_only(lines):
    """The lines a device runs as commands: no comments, no banner text."""
    try:
        return [l for l, inside in banner_lines(lines) if not inside and l.strip() and not l.lstrip().startswith("!")]
    except NotComplete:
        return [l for l in lines if l.strip() and not l.lstrip().startswith("!")]


def fix_problems(rule, fix):
    """Reasons fix commands cannot work as typed, whatever the device: [plain sentences]."""
    out = []
    conditions = (rule.get("pass_logic") or {}).get("conditions", [])
    for name in ("low", "high"):
        lines = (fix.get(name) or "").splitlines()
        try:
            banner_lines(lines)
        except NotComplete as e:
            out.append(str(e))
        for i, line in enumerate(lines):
            m = EACH_RE.match(line.strip())
            wipes = re.match(r"\s*(do\s+)?(reload|write\s+erase|wr\s+er\w*|erase|format|delete)\b", line, re.I)
            if wipes:
                out.append(f"'{line.strip()}' would restart or wipe the switch and cannot be in a hardening script")
            if line.strip().startswith("{") and not m:
                out.append(f"'{line.strip()}' is not a line the tool knows. Use {EACH} or "
                           "{each failing section of condition N}")
            elif m:
                if not any(l[:1] in (" ", "\t") and l.strip() for l in
                           [x for x in lines[i + 1:] if x.strip()][:1]):
                    out.append(f"there are no indented commands under '{line.strip()}'")
                if m.group(1) and not 0 < int(m.group(1)) <= len(conditions):
                    out.append(f"'{line.strip()}': the rule has {len(conditions)} condition(s)")
    return out


# Turning on DHCP snooping or ARP inspection drops traffic on every port that is not trusted yet.
PROTECTION_RE = re.compile(r"^(ip dhcp snooping|ip arp inspection vlan)\b")


def trust_first(lines):
    """Trust the uplinks before the protection is switched on, whatever order the fix was typed in."""
    if not any(re.match(r"^\s+ip (dhcp snooping|arp inspection) trust\b", l) for l in lines):
        return lines
    enable = [l for l in lines if PROTECTION_RE.match(l)]
    return [l for l in lines if not PROTECTION_RE.match(l)] + enable


def render(fix_text, failed_sections, placeholder, by_condition=None, rule=None, have_results=None, no_sections=()):
    """Expand {each failing section [of condition N]} blocks. Returns the command lines.

    failed_sections: every failing section; by_condition: {"2": [...]} per condition. With assessment results
    (have_results True) a block whose condition passed is left out, and NotComplete is raised when it failed
    because no matching section exists; without results a placeholder is written.
    no_sections: the conditions (numbers as text) that found nothing to check, even if that counts as a pass.
    """
    if have_results is None:
        have_results = bool(failed_sections)
    conditions = ((rule or {}).get("pass_logic") or {}).get("conditions", [])
    problems = fix_problems(rule, {"high": fix_text}) if rule else []
    if problems:
        raise NotComplete("the fix commands need a correction (Set up and rules > Fix commands): " + problems[0])
    lines, out, i = (fix_text or "").splitlines(), [], 0
    while i < len(lines):
        m = EACH_RE.match(lines[i].strip())
        if m:
            block, i = [], i + 1
            while i < len(lines) and (lines[i][:1] in (" ", "\t") or not lines[i].strip()):
                if lines[i].strip():
                    block.append(lines[i])
                i += 1
            if m.group(1):
                n = int(m.group(1))
                failed = (by_condition or {}).get(str(n), [])
                header = _placeholder_header(rule, n) if rule else placeholder
            else:
                failed, header = failed_sections, placeholder
            if have_results and not failed:
                # Either that condition passed (nothing to fix), or it failed because no such port was found.
                n = m.group(1)
                empty = [k for k, found in (by_condition or {}).items() if not found and (k == n or not n)
                         and (n or not conditions or conditions[int(k) - 1].get("scope") != "all")]
                trusts = any(re.search(r"\btrust\b", b) and not b.strip().startswith("no ") for b in block)
                if trusts and not empty and (n in no_sections if n else no_sections):
                    empty = [n or no_sections[0]]
                if empty:
                    raise NotComplete("no " + _what_is_missing(conditions, empty[0]) + " was found on this device, so "
                                      "the ports to change are not known. Check the port labels (interface "
                                      "descriptions, Team settings > Port roles)")
                continue
            heads = failed or [header]
            if not failed:
                out.append("! EDIT: repeat this block for every section that needs it")
            if failed and conditions:
                used = [conditions[int(m.group(1)) - 1]] if m.group(1) else [
                    conditions[int(k) - 1] for k, found in (by_condition or {}).items() if found and int(k) <= len(conditions)]
                if any(h[:1] in (" ", "\t") for h in failed) or any(
                        not re.match(r"sh\S*\s+(run|start)", c.get("command", ""), re.I) for c in used):
                    raise NotComplete("the failing sections are not first-level sections of the running-config (they sit "
                                      "inside another section, or come from another show command), so the tool cannot "
                                      "write the commands that lead to them")
            if not commands_only(block):
                raise NotComplete("its commands per section are only comments: make this change by hand")
            for head in heads:
                out.append(head)
                out += block
                out.append("exit")
            continue
        out.append(lines[i])
        i += 1
    return trust_first(out)


def has_fix(rule):
    fix = rule.get("fix") or {}
    return bool((fix.get("low") or "").strip() or (fix.get("high") or "").strip())


FIX_STATUS = {"none": "No fix commands", "unreviewed": "Not reviewed", "stale": "Rule changed - re-check",
              "reviewed": "Reviewed"}


def fix_hash(rule):
    """Fingerprint of the fix commands and the rule logic they depend on."""
    fix = rule.get("fix") or {}
    basis = {"fix": {k: (fix.get(k) or "").strip() for k in ("low", "high")},
             **{k: rule.get(k) for k in ("commands", "pass_logic", "na_enabled", "na_logic")}}
    return hashlib.sha256(json.dumps(basis, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def fix_status(rule):
    """'none', 'unreviewed', 'stale' (fix or rule logic changed since the review) or 'reviewed'."""
    if not has_fix(rule):
        return "none"
    review = rule.get("fix_review")
    if not review:
        return "unreviewed"
    return "reviewed" if review.get("hash") == fix_hash(rule) else "stale"


class FixChanged(Exception):
    """A teammate changed the rule's logic or fix commands since they were put on screen."""


def save_fix(rule_id, fix, reviewed, seen=None):
    """Store a rule's fix commands (kept in its history) and optionally mark them reviewed. Returns the rule.
    seen: fix_hash of the rule as the reviewer saw it; raises FixChanged when it is another one by now."""
    def change(r):
        if seen is not None and fix_hash(r) != seen:
            raise FixChanged(rule_id)
        if (r.get("fix") or {}) != fix:
            r.setdefault("history", []).append({k: v for k, v in r.items() if k not in ("history", "review_log")})
            r["fix"] = fix
        if reviewed:
            r["fix_review"] = {"by": store.current_user(), "at": store.now(), "hash": fix_hash(r)}
    return store.modify_rule(rule_id, change)


# ---------------------------------------------------------------- team site values

# Site values (Team settings > Site values): long or site-specific text written ONCE and referred to by name in fix
# commands, e.g. <DOD_BANNER> or <NTP_SERVER_1>. Scripts fill them in; a fix that needs one that is not set is left
# out of the script. The DoD banner has a built-in default.
DEFAULT_SITE_VALUES = {"DOD_BANNER": DOD_BANNER}


def site_values(settings):
    """name -> text for every site value that has one (team settings over the built-in defaults)."""
    values = {**DEFAULT_SITE_VALUES, **((settings or {}).get("site_values") or {})}
    return {k: v for k, v in values.items() if (v or "").strip() and not looks_unset(v)}


def looks_unset(value):
    """'TBD', 'xxx', ...: typed to be filled in later. It must not reach a device."""
    return bool(re.fullmatch(r"(tbd|to ?do|test|x+|change ?me|n/?a|none|\?+|-+|<.*>)", (value or "").strip(), re.I))


def fill_values(lines, values):
    """Replace <NAME> with its site value. A multi-line value (a banner) becomes several lines."""
    out = []
    for line in lines:
        for name, value in (values or {}).items():
            line = line.replace(f"<{name}>", value.strip("\n"))
        out += line.split("\n")
    return out


def placeholders_in(text):
    return [m[1:-1] for m in PLACEHOLDER_RE.findall(text or "")]


def compact_text(text):
    """Swap a pasted copy of the full DoD banner for <DOD_BANNER>, so fix commands stay short."""
    lines, banner = (text or "").split("\n"), [x.strip() for x in DOD_BANNER.splitlines()]
    for i in range(len(lines) - len(banner) + 1):
        if [x.strip() for x in lines[i:i + len(banner)]] == banner:
            return "\n".join(lines[:i] + ["<DOD_BANNER>"] + lines[i + len(banner):])
    return text


def compact_stored_fixes(rules):
    """One-time tidy of saved rules: the full DoD banner in fix commands becomes <DOD_BANNER>. A reviewed fix stays
    reviewed (the script it produces is the same). Returns how many rules changed."""
    changed = 0
    for r in rules:
        fix = r.get("fix") or {}
        if all(compact_text(v or "") == (v or "") for v in fix.values()):
            continue

        def change(d):
            was_reviewed = fix_status(d) == "reviewed"
            d["fix"] = {k: compact_text(v or "") for k, v in (d.get("fix") or {}).items()}
            if was_reviewed:
                d["fix_review"]["hash"] = fix_hash(d)
        store.modify_rule(r["id"], change)
        changed += 1
    return changed


def unset_values(cmds, values):
    """Placeholders in the commands (not in comments) that no site value fills."""
    try:
        lines = [l for l, inside in banner_lines(cmds) if inside or not l.lstrip().startswith("!")]
    except NotComplete:
        lines = [l for l in cmds if not l.lstrip().startswith("!")]
    return sorted({name for l in lines for name in placeholders_in(l)
                   if name not in (values or {}) and not name.isdigit()})


# Commands that can lock people out when something they rely on is missing: a device gets all of its login fixes or
# none. (Timeouts, session limits, accounting, SSH algorithms and password policy cannot, so they stand alone.)
LOGIN_RE = re.compile(
    r"^\s*(no\s+)?(aaa (new-model|authentication|authorization|group)|tacacs|radius|login (authentication|local)"
    r"|ip (tacacs|radius)|server-private|username |enable (secret|password)|access-class |ip http authentication"
    r"|crypto key |ip ssh version|transport input|feature (tacacs|ssh|telnet))", re.I)
# The order they have to come in; what takes something away comes last.
LOGIN_ORDER = [re.compile(p, re.I) for p in (
    r"^\s*aaa new-model", r"^\s*(feature |(tacacs|radius)[ -]server |ip (tacacs|radius))", r"^\s*aaa group ",
    r"^\s*(username |enable (secret|password)|crypto key)", r"^\s*aaa (?!new-model|group|authorization)",
    r"^\s*(line |ip ssh|ip http|transport input|access-class |login )", r"^\s*aaa authorization", r"^no\s")]

# What commands create, and what refers to it: (kind, pattern with the name). A command that refers to something that
# does not exist is refused, or worse: a login method without servers, routing neighbours without their key.
DEFINES = [(kind, re.compile(p, re.I)) for kind, p in (
    ("access list", r"^(?:(?:ip|ipv6|mac) )?access-list (?:standard |extended )?(\S+)"),
    ("server group", r"^aaa group server \S+ (\S+)"),
    ("server list", r"^(tacacs|radius)(?:[ -]server )"),
    ("server", r"^(?:tacacs|radius) server (\S+)"),
    ("key chain", r"^key chain (\S+)"),
    ("class map", r"^class-map (?:type \S+ )?(?:match-(?:any|all) )?(\S+)"),
    ("policy map", r"^policy-map (?:type (?:control subscriber|\S+) )?(\S+)"),
    ("login method list", r"^aaa authentication login (\S+)"))]
USES = [(kind, re.compile(p, re.I)) for kind, p in (
    ("access list", r"^\s*(?:ipv6 )?access-class (?!in\b|out\b)(\S+)"),
    ("access list", r"^\s+(?:ip(?:v6)? (?:port )?|mac )access-group (\S+)"),
    ("access list", r"^\s+ipv6 (?:port )?traffic-filter (\S+)"),
    ("access list", r"^\s+match access-group (?:name )?(\S+)"),
    ("access list", r"^ip http access-class (?:ipv4 |ipv6 )?(\S+)"),
    ("access list", r"^ntp access-group (?:ipv[46] )?(?:peer|serve|serve-only|query-only) (\S+)"),
    ("access list", r"^snmp-server community \S+ (?:view \S+ )?(?:ro|rw) (?:ipv6 )?(\S+)"),
    ("access list", r"^snmp-server group .* access (?:ipv6 )?(\S+)"),
    ("server group", r"^\s*aaa (?:authentication|authorization|accounting) .*?\bgroup (?!tacacs\+|radius\b|ldap\b)(\S+)"),
    ("server list", r"^\s*aaa (?:authentication|authorization|accounting) .*?\bgroup (tacacs|radius)\b"),
    ("server", r"^\s+server name (\S+)"),
    ("key chain", r"\bkey-chain (?:eigrp \d+ )?(\S+)"),
    ("class map", r"^\s+class (?:type \S+ )?(?!class-default\b|type\b)([^\s\d]\S*)\s*$"),
    ("policy map", r"^\s+service-policy (?:type (?:control subscriber|\S+) )?(?:input |output )?(\S+)"),
    ("login method list", r"^\s+login authentication (?!default\b)(\S+)"))]
BUILT_IN_RE = re.compile(r"^(system-|copp-|default)", re.I)
SNOOP_RE, ARP_RE = re.compile(r"^ip dhcp snooping(\s+vlan\b.*)?\s*$", re.I), re.compile(r"^ip arp inspection vlan\b", re.I)
SNOOP_TRUST_RE = re.compile(r"^\s+ip dhcp snooping trust\b", re.I | re.M)
ARP_TRUST_RE = re.compile(r"^\s+ip arp inspection trust\b", re.I | re.M)
SNOOP_VLAN_RE = re.compile(r"^ip dhcp snooping vlan\b", re.I | re.M)
NEEDS_SNOOPING_RE = re.compile(r"^(ip arp inspection vlan|\s+ip verify source)\b", re.I)
SUBMODE_RE = re.compile(r"^(interface|line|router|vlan [\d,-]+|vrf|ip vrf|ip access-list|ipv6 access-list|aaa group|tacacs server"
                        r"|radius server|class-map|policy-map|route-map|control-plane|key chain|archive|crypto pki"
                        r"|flow|template|monitor session)\b", re.I)


def _same_mode_after(cmds):
    """True when the device is back in global configuration mode after these commands."""
    return not any(l[:1] in (" ", "\t") or SUBMODE_RE.match(l) for l in commands_only(cmds))


def _names(patterns, lines):
    """{(kind, name)} that these commands create or refer to."""
    return {(kind, m.group(1).lower() if kind == "server list" else m.group(1)) for l in lines for kind, rx in patterns for m in [rx.search(l)] if m
            and not l.lstrip().lower().startswith("no ")}


class _Script:
    """The fixes collected for one script pair (a device or a group), and what had to be left out."""

    def __init__(self, values, config="", ip=""):
        """config: the device's running-config from the run, to see what it already has. ip: its own address."""
        self.config_lines, self.moved = config.splitlines(), []
        self.ip = next(iter(re.findall(r"\d+\.\d+\.\d+\.\d+", ip or "")), "")
        self.values, self.config, self.items, self.left_out, self.unknown = values or {}, config, [], [], []
        self.used = set()  # the site values filled in

    def leave_out(self, heading, reason, cmds=(), values=()):
        self.left_out.append({"heading": heading, "reason": reason, "commands": list(cmds), "values": list(values)})

    def add(self, heading, by_impact, per_port=False):
        """by_impact: {"low": [lines], "high": [lines]} of one check. They go in together or not at all."""
        cmds = [l for impact in ("low", "high") for l in by_impact.get(impact) or []]
        if per_port:
            return self.leave_out(heading, "it has to be repeated per port or section, which only an assessment run "
                                           "can fill in: generate the scripts from the current assessment run", cmds)
        if not commands_only(cmds):
            return self.leave_out(heading, NOTHING_FAILED, cmds)
        unset = unset_values(cmds, self.values)
        if unset:
            return self.leave_out(heading, "not set in Team settings > Site values: "
                                  + ", ".join(f"<{u}>" for u in unset), cmds, unset)
        try:
            filled = {k: self.fill(by_impact.get(k) or []) for k in ("low", "high")}
        except NotComplete as e:
            return self.leave_out(heading, str(e), cmds)
        self.items.append((heading, filled))

    def fill(self, lines):
        """Put the site values in, and make sure nothing is left that somebody still has to replace."""
        out = []
        for line, delim in banner_lines(lines):
            if not delim and line.lstrip().startswith("!"):
                out.append(line)
                continue
            names = [n for n in placeholders_in(line) if n in self.values]
            for n in names:
                value = self.values[n]
                if "\n" in value.strip("\n") and line.strip() != f"<{n}>":
                    raise NotComplete(f"the site value <{n}> has several lines, but it is used inside a command")
                if delim and delim in value:
                    raise NotComplete(f"the text of <{n}> contains {delim}, the character that ends this banner. Use "
                                      "another end character in the fix commands")
            new = fill_values([line], {n: self.values[n] for n in names}) if names else [line]
            for l in new:
                m = (TO_REPLACE_RE if delim else UNFILLED_RE).search(l)
                if m:
                    raise NotComplete(f"it still contains text to replace: {m.group(0)}")
                odd = "" if delim else next((c for c in l if ord(c) > 126 or c == "?"), "")
                if odd:
                    raise NotComplete(f"a command contains the character {odd!r}, which a device does not take from a "
                                      f"script (often from copying out of a document): {l.strip()[:80]}")
            out += new
            self.used.update(names)
        banner_lines(out)
        return out

    def _take_out(self, item, reason):
        self.items.remove(item)
        self.leave_out(item[0], reason, [l for part in item[1].values() for l in part])

    @staticmethod
    def _lines(item):
        return commands_only([l for part in item[1].values() for l in part])

    def finish(self):
        """Look at the fixes of the device together: what relies on something that was left out goes too, and what
        others rely on comes first. Taking one out can leave another without what it needs, so this repeats."""
        self._protect_management()
        while self._missing_names() or self._login_gaps() or self._unsafe_protections():
            pass
        self._put_in_order()

    def _protect_management(self):
        """Never shut or re-address the interface the device is reached through."""
        if not self.ip:
            return
        own, current = set(), ""
        for l in self.config_lines:
            if l[:1] not in (" ", "\t"):
                current = l.strip().lower()
            elif re.match(rf"\s+ip address {re.escape(self.ip)}\b", l):
                own.add(current)
        for item in list(self.items):
            current = ""
            for l in self._lines(item):
                if l[:1] not in (" ", "\t"):
                    current = l.strip().lower()
                if (current in own and re.match(r"\s+(shutdown|no ip address|ip address|vrf forwarding|vrf member)\b", l)) or (
                        l[:1] not in (" ", "\t") and current.startswith("no ") and current[3:] in own):
                    self._take_out(item, f"it shuts or re-addresses the interface with the device's own address {self.ip}")
                    break

    def _missing_names(self):
        have = _names(DEFINES, self.config_lines) | {n for i in self.items for n in _names(DEFINES, self._lines(i))}
        lost = {n: x["heading"].split(":")[0] for x in self.left_out
                for n in _names(DEFINES, fill_values(commands_only(x["commands"]), self.values))}
        for item in self.items:
            for kind, name in sorted(_names(USES, self._lines(item)) - have):
                if BUILT_IN_RE.match(name) or not (self.config or (kind, name) in lost):
                    continue  # a baseline does not know what the devices have
                what = f"the {kind} {name}" if kind != "server list" else f"a {name} server"
                self._take_out(item, f"it uses {what}, " + (
                    f"whose fix ({lost[kind, name]}) had to be left out" if (kind, name) in lost else
                    "which is neither on the device nor in the script"))
                return True
        return False

    def _login_gaps(self):
        blocked = next((x for x in self.left_out + self.unknown if x["reason"] != EXPECTED and any(
            LOGIN_RE.match(c) for c in commands_only(x["commands"]))), None)
        logins = [i for i in self.items if any(LOGIN_RE.match(l) for l in self._lines(i))] if blocked else []
        for item in logins:
            self._take_out(item, "it changes how people log in, and another login fix is not in the script ("
                           + blocked["heading"].split(":")[0] + ": " + blocked["reason"][:90]
                           + "). Applied without it, it could lock you out")
        return bool(logins)

    def _unsafe_protections(self):
        """DHCP snooping and ARP inspection only with a trusted port, and what relies on snooping only with snooping."""
        for enable, trust, what in ((SNOOP_RE, SNOOP_TRUST_RE, "DHCP snooping"), (ARP_RE, ARP_TRUST_RE, "ARP inspection")):
            gap = next((x for x in self.left_out + self.unknown if any(trust.match(l) for l in commands_only(x["commands"]))
                        and not any(enable.match(l) for l in commands_only(x["commands"]))), None)
            known = trust.search(self.config) or any(trust.match(l) for i in self.items for l in self._lines(i))
            if known and not gap:
                continue
            for item in self.items:
                if any(enable.match(l) for l in self._lines(item)):
                    self._take_out(item, f"it switches on {what}, and " + (
                        f"the fix that trusts the uplinks ({gap['heading'].split(':')[0]}) is not in the script" if gap else
                        "no port is known to be trusted") + ": traffic through the uplinks could be dropped. Label the "
                        "uplinks and get the trust commands in first")
                    return True
        if not SNOOP_VLAN_RE.search(self.config) and not any(SNOOP_VLAN_RE.match(l) for i in self.items
                                                             for l in self._lines(i)):
            for item in self.items:
                if any(NEEDS_SNOOPING_RE.match(l) for l in self._lines(item)):
                    self._take_out(item, "it relies on DHCP snooping, which is neither on the device nor in the script: "
                                   "every client with a DHCP address would be cut off")
                    return True
        return False

    def _put_in_order(self):
        """What creates something comes before what uses it, in the same file or in the IMPACTFUL one (applied last)."""
        lines = [self._lines(i) for i in self.items]
        defines, uses = [_names(DEFINES, l) for l in lines], [_names(USES, l) for l in lines]

        def protection(ls):
            return (3 if any(NEEDS_SNOOPING_RE.match(l) for l in ls) else 2 if any(SNOOP_RE.match(l) for l in ls)
                    else 1 if any(SNOOP_TRUST_RE.match(l) or ARP_TRUST_RE.match(l) for l in ls) else 0)

        def login(ls):
            ranks = [next((n for n, rx in reversed(list(enumerate(LOGIN_ORDER, 1))) if rx.match(l)), 0) for l in ls]
            return max(ranks, default=0) if any(LOGIN_RE.match(l) for l in ls) else 0

        shield, rank, n = [protection(l) for l in lines], [login(l) for l in lines], range(len(lines))
        before = {b: {a for a in n if a != b and ((defines[a] - defines[b]) & uses[b] or 0 < shield[a] < shield[b])}
                  for b in n}
        high = {i for i in n if shield[i] or rank[i]}
        while True:
            more = {b for b in n if b not in high and any(a in high or commands_only(self.items[a][1]["high"])
                                                         for a in before[b])}
            if not more:
                break
            high |= more
        order, left = [], set(n)
        while left:
            ready = [i for i in left if not before[i] & left] or list(left)  # two that need each other: as they come
            nxt = min(ready, key=lambda i: (rank[i], i))
            order.append(nxt)
            left.remove(nxt)
        items = []
        for i in order:
            heading, parts = self.items[i]
            if i in high and commands_only(parts["low"]):
                self.moved.append(heading.split(":")[0])
                parts = {"low": [], "high": parts["low"] + parts["high"]}
            items.append((heading, parts))
        logins = [i for i in order if rank[i]]
        everything = [l for i in logins for l in lines[i]]
        if any(l.strip() == "aaa new-model" for l in everything) and everything[0].strip() != "aaa new-model":
            k = order.index(logins[0])  # the group and server commands do not exist before this one
            items[k] = (items[k][0], {**items[k][1], "high": ["aaa new-model"] + items[k][1]["high"]})
        self.items = items

    def impact(self, name):
        return [(h, b[name]) for h, b in self.items if b.get(name)]


def _left_out_note(left_out):
    if not left_out:
        return []
    out = ["!", f"! NOT INCLUDED - {len(left_out)} check(s) with fix commands are not in this script:"]
    for x in left_out:
        out += [f"!   {x['heading']}", f"!      {x['reason']}"]
    return out


def _script(impact, title, items, source, left_out=(), used=(), moved=()):
    """items: [(heading, [command lines])] -> full script text, or None if empty."""
    items = [(h, cmds) for h, cmds in items if any(c.strip() for c in cmds)]
    if not items:
        return None, 0
    body, seen = [], {}
    for heading, cmds in items:
        key = tuple(c.strip() for c in cmds if c.strip())
        if key in seen:  # several controls share one fix (e.g. archive / log config) - write it once
            body += ["!", f"! ---- {heading}", f"! (same fix as {seen[key]} above)"]
            continue
        seen[key] = heading.split(":")[0]
        body += ["!", f"! ---- {heading}"] + cmds
        if not _same_mode_after(cmds):  # back to global configuration mode, however deep the fix went
            body += ["end", "configure terminal"]
    head = [f"! STIGTOOL hardening script - {IMPACT[impact]}", f"! {title}",
            f"! Generated {store.now()} by {store.current_user()}", f"! Source: {source}",
            f"! Checks: {len(items)}"] + HEADER_WARNING[impact]
    if impact == "high":
        head += ["!", "! Before you start: copy running-config to a file you can go back to (e.g. "
                 "'copy running-config flash:before.cfg'),",
                 "! keep a second session open until a NEW login works, and do not save until everything is verified."]
    if used:
        head += ["!", "! Filled in from the team's site values: " + ", ".join(sorted(used))]
    if moved:
        head += ["!", "! Low-impact fixes that are in the IMPACTFUL script, because they change logins or need something "
                 "from it:"] + [f"!   {h}" for h in moved]
    head += _left_out_note(left_out)
    text = "\n".join(head + ["!", "configure terminal"] + body +
                     ["!", "end", "! Verify the device, then save: copy running-config startup-config", ""])
    return text, len(items)


def _heading(stig_short, control_like):
    return (f"{stig_short} {control_like['vuln_id']} ({control_like['rule_ver']}): "
            + " ".join(control_like["title"].split())[:90])


def _write(folder, name, text):
    path = folder / name
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


def _file_name(host):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("._") or "device"


def _write_scripts(folder, name, script, title, source):
    """The LOW_IMPACT / IMPACTFUL pair, plus a list of what was left out with its commands as comments."""
    written = []
    for impact, suffix in (("low", "LOW_IMPACT"), ("high", "IMPACTFUL")):
        text, n = _script(impact, title, script.impact(impact), source, script.left_out,
                          script.used, script.moved)
        if text:
            written.append((_write(folder, f"{name}_{suffix}.txt", text), n))
    if script.left_out:
        out = [f"! {title}", "! NOT INCLUDED in the scripts. Every line here is a comment: this file does nothing."]
        for x in script.left_out:
            out += ["!", f"! ---- {x['heading']}", f"! WHY: {x['reason']}"] + [f"!    {c}" for c in x["commands"]]
        _write(folder, f"{name}_NOT_INCLUDED.txt", "\n".join(out) + "\n")
    return written


def generate_baseline(group, rules_db, index, include_drafts=False, values=None):
    """Two scripts for the group covering every control whose rule has reviewed fix commands.

    Returns (folder, [(path, controls)], [left out: {"heading", "reason", "commands", "values"}]).
    """
    script = _Script(values)
    for stig_id, control, rule in assess.group_plan(group, rules_db, index):
        if rule is None and include_drafts:
            rule = next((r for r in assess.rules_for_control(rules_db, stig_id, control["vuln_id"])
                         if r.get("state") == "draft" and has_fix(r)), None)
        if not rule or not has_fix(rule):
            continue
        heading = _heading(index[stig_id]["short"], control)
        if fix_status(rule) != "reviewed":
            script.leave_out(heading, NOT_REVIEWED, _raw(rule))
            continue
        if rule.get("expected_open"):
            script.leave_out(heading, EXPECTED, _raw(rule))
            continue
        fix = rule["fix"]
        per_port = any(EACH_RE.match(l.strip()) for v in fix.values() for l in (v or "").splitlines())
        if per_port:
            script.add(heading, {"high": _raw(rule)}, per_port=True)
            continue
        try:
            script.add(heading, {k: render(fix.get(k, ""), [], "", rule=rule, have_results=False)
                                 for k in ("low", "high")})
        except NotComplete as e:
            script.leave_out(heading, str(e), _raw(rule))
    script.finish()
    folder = store.paths.output / "hardening" / f"{_file_name(group['id'])}_baseline_{store.stamp()}"
    folder.mkdir(parents=True, exist_ok=True)
    written = _write_scripts(folder, _file_name(group["id"]), script,
                             f"Group {group['id']} - baseline for every device in the group",
                             "baseline (every check with reviewed fix commands"
                             + (", including draft rules)" if include_drafts else ", active rules only)"))
    return folder, written, script.left_out


def _raw(rule):
    return [l for k in ("low", "high") for l in (rule["fix"].get(k) or "").splitlines()]


NOTHING_FAILED = "none of its fix commands is for what failed here"
EXPECTED = "the rule marks this finding as intentional"
NOT_REVIEWED = "its fix commands are not reviewed (Set up and rules > Fix commands)"


def evidence_age(run, host=None):
    """(date text, whole days) of the output a run is based on - the oldest device, or one device."""
    dates = [d.get("imported") or run.get("created") for d in run["devices"] if host in (None, d["host"])]
    oldest = min((d for d in dates if d), default="")
    try:
        days = (datetime.datetime.now() - datetime.datetime.fromisoformat(oldest)).days
    except ValueError:
        return "an unknown date", 0
    return oldest[:16].replace("T", " "), max(days, 0)


def generate_from_run(run, group_id, rules_db, values=None):
    """Per-device scripts with only the controls that are Open on that device in the assessment run.

    Returns (folder, [(path, controls)], [left out: {"heading", "reason", "commands", "values", "devices"}]).
    """
    results = run["results"][group_id]
    configs = {d["host"]: "\n".join(ev["text"] for cmd, ev in d["outputs"].items() if ev["status"] == "ok"
                                     and re.match(r"sh\S*\s+run\S*(\s+all)?\s*$", cmd, re.I)) for d in run["devices"]}
    addresses = {d["host"]: d.get("ip") for d in run["devices"]}
    scripts = {h: _Script(values, configs.get(h, ""), addresses.get(h)) for h in results["devices"]}
    rules_by_id = {r["id"]: r for r in rules_db["rules"]}
    for c in results["controls"].values():
        rule = rules_by_id.get(c["rule_id"])
        if c["rule_id"] and not rule:
            rule = {"id": c["rule_id"], "state": "deleted", "fix": {}}
        if not rule or not (has_fix(rule) or rule["state"] == "deleted") or c.get("final") in (
                "not_applicable", "not_a_finding"):
            continue
        heading = _heading(c["family"], c)
        reason = (EXPECTED if assess.is_expected_open(c) else f"its rule was {rule['state']} after this assessment"
                  if rule.get("state", "active") in ("deleted", "retired") else NOT_REVIEWED if fix_status(rule) != "reviewed" else
                  "the rule was changed after this assessment, so the ports found then may be the wrong ones: click "
                  "'Re-run now' on the Assessment page first" if rule.get("version", 1) != c.get("rule_version") else "")
        for host, r in c["per_device"].items():
            script = scripts[host]
            if r["status"] == "not_reviewed" and reason != EXPECTED:
                script.unknown.append({"heading": heading, "reason": "the check could not be done on this device",
                                       "commands": _raw(rule)})
            if r["status"] != "open":
                continue
            if reason:
                script.leave_out(heading, reason, _raw(rule))
                continue
            try:
                script.add(heading, {k: render(
                    rule["fix"].get(k, ""), r.get("failed_sections") or [], _placeholder_header(rule),
                    r.get("failed_by_condition") or {}, rule, have_results="failed_by_condition" in r,
                    no_sections=r.get("no_sections") or []) for k in ("low", "high")})
            except NotComplete as e:
                script.leave_out(heading, str(e), _raw(rule))
    folder = store.paths.output / "hardening" / f"{_file_name(group_id)}_run{run['id']}_{store.stamp()}"
    folder.mkdir(parents=True, exist_ok=True)
    written, left_out, names = [], {}, set()
    for host, script in scripts.items():
        script.finish()
        date, days = evidence_age(run, host)
        name = _file_name(host)
        while name.lower() in names:
            name += "_2"
        names.add(name.lower())
        written += _write_scripts(
            folder, name, script, f"Device {host} (group {group_id})",
            f"assessment run {run['id']} - only checks Open on this device. Device output from {date}"
            + (f" ({days} days old: anything changed on the device since is not taken into account)" if days else ""))
        for x in script.left_out:
            entry = left_out.setdefault((x["heading"], x["reason"]), {**x, "devices": []})
            entry["devices"].append(host)
    return folder, written, list(left_out.values())
