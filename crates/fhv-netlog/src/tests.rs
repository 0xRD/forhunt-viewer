//! One self-written line per format (documentation addresses only), and
//! what every line must survive.

use super::*;

/// Asserts the fields of a line; `Product` is the first one.
fn check(line: &str, product: Product, want: &[(F, &str)]) -> Record {
    let r = parse(line).unwrap_or_else(|| panic!("not recognised: {line}"));
    assert_eq!(r.product, product, "{line}");
    for (f, v) in want {
        assert_eq!(r.get(*f), *v, "{} of {line}\n{r:?}", f.name());
    }
    r
}

fn extra<'a>(r: &'a Record, name: &str) -> &'a str {
    r.extra
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v)
}

/// The time, in UTC with a `Z` when the zone is known.
fn iso(r: &Record) -> String {
    let s = r.stamp.expect("a time");
    s.text() + if s.offset.is_some() { "Z" } else { "" }
}

const FORTI_TRAFFIC: &str = r#"<189>date=2026-03-02 time=10:15:30 devname="FW-PARIS" devid="FG100F0000000001" eventtime=1772442930123456789 tz="+0100" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=192.0.2.10 srcport=51000 srcintf="lan" dstip=198.51.100.7 dstport=443 dstintf="wan1" policyid=12 policyname="Web out" proto=6 action="close" trandisp="snat" transip=203.0.113.5 transport=61000 service="HTTPS" duration=60 sentbyte=1500 rcvdbyte=9000 user="alice""#;
const FORTI_VPN: &str = r#"date=2026-03-02 time=10:16:00 devname="FW-PARIS" devid="FG100F0000000001" tz="+0100" logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" remip=203.0.113.99 user="bob" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in""#;
const PAN_TRAFFIC: &str = r#"<14>Mar  2 10:15:30 pa-01 1,2026/03/02 10:15:30,001122334455,TRAFFIC,end,2562,2026/03/02 10:15:28,192.0.2.10,198.51.100.7,203.0.113.5,198.51.100.7,Allow web,corp\alice,,ssl,vsys1,trust,untrust,ethernet1/2,ethernet1/1,fwd,2026/03/02 10:15:28,1234,1,51000,443,61000,443,0x400000,tcp,allow,10500,1500,9000,30,2026/03/02 10:14:28,60,any,,7001,0x0,Private,US,,12,18,tcp-fin,0,0,0,0,,pa-01,from-policy"#;
const PAN_GP: &str = r#"1,2026/03/02 10:20:00,001122334455,GLOBALPROTECT,0,2562,2026/03/02 10:20:00,vsys1,gateway-auth,login,LDAP,,bob,FR,LAPTOP-7,203.0.113.99,0.0.0.0,0.0.0.0,0.0.0.0,guid,SN1,6.0.4,Windows,"Microsoft Windows 11, 64-bit",1,,,"Authentication failed: Invalid username or password",failure,,0,,0,GP-GW,55,0x0"#;
const ASA_BUILT: &str = "<166>Mar 02 2026 10:15:30 fw-asa : %ASA-6-302013: Built outbound TCP connection 1001 for outside:198.51.100.7/443 (198.51.100.7/443) to inside:192.0.2.10/51000 (203.0.113.5/61000)";
const ASA_DENY: &str = r#"Mar 02 2026 10:15:31: %ASA-4-106023: Deny tcp src outside:203.0.113.99/40000 dst inside:192.0.2.20/3389 by access-group "outside_in" [0x0, 0x0]"#;
const FTD_CONN: &str = "2026-03-02T10:15:30Z ftd-01  %FTD-6-430003: AccessControlRuleAction: Block, SrcIP: 203.0.113.99, DstIP: 192.0.2.20, SrcPort: 40000, DstPort: 445, Protocol: tcp, IngressZone: outside, EgressZone: inside, ACPolicy: Edge, AccessControlRuleName: Block SMB, User: No Authentication Required, InitiatorBytes: 66, ResponderBytes: 0";
const MERAKI_FLOW: &str = "<134>1 1772442930.123456789 MX_Paris flows src=192.0.2.10 dst=198.51.100.7 mac=02:00:00:00:00:01 protocol=tcp sport=51000 dport=443 pattern: allow all";
const CP_SYSLOG: &str = r#"<134>1 2026-03-02T09:15:30Z cp-gw CheckPoint 1234 - [action:"Drop"; ifdir:"inbound"; loguid:"{0x1,0x0,0x1,0x1}"; origin:"192.0.2.1"; time:"1772442930"; dst:"192.0.2.20"; inzone:"External"; outzone:"Internal"; product:"VPN-1 & FireWall-1"; proto:"6"; rule_name:"Cleanup"; s_port:"40000"; service:"23"; src:"203.0.113.99"]"#;
const SRX_CLOSE: &str = r#"<14>1 2026-03-02T10:15:30.123+01:00 srx-01 RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@2636.1.1.1.2.129 reason="TCP FIN" source-address="192.0.2.10" source-port="51000" destination-address="198.51.100.7" destination-port="443" service-name="junos-https" nat-source-address="203.0.113.5" nat-source-port="61000" nat-destination-address="198.51.100.7" nat-destination-port="443" protocol-id="6" policy-name="web-out" source-zone-name="trust" destination-zone-name="untrust" session-id-32="77" bytes-from-client="1500" bytes-from-server="9000" elapsed-time="60" application="SSL" username="alice"]"#;
const SONIC: &str = r#"<134>id=firewall sn=0000AABBCCDD time="2026-03-02 09:15:30 UTC" fw=203.0.113.1 pri=6 c=262144 m=98 msg="Connection Opened" src=192.0.2.10:51000:X0 dst=198.51.100.7:443:X1 proto=tcp/https sent=52"#;
const SOPHOS: &str = r#"<30>device="SFW" date=2026-03-02 time=10:15:30 timezone="CET" device_name="XGS-01" device_id=X1 log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied" priority=Information fw_rule_id=5 user_name="" src_ip=203.0.113.99 dst_ip=192.0.2.20 protocol="TCP" src_port=40000 dst_port=22 srczone="WAN" dstzone="LAN""#;
const STORMSHIELD: &str = r#"id=firewall time="2026-03-02 10:15:30" fw="sns-01" tz=+0100 startime="2026-03-02 10:15:29" pri=5 confid=01 slotlevel=2 ruleid=7 srcif="Ethernet1" srcifname="in" ipproto=tcp dstif="Ethernet0" dstifname="out" proto=https src=192.0.2.10 srcport=51000 dst=198.51.100.7 dstport=443 sent=1500 rcvd=9000 duration=60.05 action=pass logtype="connection""#;
const WATCHGUARD: &str = r#"<140>Mar  2 10:15:30 firebox 80B0000000001 (2026-03-02T09:15:30) firewall: msg_id="3000-0148" Deny 0-External 1-Trusted 52 tcp 20 116 203.0.113.99 192.0.2.20 40000 3389 offset 8 S 1234 win 64  (Unhandled External Packet-00)"#;
const FORCEPOINT: &str = "CEF:0|FORCEPOINT|Firewall|6.8|70018|Connection_Allowed|0|deviceExternalId=NGFW-01 dvchost=192.0.2.1 src=192.0.2.10 spt=51000 dst=198.51.100.7 dpt=443 proto=6 act=Allow app=HTTPS rt=Mar 02 2026 10:15:30";
const PULSE: &str = "<134>1 2026-03-02T10:15:30+01:00 192.0.2.5 PulseSecure: - - - 2026-03-02 10:15:30 - ics-01 - [203.0.113.99] bob(Users)[] - AUT24327: Primary authentication failed for bob/LDAP from 203.0.113.99";
const F5_APM: &str = "Mar  2 10:15:30 bigip-01 notice tmm[1234]: 01490500:5: /Common/vpn:Common:1a2b3c4d: New session from client IP 203.0.113.99 (ST=/CC=FR/C=EU) at VIP 198.51.100.1 Listener /Common/vpn_vs";
const NETSCALER: &str = r#"<134> 03/02/2026:09:15:30 GMT ns-01 0-PPE-0 : default SSLVPN LOGIN 5001 0 :  Context alice@203.0.113.99 - SessionId: 12 - User alice - Client_ip 203.0.113.99 - Nat_ip "Mapped Ip" - Vserver 198.51.100.1:443 - Browser_type "Mozilla/5.0""#;
const PFSENSE: &str = "<134>Mar  2 10:15:30 pf-01 filterlog[4242]: 5,,,1000000103,igb0,match,block,in,4,0x0,,54,4321,0,DF,6,tcp,60,203.0.113.99,192.0.2.20,40000,22,0,S,1234567,,64240,,mss";
const NETFILTER: &str = "Mar  2 10:15:30 gw kernel: [12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC=02:00:00:00:00:01 SRC=203.0.113.99 DST=192.0.2.20 LEN=60 TTL=54 PROTO=TCP SPT=40000 DPT=22 WINDOW=1024 SYN URGP=0";
const OPENVPN: &str = "Mar  2 10:15:30 vpn openvpn[800]: 203.0.113.99:41000 [alice] Peer Connection Initiated with [AF_INET]203.0.113.99:41000";
const STRONGSWAN: &str = "Mar  2 10:15:30 vpn charon: 08[IKE] <site-b|3> IKE_SA site-b[3] established between 198.51.100.1[vpn.example.com]...203.0.113.99[peer.example.org]";
const WINDOWS: &str = "2026-03-02 10:15:30 DROP TCP 203.0.113.99 192.0.2.20 40000 3389 60 S 1 0 64240 - - - RECEIVE 4";
const UTM: &str = r#"2026:03:02-10:15:30 utm-01 ulogd[4711]: id="2001" severity="info" sys="SecureNet" sub="packetfilter" name="Packet dropped" action="drop" fwrule="60001" initf="eth1" srcip="203.0.113.99" dstip="192.0.2.20" proto="6" srcport="40000" dstport="23""#;

const ALL: &[&str] = &[
    FORTI_TRAFFIC,
    FORTI_VPN,
    PAN_TRAFFIC,
    PAN_GP,
    ASA_BUILT,
    ASA_DENY,
    FTD_CONN,
    MERAKI_FLOW,
    CP_SYSLOG,
    SRX_CLOSE,
    SONIC,
    SOPHOS,
    STORMSHIELD,
    WATCHGUARD,
    FORCEPOINT,
    PULSE,
    F5_APM,
    NETSCALER,
    PFSENSE,
    NETFILTER,
    OPENVPN,
    STRONGSWAN,
    WINDOWS,
    UTM,
];

/// The session most samples describe.
const WEB: &[(F, &str)] = &[
    (F::SrcIp, "192.0.2.10"),
    (F::SrcPort, "51000"),
    (F::DstIp, "198.51.100.7"),
    (F::DstPort, "443"),
    (F::Protocol, "tcp"),
    (F::Category, "traffic"),
    (F::Outcome, "allowed"),
];
/// And the probe others blocked.
const PROBE: &[(F, &str)] = &[
    (F::SrcIp, "203.0.113.99"),
    (F::SrcPort, "40000"),
    (F::DstIp, "192.0.2.20"),
    (F::Protocol, "tcp"),
    (F::Category, "traffic"),
    (F::Outcome, "blocked"),
];
const VOLUME: &[(F, &str)] = &[
    (F::BytesSent, "1500"),
    (F::BytesReceived, "9000"),
    (F::Bytes, "10500"),
];
const NAT: &[(F, &str)] = &[
    (F::NatSrcIp, "203.0.113.5"),
    (F::NatSrcPort, "61000"),
    (F::NatDstIp, ""),
];

#[test]
fn fortigate() {
    use F::*;
    let r = check(FORTI_TRAFFIC, Product::FortiGate, WEB);
    check(FORTI_TRAFFIC, Product::FortiGate, VOLUME);
    check(FORTI_TRAFFIC, Product::FortiGate, NAT);
    check(
        FORTI_TRAFFIC,
        Product::FortiGate,
        &[
            (Computer, "FW-PARIS"),
            (Rule, "Web out"),
            (User, "alice"),
            (Action, "close"),
        ],
    );
    // `eventtime` is the precise one.
    assert_eq!(iso(&r), "2026-03-02 09:15:30.123456789Z");
    assert_eq!(extra(&r, "policyid"), "12");
    let r = check(
        FORTI_VPN,
        Product::FortiGate,
        &[
            (Category, "vpn"),
            (Outcome, "failure"),
            (SrcIp, "203.0.113.99"),
            (User, "bob"),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 09:16:00Z");
    // CEF.
    check(
        "CEF:0|Fortinet|Fortigate|v7.4.1|00013|traffic:forward deny|3|deviceExternalId=FG1 FTNTFGTsubtype=forward cat=traffic:forward src=203.0.113.99 spt=40000 dst=192.0.2.20 dpt=22 proto=6 act=deny FTNTFGTpolicyid=0",
        Product::FortiGate,
        PROBE,
    );
}

#[test]
fn tunnel_counters_are_turned_to_the_remote_end() {
    check(
        r#"date=2026-03-02 time=10:16:00 devname="FW" devid="FG1" logid="0101037141" type="event" subtype="vpn" vd="root" action="tunnel-stats" remip=203.0.113.99 locip=198.51.100.1 sentbyte=9000 rcvdbyte=1500"#,
        Product::FortiGate,
        VOLUME,
    );
}

#[test]
fn palo_alto() {
    use F::*;
    check(PAN_TRAFFIC, Product::PanOs, WEB);
    check(PAN_TRAFFIC, Product::PanOs, VOLUME);
    let r = check(
        PAN_TRAFFIC,
        Product::PanOs,
        &[
            (NatSrcIp, "203.0.113.5"),
            (Rule, "Allow web"),
            (User, "corp\\alice"),
            (LogType, "TRAFFIC/end"),
            (Computer, "pa-01"),
            (Duration, "60"),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 10:15:28");
    check(
        PAN_GP,
        Product::PanOs,
        &[
            (Category, "vpn"),
            (Outcome, "failure"),
            (SrcIp, "203.0.113.99"),
            (User, "bob"),
            (MsgId, "gateway-auth"),
        ],
    );
    check(
        r#"1,2026/03/02 10:20:00,001,SYSTEM,auth,2562,2026/03/02 10:20:00,,auth-fail,corp,0,0,general,medium,"failed authentication for user 'bob'.  Reason: Invalid username/password. From: 203.0.113.99.",1,0x0,0,0,0,0,,pa-01"#,
        Product::PanOs,
        &[
            (Category, "auth"),
            (Outcome, "failure"),
            (User, "bob"),
            (SrcIp, "203.0.113.99"),
        ],
    );
}

#[test]
fn cisco_asa() {
    use F::*;
    // Outbound: the inside address opened it.
    let r = check(ASA_BUILT, Product::CiscoAsa, WEB);
    check(ASA_BUILT, Product::CiscoAsa, NAT);
    assert_eq!(r.conn, Some(Conn::Built(1001, true)));
    assert_eq!(
        (r.get(Computer), &*iso(&r)),
        ("fw-asa", "2026-03-02 10:15:30")
    );
    check(ASA_DENY, Product::CiscoAsa, PROBE);
    check(
        ASA_DENY,
        Product::CiscoAsa,
        &[(Rule, "outside_in"), (MsgId, "106023")],
    );
    let r = check(
        "%ASA-6-302014: Teardown TCP connection 1001 for outside:198.51.100.7/443 to inside:192.0.2.10/51000 duration 0:01:00 bytes 10500 TCP FINs",
        Product::CiscoAsa,
        &[(Bytes, "10500"), (Duration, "0:01:00")],
    );
    assert_eq!(r.conn, Some(Conn::Teardown(1001)));
    let r = check(
        "%ASA-4-113019: Group = Staff, Username = alice, IP = 203.0.113.99, Session disconnected. Session Type: SSL, Duration: 1h:02m:03s, Bytes xmt: 9000, Bytes rcv: 1500, Reason: User Requested",
        Product::CiscoAsa,
        VOLUME,
    );
    assert_eq!(
        (r.get(Category), r.get(User), r.get(SrcIp)),
        ("vpn", "alice", "203.0.113.99")
    );
    check(
        "%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 192.0.2.53 : user = bob : user IP = 203.0.113.99",
        Product::CiscoAsa,
        &[(Outcome, "failure"), (User, "bob"), (SrcIp, "203.0.113.99")],
    );
    check(
        "%ASA-6-605005: Login permitted from 203.0.113.99/40000 to outside:198.51.100.1/ssh for user \"admin\"",
        Product::CiscoAsa,
        &[
            (Outcome, "success"),
            (User, "admin"),
            (SrcIp, "203.0.113.99"),
            (DstIp, "198.51.100.1"),
            (DstPort, "ssh"),
        ],
    );
    check(
        "%ASA-5-722022: Group <Staff> User <alice> IP <203.0.113.99> TCP SVC connection established without compression",
        Product::CiscoAsa,
        &[
            (Category, "vpn"),
            (Outcome, "success"),
            (User, "alice"),
            (SrcIp, "203.0.113.99"),
        ],
    );
}

#[test]
fn cisco_ftd_and_meraki() {
    use F::*;
    check(FTD_CONN, Product::CiscoFtd, PROBE);
    check(
        FTD_CONN,
        Product::CiscoFtd,
        &[
            (Rule, "Block SMB"),
            (User, ""),
            (Computer, "ftd-01"),
            (BytesSent, "66"),
        ],
    );
    check(MERAKI_FLOW, Product::Meraki, WEB);
    check(
        "<134>1 1772442930.1 MX_Paris events client_vpn_connect user id 'alice' local ip 192.0.2.200 connected from 203.0.113.99",
        Product::Meraki,
        &[
            (Category, "vpn"),
            (User, "alice"),
            (SrcIp, "203.0.113.99"),
            (Computer, "MX_Paris"),
        ],
    );
}

#[test]
fn check_point() {
    use F::*;
    let r = check(CP_SYSLOG, Product::CheckPoint, PROBE);
    check(
        CP_SYSLOG,
        Product::CheckPoint,
        &[(Rule, "Cleanup"), (Computer, "cp-gw"), (DstPort, "23")],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    check(
        r#"<134>1 2026-03-02T09:15:30Z cp-gw CheckPoint 1 - [action:"Accept"; origin:"192.0.2.1"; loguid:"{0x1}"; administrator:"admin"; audit_status:"Failure"; client_ip:"203.0.113.99"; operation:"Log In"; product:"SmartConsole"]"#,
        Product::CheckPoint,
        &[
            (Category, "auth"),
            (Outcome, "failure"),
            (User, "admin"),
            (SrcIp, "203.0.113.99"),
        ],
    );
    // With the tag gone, and as structured data.
    for l in [
        "0|Check Point|VPN-1 & FireWall-1|Check Point|Drop|telnet|Unknown|act=Drop spt=40000 dpt=23 src=203.0.113.99 dst=192.0.2.20 proto=6",
        r#"<85>1 2026-03-02T10:15:30Z 192.0.2.1 CP-GW - Log [Fields@1.3.6.1.4.1.2620 Action="Drop" action="Drop" src="203.0.113.99" dst="192.0.2.20" proto="6" s_port="40000" service="23"]"#,
    ] {
        check(l, Product::CheckPoint, PROBE);
    }
}

#[test]
fn juniper() {
    use F::*;
    let r = check(SRX_CLOSE, Product::JuniperSrx, WEB);
    check(SRX_CLOSE, Product::JuniperSrx, VOLUME);
    check(SRX_CLOSE, Product::JuniperSrx, NAT);
    check(
        SRX_CLOSE,
        Product::JuniperSrx,
        &[
            (Rule, "web-out"),
            (Application, "SSL"),
            (User, "alice"),
            (Computer, "srx-01"),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30.123Z");
    check(
        "Mar  2 10:15:30 srx-01 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 203.0.113.99/40000->192.0.2.20/22 junos-ssh 6(0) deny-all untrust trust",
        Product::JuniperSrx,
        PROBE,
    );
}

#[test]
fn sonicwall_sophos_stormshield_watchguard_forcepoint() {
    use F::*;
    check(SONIC, Product::SonicWall, WEB);
    check(
        SONIC,
        Product::SonicWall,
        &[(Application, "https"), (SrcZone, "X0")],
    );
    check(SOPHOS, Product::SophosFirewall, PROBE);
    check(
        SOPHOS,
        Product::SophosFirewall,
        &[(Rule, "5"), (User, ""), (DstZone, "LAN")],
    );
    check(UTM, Product::SophosUtm, PROBE);
    let r = check(STORMSHIELD, Product::Stormshield, WEB);
    check(STORMSHIELD, Product::Stormshield, VOLUME);
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    let r = check(WATCHGUARD, Product::WatchGuard, PROBE);
    check(
        WATCHGUARD,
        Product::WatchGuard,
        &[(Rule, "Unhandled External Packet-00"), (MsgId, "3000-0148")],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    check(
        "LEEF:1.0|WatchGuard|XTM|12.10|3E000002|serial=1\tmsg=SSL VPN user alice@example.org@radius from 203.0.113.99 logged in assigned virtual IP is 192.0.2.200",
        Product::WatchGuard,
        &[
            (Category, "vpn"),
            (Outcome, "success"),
            (User, "alice@example.org@radius"),
            (SrcIp, "203.0.113.99"),
        ],
    );
    check(FORCEPOINT, Product::Forcepoint, WEB);
}

#[test]
fn vpn_gateways() {
    use F::*;
    check(
        PULSE,
        Product::Ivanti,
        &[
            (Category, "auth"),
            (Outcome, "failure"),
            (User, "bob"),
            (SrcIp, "203.0.113.99"),
            (MsgId, "AUT24327"),
            (Computer, "ics-01"),
        ],
    );
    check(
        F5_APM,
        Product::F5BigIp,
        &[
            (Category, "vpn"),
            (SrcIp, "203.0.113.99"),
            (DstIp, "198.51.100.1"),
        ],
    );
    let r = check(
        NETSCALER,
        Product::NetScaler,
        &[
            (Category, "vpn"),
            (Outcome, "success"),
            (User, "alice"),
            (SrcIp, "203.0.113.99"),
            (Computer, "ns-01"),
            (NatSrcIp, ""),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    check(
        OPENVPN,
        Product::OpenVpn,
        &[
            (Outcome, "success"),
            (User, "alice"),
            (SrcIp, "203.0.113.99"),
        ],
    );
    check(
        STRONGSWAN,
        Product::StrongSwan,
        &[
            (Outcome, "success"),
            (SrcIp, "203.0.113.99"),
            (DstIp, "198.51.100.1"),
        ],
    );
}

#[test]
fn open_source_and_windows() {
    use F::*;
    check(PFSENSE, Product::PfSense, PROBE);
    check(
        PFSENSE,
        Product::PfSense,
        &[(Computer, "pf-01"), (SrcZone, "igb0")],
    );
    check(NETFILTER, Product::Netfilter, PROBE);
    check(
        NETFILTER,
        Product::Netfilter,
        &[(Rule, "UFW BLOCK"), (DstZone, "")],
    );
    check(WINDOWS, Product::WindowsFirewall, PROBE);
    assert!(parse("#Fields: date time action protocol src-ip dst-ip").is_none());
}

#[test]
fn other_vendors_in_cef() {
    let r = check(
        "Mar  2 10:15:30 h CEF:0|Acme|Shield|1|7|Blocked|5|src=203.0.113.99 dst=192.0.2.20 spt=40000 proto=tcp act=blocked",
        Product::Other,
        PROBE,
    );
    assert_eq!(r.product_name(), "Acme Shield");
}

#[test]
fn sniffs_logs_only() {
    for l in ALL {
        assert!(sniff(l), "{l}");
        assert!(sniff(&format!("\u{feff}{l}\r\n{l}\r\n")), "{l}");
    }
    for t in [
        "",
        "Time,Host,Message\n2026-03-02,fw,%ASA-6-302013: Built outbound",
        "a,b,c\n1,2,3\n",
        "TimeCreated\tEventId\tComputer\n2026-03-02 10:15:30\t4624\tDC01\n",
        "Mar  2 10:15:30 web sshd[1]: Accepted password for alice from 192.0.2.1 port 22 ssh2\n",
        "plain text\nmore text\n",
    ] {
        assert!(!sniff(t), "{t}");
    }
}

#[test]
fn supported_list_is_complete() {
    // Every product has a vendor line (`Other` is the generic case).
    let text: String = SUPPORTED
        .iter()
        .map(|s| format!("{} {} {}\n", s.vendor, s.products, s.vpn))
        .collect();
    for w in [
        "FortiGate",
        "PAN-OS",
        "ASA",
        "FTD",
        "Meraki",
        "Check Point",
        "SRX",
        "SonicOS",
        "UTM",
        "Sophos",
        "Stormshield",
        "WatchGuard",
        "Forcepoint",
        "Ivanti",
        "BIG-IP",
        "NetScaler",
        "pfSense",
        "OpenVPN",
        "strongSwan",
        "netfilter",
        "Windows",
    ] {
        assert!(text.contains(w), "{w}");
    }
}

/// Damaged lines: cut anywhere, characters replaced or repeated. Nothing
/// may panic, whatever comes out.
#[test]
fn survives_damage() {
    for l in ALL {
        for (i, _) in l.char_indices() {
            let _ = parse(&l[..i]);
            let _ = parse(&l[i..]);
        }
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..300 {
            let mut c: Vec<char> = l.chars().collect();
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let at = (seed >> 8) as usize % c.len();
                let with = [
                    '"', '=', '|', ',', 'é', '[', ' ', '\u{1f}', '\\', '9', ']', ':',
                ];
                c[at] = with[(seed >> 40) as usize % with.len()];
            }
            let s: String = c.into_iter().collect();
            let _ = parse(&s);
            let _ = sniff(&s);
        }
    }
}

/// Variants met in public samples after the first version.
#[test]
fn more_variants() {
    let ok = |l: &str, p: Product, want: &[(F, &str)]| {
        let r = parse(l).unwrap_or_else(|| panic!("not read: {l}"));
        assert_eq!(r.product, p, "{l}");
        for (f, v) in want {
            assert_eq!(r.get(*f), *v, "{} of {l}", f.name());
        }
    };
    ok(
        r#"2026-12-06T10:00:00+01:00 fw1 stormshield.network[12]: id=firewall sn=01234 time="2026-12-06 10:00:00" fw="192.0.2.254" src="192.0.2.5" dst="203.0.113.20" sport="1234" dport="443" type="filter" action="block""#,
        Product::Stormshield,
        &[
            (F::SrcPort, "1234"),
            (F::DstPort, "443"),
            (F::Category, "traffic"),
            (F::Outcome, "blocked"),
        ],
    );
    ok(
        r#"<134>Nov 11 10:00:02 mgmt CheckPoint[23]: [action:"Accept"; product:"VPN-1 & FireWall-1"; src:"192.0.2.30"; s_port:"40000"; dst:"198.51.100.80"; service:"443"; rule_name:"Web out"]"#,
        Product::CheckPoint,
        &[(F::Rule, "Web out"), (F::DstPort, "443")],
    );
    ok(
        r#"<134>1 2026-03-02T10:15:30Z gw1 CheckPoint 26 - [relay@2620 action="Drop" ifdir="inbound" origin="192.0.2.1" product="VPN-1 & FireWall-1" src="203.0.113.7" dst="192.0.2.9"]"#,
        Product::CheckPoint,
        &[(F::SrcIp, "203.0.113.7"), (F::Outcome, "blocked")],
    );
    ok(
        r"time=1772442930|hostname=gw1|product=Firewall|action=Drop|ifdir=inbound|origin=192.0.2.1|192.0.2.2|originsicname=CN\=gw1,O\=lab|src=203.0.113.7|dst=192.0.2.9|service=22|proto=6",
        Product::CheckPoint,
        &[
            (F::Computer, "gw1"),
            (F::SrcIp, "203.0.113.7"),
            (F::DstPort, "22"),
            (F::Protocol, "tcp"),
            (F::Outcome, "blocked"),
        ],
    );
    ok(
        r#"<134>May  4 11:01:56 lb1 ASM:unit_hostname="lb1.example",management_ip_address="192.0.2.1",policy_name="/Common/web",request_status="blocked",ip_client="203.0.113.5",method="GET",date_time="2026-05-04 11:01:55",attack_type="SQL-Injection",src_port="56022",dest_port="443",dest_ip="192.0.2.3",uri="/login""#,
        Product::F5BigIp,
        &[
            (F::Computer, "lb1.example"),
            (F::SrcIp, "203.0.113.5"),
            (F::DstIp, "192.0.2.3"),
            (F::Threat, "SQL-Injection"),
            (F::Url, "/login"),
            (F::Outcome, "blocked"),
            (F::Category, "threat"),
        ],
    );
    ok(
        r#"<134>Mar  2 10:15:30 srx1 RT_UTM: WEBFILTER_URL_PERMITTED: WebFilter: ACTION="URL Permitted" 192.0.2.1(62054)->203.0.113.1(443) CATEGORY="IT" URL=www.example.com OBJ=/ username N/A"#,
        Product::JuniperSrx,
        &[
            (F::SrcIp, "192.0.2.1"),
            (F::DstPort, "443"),
            (F::Url, "www.example.com"),
            (F::Outcome, "allowed"),
        ],
    );
    ok(
        "<134>Mar  2 10:15:30 srx1 RT_IDP: IDP_ATTACK_LOG_EVENT: IDP: at 1303673404, ANOMALY Attack log <198.51.100.1/48397->192.0.2.110/80> for TCP protocol by rule 3. attack: repeat=0, action=DROP, threat-severity=HIGH, name=HTTP:INVALID:VER, NAT <192.0.2.9:1->0.0.0.0:0>",
        Product::JuniperSrx,
        &[
            (F::SrcIp, "198.51.100.1"),
            (F::DstIp, "192.0.2.110"),
            (F::Threat, "HTTP:INVALID:VER"),
            (F::Outcome, "blocked"),
        ],
    );
    ok(
        "<134>1 2026-03-02T10:15:30Z vpn1 PulseSecure: - - - ive | 2026-03-02 10:15:29 | ADM100 | info | 192.0.2.1 |  | 198.51.100.21 | alice | Admins |  |  |  |  |  |  | Admin user 'alice' has accepted the EULA",
        Product::Ivanti,
        &[
            (F::SrcIp, "198.51.100.21"),
            (F::User, "alice"),
            (F::MsgId, "ADM100"),
            (F::Message, "Admin user 'alice' has accepted the EULA"),
        ],
    );
    for (l, user) in [
        (
            r#"1,2026/02/24 22:06:06,0123,SYSTEM,globalprotect,0,2026/02/24 22:01:41,,globalprotectgateway-logout-succ,GW,0,0,general,informational,"GlobalProtect gateway user logout succeeded. User name: carol, Client OS version: Windows""#,
            "carol",
        ),
        (
            "1,2026/02/24 22:06:06,0123,SYSTEM,auth,0,2026/02/24 22:01:41,,auth-success,,0,0,general,informational,User admin logged in via Web from 198.51.100.7 using https",
            "admin",
        ),
        (
            "Aug 20 07:00:01 192.0.2.3 %ASA-6-303002: FTP connection from inside:192.0.2.29/3331 to outside:198.51.100.1/21, user bob Retrieved file a.pgp",
            "bob",
        ),
        (
            "Aug 20 07:00:01 192.0.2.3 %ASA-7-111009: User bob executed cmd: show run",
            "bob",
        ),
    ] {
        assert_eq!(parse(l).unwrap().get(F::User), user, "{l}");
    }
    let ios = "<189>50: sw1: Nov  5 2026 14:22:50.200 UTC: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 192.0.2.17]";
    assert_eq!(detect(ios), None);
}

/// Bugs found by the review of 0.9.0.
#[test]
fn reviewed_lines() {
    use F::*;
    // No ASCII message number: this one made the parser panic.
    check(
        "2024-03-01 08:00:01 - ive - [203.0.113.9] x(y)[z] - aaéaaaa: (Users)[] - Login failed using auth server AD.",
        Product::Ivanti,
        &[(Outcome, "failure"), (SrcIp, "203.0.113.9")],
    );
    // Meraki since MX 18.101, and its detections.
    let meraki = |l: &str, want: &[(F, &str)]| {
        let l = format!("<134>1 1563249630.774247467 MX84 {l}");
        check(&l, Product::Meraki, want);
    };
    let ends = "src=192.0.2.10 dst=198.51.100.7 protocol=tcp sport=51000 dport=443";
    meraki(
        &format!("firewall {ends} pattern=\"allow all\""),
        &[(Outcome, "allowed"), (Rule, "allow all")],
    );
    meraki(
        &format!("vpn_firewall {ends} pattern=\"deny (dst 9.9.9.9/32) && (src 10.0.0.1/32)\""),
        &[(Outcome, "blocked"), (DstPort, "443")],
    );
    meraki(&format!("flows {ends} pattern: 1 all"), &[(Outcome, "")]);
    meraki(
        &format!("ids-alerts signature=1:2:3 {ends} decision=blocked"),
        &[(Outcome, "blocked"), (Category, "threat")],
    );
    meraki(
        "security_event security_filtering_file_scanned url=http://a.example/x src=192.0.2.10:53150 dst=198.51.100.7:80 disposition=malicious action=block",
        &[(Outcome, "blocked"), (DstPort, "80")],
    );
    // Sophos UTM logins.
    for (id, name, out) in [
        ("3004", "Authentication successful", "success"),
        ("3005", "Authentication failed", "failure"),
        ("9", "Authentication failed", "failure"),
    ] {
        let l = format!(
            r#"2015:06:23-13:03:21 vpn aua[1234]: id="{id}" severity="warn" sys="System" sub="auth" name="{name}" srcip="203.0.113.9" user="admin" caller="webadmin" reason="DENIED""#
        );
        let r = check(&l, Product::SophosUtm, &[(Outcome, out), (Threat, "")]);
        assert_eq!(extra(&r, "reason"), "DENIED");
    }
    // Structured data before an OPNsense message.
    let sd = r#"<37>1 2024-03-01T08:00:00+01:00 opn.lan"#;
    check(
        &format!(
            r#"{sd} openvpn 85 - [meta sequenceId="1"] 203.0.113.9:4000 [bob] Peer Connection Initiated with [AF_INET]203.0.113.9:4000"#
        ),
        Product::OpenVpn,
        &[(User, "bob"), (SrcIp, "203.0.113.9"), (Outcome, "success")],
    );
    check(
        &format!(
            r#"{sd} filterlog 85 - [meta sequenceId="1" x="a]b\"]"] 5,,,1000000103,igb0,match,block,in,4,0x0,,54,4321,0,DF,6,tcp,60,203.0.113.99,192.0.2.20,40000,22,0,S,1,,64240,,mss"#
        ),
        Product::PfSense,
        PROBE,
    );
    // An ICMP error quotes another packet.
    check(
        "Mar  2 10:15:30 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.1 LEN=88 PROTO=ICMP TYPE=3 CODE=3 [SRC=192.0.2.1 DST=203.0.113.9 LEN=60 PROTO=UDP SPT=4000 DPT=53 ]",
        Product::Netfilter,
        &[(SrcIp, "203.0.113.9"), (SrcPort, ""), (DstPort, "")],
    );
    check(
        "<134>Mar  2 10:15:30 sw CEF:0|SonicWall|NSa|6.5|537|Connection Closed|4|cat=1024 src=192.0.2.10 spt=51000 dst=198.51.100.7 dpt=443 proto=tcp/https",
        Product::SonicWall,
        WEB,
    );
}

#[test]
fn reviewed_fortigate() {
    use F::*;
    let head = r#"date=2023-05-01 time=10:00:00 devname="FG" devid="FGT60" logid="0000000013" type="traffic" subtype="forward" vd="root" srcip=10.1.1.1 srcport=5000 dstip=192.0.2.8 dstport=443"#;
    for (tail, out) in [
        ("status=deny", "blocked"),
        ("status=accept", "allowed"),
        (r#"action="close" utmaction="block""#, "blocked"),
        (r#"action="close" utmaction="allow""#, "allowed"),
    ] {
        check(
            &format!("{head} {tail}"),
            Product::FortiGate,
            &[(Outcome, out)],
        );
    }
    // What a user typed adds no field.
    check(
        r#"date=2023-05-01 time=10:00:00 devname="FG" devid="FGT60" logid="0100032002" type="event" subtype="system" vd="root" user="admin\" srcip=1.2.3.4 x=\"" ui="https(203.0.113.9)" srcip=203.0.113.9 action="login" status="failed""#,
        Product::FortiGate,
        &[
            (User, r#"admin" srcip=1.2.3.4 x=""#),
            (SrcIp, "203.0.113.9"),
            (Outcome, "failure"),
        ],
    );
}

#[test]
fn reviewed_cisco() {
    use F::*;
    let asa = |m: &str, want: &[(F, &str)]| {
        check(
            &format!("Mar  1 2024 08:00:00 fw1 : %ASA-{m}"),
            Product::CiscoAsa,
            want,
        )
    };
    asa(
        "4-401004: Shunned packet: 203.0.113.9 ==> 192.0.2.1 on interface outside",
        &[
            (SrcIp, "203.0.113.9"),
            (DstIp, "192.0.2.1"),
            (SrcZone, "outside"),
            (Outcome, "blocked"),
        ],
    );
    asa(
        "4-733102: Threat-detection adds host 203.0.113.9 to shun list",
        &[(SrcIp, "203.0.113.9")],
    );
    asa(
        "4-338002: Dynamic Filter permitted black listed TCP traffic from inside:10.1.1.5/4000 (192.0.2.1/4000) to outside:203.0.113.9/80 (203.0.113.9/80), destination 203.0.113.9 resolved from dynamic list: evil.com",
        &[(Outcome, "allowed"), (SrcIp, "10.1.1.5")],
    );
    asa(
        "3-713167: Group = G, Username = bob, IP = 203.0.113.9, Remote peer has failed user authentication - check configured username and password",
        &[(Outcome, "failure"), (User, "bob")],
    );
    // The closing line of an ICMP exchange names no direction.
    let icmp = "ICMP connection for faddr 8.8.8.8/0 gaddr 192.0.2.1/1 laddr 10.1.1.5/1";
    let r = asa(&format!("6-302021: Teardown {icmp}"), &[]);
    assert!(matches!(r.conn, Some(Conn::Teardown(_))));
    let r = asa(
        &format!("6-302020: Built outbound {icmp} type 8 code 0"),
        &[(SrcIp, "10.1.1.5")],
    );
    assert_eq!(r.conn, None);
}

#[test]
fn reviewed_paloalto() {
    use F::*;
    let pan = |kind: &str, rest: &str, want: &[(F, &str)]| {
        check(
            &format!("1,2021/08/10 12:00:00,0072,{kind},2561,2021/08/10 12:00:01,{rest}"),
            Product::PanOs,
            want,
        )
    };
    // Configuration changes with and without the two columns of the change.
    let r = pan(
        "CONFIG,0",
        "10.0.0.1,,set,admin,Web,Succeeded, config shared log-settings,1234,0x0,0,0,0,0,vsys1,PA-VM",
        &[(Computer, "PA-VM"), (Outcome, "success"), (User, "admin")],
    );
    assert_eq!(extra(&r, "seqno"), "1234");
    let r = pan(
        "CONFIG,0",
        "10.0.0.1,,set,admin,Web,Unauthorized,path,old,new,1234,0x0,0,0,0,0,vsys1,PA-VM",
        &[(Computer, "PA-VM"), (Outcome, "failure")],
    );
    assert_eq!(extra(&r, "after_change"), "new");
    for (event, msg, user, out, ip) in [
        (
            "general",
            "User admin logged in via Web from 203.0.113.9 using https",
            "admin",
            "success",
            "203.0.113.9",
        ),
        (
            "globalprotectportal-auth-fail",
            "GlobalProtect portal user authentication failed. Login from: 203.0.113.9, User name: alice, Reason: Authentication failed",
            "alice",
            "failure",
            "203.0.113.9",
        ),
        (
            "auth-success",
            "authenticated for user 'bob'.   From: 203.0.113.9.",
            "bob",
            "success",
            "203.0.113.9",
        ),
    ] {
        pan(
            "SYSTEM,general",
            &format!(",{event},,0,0,general,informational,\"{msg}\",12,0x0"),
            &[(User, user), (Outcome, out), (SrcIp, ip)],
        );
    }
    // A file name is no time.
    let r = pan(
        "THREAT,file",
        "10.0.0.1,192.0.2.1,,,r,,,ssl,v,a,b,i,o,l,,1,1,1,2,0,0,0x0,tcp,alert,2031-01-01T00:00:00+00:00,x",
        &[],
    );
    assert_eq!(iso(&r), "2021-08-10 12:00:01");
}

/// Text inside a value cannot pass for the line of another firewall.
#[test]
fn no_forged_vendor() {
    let asa = "%ASA-6-302013: Built inbound TCP connection 1 for a:1.1.1.1/1 (1.1.1.1/1) to b:2.2.2.2/2 (2.2.2.2/2)";
    let cef = "CEF:0|Acme|Shield|1|7|x|5|src=1.1.1.1 dst=2.2.2.2 act=allowed";
    let leef = "LEEF:1.0|Acme|S|1|7|src=1.1.1.1\tdst=2.2.2.2\taction=allowed";
    for t in [asa, cef, leef] {
        for l in [
            FORTI_VPN.replace("bob", t),
            SOPHOS.replace("user_name=\"", &format!("user_name=\"{t}")),
            PAN_TRAFFIC.replace("Allow web", t),
            NETSCALER.replace("Mozilla/5.0", t),
        ] {
            let r = parse(&l).unwrap_or_else(|| panic!("{l}"));
            assert!(
                !matches!(r.product, Product::Other | Product::CiscoAsa),
                "{l}"
            );
            assert_ne!(r.get(F::SrcIp), "1.1.1.1", "{l}");
        }
        // Behind any header it is the device's own.
        for h in [
            "",
            "fw01: ",
            "<134>Mar  2 10:15:30 relay Mar  2 2026 10:15:30 fw01 : ",
            r#"<134>1 2026-03-02T10:15:30Z fw01 - - - [meta a="b c=d"] "#,
        ] {
            let r = parse(&format!("{h}{t}")).unwrap_or_else(|| panic!("{h}{t}"));
            assert!(matches!(r.product, Product::Other | Product::CiscoAsa));
        }
    }
}

/// Programs that share a phrase with OpenVPN or Ivanti.
#[test]
fn other_programs_are_not_vpns() {
    for l in [
        "2024-03-01 08:00:00 INFO TLS: handshake done",
        "2024-03-01 08:00:00 app PUSH: queued 3 messages",
        "2024-03-01 08:00:00 worker VERIFY OK",
        "2024-03-01 08:00:00 Inactivity timeout, closing",
        "2024-03-01 08:00:00 - [10.0.0.1] login(user)[main] - done",
    ] {
        assert!(parse(l).is_none(), "{l}");
    }
    for l in [
        "2024-03-01 08:00:00 bob/203.0.113.9:4000 TLS Error: something",
        "2024-03-01 08:00:00 203.0.113.9:4000 VERIFY OK: depth=0, CN=bob",
        "2024-03-01 08:00:00 OpenVPN 2.6.8 x86_64-pc-linux-gnu [SSL (OpenSSL)]",
        "2024-03-01 08:00:00 TLS Error: TLS handshake failed",
    ] {
        assert_eq!(parse(l).map(|r| r.product), Some(Product::OpenVpn), "{l}");
    }
}

/// Lines cut, joined and filled with what formats are made of.
#[test]
fn survives_splices() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 32) as usize % n
    };
    const BITS: &[&str] = &[
        "é",
        "日",
        "\u{2028}",
        "\"",
        "'",
        "=",
        "|",
        "\\",
        ": ",
        " - ",
        "[",
        "]",
        "(",
        ")",
        "::",
        "CEF:0|",
        "LEEF:2.0|x|x|x|x|é|",
        "%ASA-6-302013: ",
        "#011",
        "99999999999999999999",
        "2024-02-30 25:61:61",
        "aaéaaaa: ",
        "\u{1f}",
        "\t",
    ];
    for _ in 0..20_000 {
        let mut c: Vec<char> = ALL[next(ALL.len())].chars().collect();
        for _ in 0..1 + next(6) {
            let at = next(c.len() + 1);
            match next(4) {
                0 => c.truncate(at.max(1)),
                1 => {
                    let o: Vec<char> = ALL[next(ALL.len())].chars().collect();
                    c.truncate(at);
                    c.extend(&o[next(o.len())..]);
                }
                _ => {
                    c.splice(at..at, BITS[next(BITS.len())].chars());
                }
            }
        }
        let s: String = c.into_iter().collect();
        let _ = parse(&s);
    }
}

/// Time grows with the line, not with its square.
#[test]
fn long_lines_stay_quick() {
    let start = std::time::Instant::now();
    for (head, bit) in [
        (FORTI_TRAFFIC, "a=\"b\" ! "),
        (FORTI_TRAFFIC, "a=\"b c"),
        ("CEF:0|v|p|1|1|n|1|", "aLabel=1 b=2 "),
        (SONIC, "a=\"b\" ! "),
    ] {
        let l = format!("{head} {}", bit.repeat(200_000 / bit.len()));
        assert!(parse(&l).is_some());
    }
    let many: String = (0..10_000)
        .map(|i| format!("k{i}=1 k{i}Label=x "))
        .collect();
    assert!(parse(&format!("CEF:0|v|p|1|1|n|1|{many}")).is_some());
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

/// Bugs found by the review of forhunt-viewer.
#[test]
fn names_are_not_verdicts() {
    use F::*;
    for (l, user) in [
        (
            "2026-03-02 10:15:30 - ive - [203.0.113.9] jfaillard(Users)[Role] - AUT24414: Primary authentication successful for jfaillard/LDAP from 203.0.113.9",
            "jfaillard",
        ),
        (
            "Mar  2 10:15:30 lb1 notice apmd[12]: 01490017:5: /Common/ap:Common:36e6238b: AD agent: Auth (logon attempt:0): authenticate with 'jfaillard' successful",
            "jfaillard",
        ),
        (
            "Mar  2 10:15:30 wg sessiond[12]: msg_id=\"3E00-0002\" SSL VPN user failsafe@Firebox-DB from 203.0.113.9 logged in assigned virtual IP is 10.0.1.2",
            "failsafe@Firebox-DB",
        ),
        (
            "Mar  2 10:15:30 srx1 mgd[12]: UI_LOGIN_EVENT: User 'failover' login, class 'j-super-user' [12], ssh-connection '203.0.113.9 5000 192.0.2.1 22', client-mode 'cli'",
            "failover",
        ),
        (
            r#"<134>1 2026-03-02T10:15:30Z gw1 CheckPoint 26 - [action:"Accept"; origin:"192.0.2.1"; product:"Identity Awareness"; src:"203.0.113.7"; user:"failover user bob"; message_info:"failover user bob"; auth_status:"Successful Login"]"#,
            "failover user bob",
        ),
        (
            "<134>Mar  2 10:15:30 x CEF:0|Acme|VPN|1|10|login success|3|src=203.0.113.9 suser=jfaillard msg=login success for jfaillard",
            "jfaillard",
        ),
        (
            "Mar  2 10:15:30 pf openvpn[12]: user 'failover' authenticated",
            "failover",
        ),
    ] {
        let r = parse(l).unwrap_or_else(|| panic!("{l}"));
        assert_eq!((r.get(User), r.get(Outcome)), (user, "success"), "{l}");
    }
    // A name cannot hide a failure either.
    for user in ["failed", "fail", "success", "bob", "successful", "Primary"] {
        let l = format!(
            "2026-03-02 10:15:30 - ive - [203.0.113.9] {user}(Users)[] - AUT24327: Primary authentication failed for {user}/LDAP from 203.0.113.9"
        );
        check(&l, Product::Ivanti, &[(Outcome, "failure")]);
    }
    assert_eq!(
        said("LoginFailed for 'fail' x", "x"),
        "login failed for    "
    );
    assert!(!has_word("unsuccessful", &["succe"]));
}

#[test]
fn viewer_review_vendors() {
    use F::*;
    let idp = |a: &str| {
        format!(
            r#"<14>1 2026-03-02T10:15:30Z srx1 RT_IDP - IDP_ATTACK_LOG_EVENT [junos@2636.1.1.1.2.129 source-address="203.0.113.5" source-port="1" destination-address="192.0.2.1" destination-port="80" action="{a}" attack-name="X"]"#
        )
    };
    for a in ["CLOSE", "CLOSE_CLIENT", "CLOSE_SERVER", "DROP_PACKET"] {
        check(&idp(a), Product::JuniperSrx, &[(Outcome, "blocked")]);
    }
    for url in [
        "/?id=firewall&logtype=1",
        "/? id=firewall startime=1 logtype=1",
        "/ sn=1 fw=1 m=1 pri=1",
    ] {
        check(
            &format!(
                r#"date=2026-03-02 time=10:15:30 devname="FW" devid="F1" logid="0316013056" type="utm" subtype="webfilter" vd="root" srcip=192.0.2.1 dstip=203.0.113.5 action="blocked" url="{url}""#
            ),
            Product::FortiGate,
            &[(SrcIp, "192.0.2.1"), (Outcome, "blocked")],
        );
    }
    check(
        r#""date=2026-03-02","time=10:15:30","devname=FW","devid=F1","logid=0000000013","type=traffic","subtype=forward","vd=root","srcip=192.0.2.1","action=accept""#,
        Product::FortiGate,
        &[(SrcIp, "192.0.2.1"), (Outcome, "allowed")],
    );
    check(
        r#"<134> 03/02/2026:10:15:30 GMT ns1 0-PPE-0 : default SSLVPN LOGIN 1 0 : Context bob@203.0.113.99 - SessionId: 1 - User bob - Client_ip 203.0.113.99 - Nat_ip "Mapped Ip" - Vserver 192.0.2.5:443 - Browser_type "Mozilla - Client_ip 10.0.0.1 - x" - SSLVPN_client_type ICA"#,
        Product::NetScaler,
        &[(SrcIp, "203.0.113.99"), (User, "bob")],
    );
    check(
        r#"<134> 03/01/2024:08:00:00 GMT ns1 0-PPE-0 : default SSLVPN TCPCONNSTAT 1 0 : Context bob@203.0.113.9 - User bob - Client_ip 203.0.113.9 - Vserver 192.0.2.1:443 - Source 203.0.113.9:4000 - Destination 10.1.1.5:3389 - Browser "x - Destination 10.9.9.9:1"#,
        Product::NetScaler,
        &[(SrcPort, "4000"), (DstIp, "10.1.1.5"), (DstPort, "3389")],
    );
    check(
        "LEEF:1.0|Palo Alto Networks|PAN-OS Syslog Integration|8.1|trojan(1)|ReceiveTime=2026/03/02 10:15:30|cat=THREAT|devTime=Mar 02 2026 10:15:30 GMT|src=192.0.2.1|dst=203.0.113.5|usrName=bob|action=drop",
        Product::PanOs,
        &[
            (SrcIp, "192.0.2.1"),
            (DstIp, "203.0.113.5"),
            (User, "bob"),
            (Outcome, "blocked"),
            (Category, "threat"),
        ],
    );
    for d in ["x5E", "0x5e", "^"] {
        check(
            &format!("LEEF:2.0|Acme|FW|1|deny|{d}|src=192.0.2.1^dst=192.0.2.2^usrName=bob"),
            Product::Other,
            &[(SrcIp, "192.0.2.1"), (DstIp, "192.0.2.2"), (User, "bob")],
        );
    }
    check(
        "Mar  2 10:15:30 srx1 RT_FLOW: RT_FLOW_SESSION_CREATE: session created 192.0.2.10/5000->198.51.100.7/443 junos-https 203.0.113.1/6000->198.51.100.7/443 src-nat dst-nat 6 web-out trust untrust 1234 N/A(N/A) ge-0/0/1.0",
        Product::JuniperSrx,
        &[
            (Protocol, "tcp"),
            (Rule, "web-out"),
            (SrcZone, "trust"),
            (DstZone, "untrust"),
            (Outcome, "allowed"),
        ],
    );
    check(
        "<134>1 1772442930.123 mx1 ip_flow_start src=203.0.113.9 dst=198.51.100.1 protocol=tcp sport=1 dport=443 translated_dst_ip=192.0.2.5 translated_port=8443",
        Product::Meraki,
        &[
            (NatDstIp, "192.0.2.5"),
            (NatDstPort, "8443"),
            (NatSrcPort, ""),
        ],
    );
    check(
        "Mar  2 10:15:30 wg iked[12]: msg_id=\"0203-0001\" IKE phase-1 negotiation from 203.0.113.9:500 to 192.0.2.1:500 failed. Gateway-Endpoint='a' Reason=x",
        Product::WatchGuard,
        &[
            (SrcIp, "203.0.113.9"),
            (SrcPort, "500"),
            (DstIp, "192.0.2.1"),
            (Outcome, "failure"),
        ],
    );
    check(
        "CEF:0|SonicWall|TZ|7|36|TCP connection dropped|4|src=203.0.113.9 dst=192.0.2.1 msg=TCP connection dropped",
        Product::SonicWall,
        &[(Outcome, "blocked")],
    );
    check(
        "Mar  2 10:15:30 lb1 notice tmm[12]: 01580002:5: /Common/ap:Common:36e6238b: allow ACL: /Common/a:0 packet: tcp 203.0.113.9:1 -> 192.0.2.1:443",
        Product::F5BigIp,
        &[(Outcome, "allowed"), (SrcIp, "203.0.113.9")],
    );
    check(
        r#"<134>1 2026-03-02T10:15:30Z gw1 CheckPoint 26 - [action:"Accept"; origin:"192.0.2.1"; product:"VPN-1 & FireWall-1"; src:"192.0.2.7"; dst:"203.0.113.5"; xlatesrc:"0.0.0.0"; xlatesport:"0"]"#,
        Product::CheckPoint,
        &[(NatSrcIp, ""), (NatSrcPort, ""), (Outcome, "allowed")],
    );
}

#[test]
fn viewer_review_vpn_and_cisco() {
    use F::*;
    check(
        r#"date=2026-03-02 time=10:15:30 devname="FW" devid="F1" logid="0101037124" type="event" subtype="vpn" vd="root" action="negotiate" status="negotiate_error" remip=203.0.113.9"#,
        Product::FortiGate,
        &[(Outcome, "failure"), (SrcIp, "203.0.113.9")],
    );
    for (m, out, ip, port) in [
        ("user 'bob' could not authenticate.", "failure", "", ""),
        ("user 'bob' authenticated", "success", "", ""),
        (
            "openvpn server 'ovpns1' user 'bob' address '203.0.113.9:5678' - connected",
            "success",
            "203.0.113.9",
            "5678",
        ),
    ] {
        check(
            &format!("<37>Mar  2 10:15:30 pf openvpn[12]: {m}"),
            Product::OpenVpn,
            &[(User, "bob"), (Outcome, out), (SrcIp, ip), (SrcPort, port)],
        );
    }
    check(
        "Mar  2 10:15:30 vpn charon: 05[IKE] authentication of 'bob' with EAP failed",
        Product::StrongSwan,
        &[(User, "bob"), (Outcome, "failure")],
    );
    let asa = |l: &str, want: &[(F, &str)]| check(l, Product::CiscoAsa, want);
    asa(
        "Mar 02 2026 10:15:30 fw: %ASA-6-109033: Authentication failed for admin user bob from 203.0.113.9. Interactive challenge processing is not supported for SSH connections",
        &[(Outcome, "failure"), (User, "bob"), (SrcIp, "203.0.113.9")],
    );
    asa(
        "%ASA-2-106002: tcp Connection denied by outbound list 1 src 192.0.2.1 dest 203.0.113.9",
        &[(SrcIp, "192.0.2.1"), (DstIp, "203.0.113.9")],
    );
    asa(
        "%ASA-4-402116: IPSEC: Received an ESP packet (SPI= 0x1, sequence number= 0x2) from 203.0.113.9 (user= bob) to 192.0.2.1. The decapsulated inner packet",
        &[(SrcIp, "203.0.113.9"), (DstIp, "192.0.2.1")],
    );
    asa(
        "%ASA-6-725001: Starting SSL handshake with client outside:203.0.113.9/5000 to 192.0.2.1/443 for TLS session",
        &[
            (SrcIp, "203.0.113.9"),
            (SrcPort, "5000"),
            (DstIp, "192.0.2.1"),
            (DstPort, "443"),
        ],
    );
    // Zone names, two-digit offsets, a relay's header before the device's.
    let text = "%ASA-6-302010: 1 in use, 2 most used";
    asa(
        &format!("Mar 02 2026 10:15:30 BST: {text}"),
        &[(Computer, "")],
    );
    let r = asa(
        &format!("Mar  1 12:00:05 relay Mar 01 2024 17:00:00 fw1 : {text}"),
        &[(Computer, "fw1")],
    );
    assert_eq!(iso(&r), "2024-03-01 17:00:00");
    let peer =
        "fw01 openvpn[1]: 203.0.113.9:5000 TLS: Initial packet from [AF_INET]203.0.113.9:5000";
    for (d, at) in [
        ("2026-03-01 12:00:00 JST", "2026-03-01 12:00:00"),
        ("2026-03-02T10:15:30+01", "2026-03-02 09:15:30Z"),
    ] {
        let r = check(
            &format!("{d} {peer}"),
            Product::OpenVpn,
            &[(Computer, "fw01"), (SrcIp, "203.0.113.9")],
        );
        assert_eq!(iso(&r), at);
    }
}

#[test]
fn viewer_review_other_files() {
    for l in [
        "UI_THEME: dark",
        "2026-03-02 10:15:30 INFO LOGIN_SUCCESS: user bob",
    ] {
        assert!(parse(l).is_none(), "{l}");
    }
    for head in [
        ",Time,Message",
        "Time (UTC+01:00),Host,Message",
        "Time,Host,Message,",
        "sep=;\nTime;Host;Message",
    ] {
        let t = format!("{head}\n1,{ASA_BUILT}\n2,{ASA_BUILT}\n3,{ASA_DENY}\n");
        assert!(!sniff(&t), "{head}");
        assert!(is_export(&t), "{head}");
    }
    let json = format!("{{\"m\":\"{ASA_BUILT}\"}}\n").repeat(3);
    assert!(!sniff(&json) && is_export(&json));
    for l in ALL {
        assert!(!is_export(l), "{l}");
    }
}

/// Lines whose header a collector took off, and a `|` in a LEEF value.
#[test]
fn stripped_headers_and_pipes() {
    let r = parse("mgd[94759]: UI_AUTH_EVENT: Authenticated user 'bob' assigned to class 'ops'");
    let r = r.unwrap();
    assert_eq!((r.product, r.get(F::User)), (Product::JuniperSrx, "bob"));
    let r = parse("LEEF:1.0|Acme|EP|1|exec|sev=1 src=192.0.2.47 usrName=bob cmd=a | b").unwrap();
    assert_eq!((r.get(F::SrcIp), r.get(F::User)), ("192.0.2.47", "bob"));
}

const ACCESS: &str = r#"203.0.113.99 - alice [02/Mar/2026:10:15:30 +0100] "POST /up.php?x=1 HTTP/1.1" 200 1234 "https://www.example.com/a" "Mozilla/5.0 (X11; Linux x86_64)""#;
const SQUID: &str = "1772442930.123   1045 192.0.2.10 TCP_TUNNEL/200 5120 CONNECT www.example.com:443 bob HIER_DIRECT/198.51.100.7 -";
const HAPROXY: &str = r#"Mar  2 10:16:40 lb-01 haproxy[77]: 203.0.113.99:40000 [02/Mar/2026:10:15:30.250] www~ app/web1 0/0/1/29/70030 403 512 - - PR-- 3/2/1/1/0 0/0 {www.example.com|Mozilla/5.0 (X11)} {} "GET /admin HTTP/1.1""#;
const NGINX_ERROR: &str = r#"2026/03/02 10:15:30 [error] 800#0: *12 user "bob": password mismatch, client: 203.0.113.99, server: www.example.com, request: "GET /admin HTTP/1.1", host: "www.example.com:8443", referrer: "https://www.example.com/""#;
const APACHE_ERROR: &str = "[Mon Mar 02 10:15:30.123456 2026] [auth_basic:error] [pid 900:tid 1] [client [2001:db8::7]:40000] AH01617: user bob: authentication failure for \"/admin\": Password Mismatch, referer: https://www.example.com/";
const MODSEC: &str = r#"[Mon Mar 02 10:15:30 2026] [error] [client 203.0.113.99:40000] [client 203.0.113.99] ModSecurity: Access denied with code 403 (phase 2). Matched. [file "/etc/crs.conf"] [line "1"] [id "949110"] [msg "Inbound Anomaly Score Exceeded"] [severity "CRITICAL"] [hostname "www.example.com"] [uri "/x"]"#;
const IIS_LINE: &str = r"2026-03-02 09:15:30 192.0.2.20 POST /owa/auth.owa a=1 443 CORP\bob 203.0.113.99 Mozilla/5.0+(compatible;+bot;++http://b.example/) - 401 1 1326 1015";

const WEB_LINES: &[&str] = &[
    ACCESS,
    SQUID,
    HAPROXY,
    NGINX_ERROR,
    APACHE_ERROR,
    MODSEC,
    IIS_LINE,
];

#[test]
fn access_logs() {
    let r = check(
        ACCESS,
        Product::WebAccess,
        &[
            (F::Category, "web"),
            (F::Outcome, "allowed"),
            (F::SrcIp, "203.0.113.99"),
            (F::User, "alice"),
            (F::Method, "POST"),
            (F::Url, "/up.php?x=1"),
            (F::Status, "200"),
            (F::BytesReceived, "1234"),
            (F::Referer, "https://www.example.com/a"),
            (F::UserAgent, "Mozilla/5.0 (X11; Linux x86_64)"),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    // Behind syslog, the sender is known.
    let r = check(
        &format!("<190>Mar  2 10:15:31 web-01 nginx: {ACCESS}"),
        Product::Nginx,
        &[(F::Computer, "web-01"), (F::SrcIp, "203.0.113.99")],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    // `vhost_combined`, and lighttpd's site in the place of the identity.
    let host = &[(F::Host, "www.example.com"), (F::SrcIp, "203.0.113.99")];
    let v = format!("www.example.com:443 {ACCESS}");
    check(&v, Product::WebAccess, host);
    check(&v, Product::WebAccess, &[(F::DstPort, "443")]);
    let l = ACCESS.replacen(" - ", " www.example.com ", 1);
    check(&l, Product::WebAccess, host);
    // The `main` format, sizes in between, no size.
    let r = check(
        &format!(
            "{} 77 \"-\" \"curl/8\" \"198.51.100.7, 192.0.2.1\"",
            ACCESS.split(" \"https").next().unwrap()
        ),
        Product::WebAccess,
        &[(F::UserAgent, "curl/8"), (F::Referer, "")],
    );
    assert_eq!(extra(&r, "X-Forwarded-For"), "198.51.100.7, 192.0.2.1");
    // A TLS handshake on the plain port, a name for client.
    let r = check(
        r#"host.example.net - - [02/Mar/2026:10:15:30 +0100] "\x16\x03\x01" 400 - "-" "-""#,
        Product::WebAccess,
        &[
            (F::Message, r"\x16\x03\x01"),
            (F::Method, ""),
            (F::SrcIp, ""),
            (F::Outcome, ""),
            (F::BytesReceived, ""),
        ],
    );
    assert_eq!(extra(&r, "SrcHost"), "host.example.net");
    // Squid's `combined`.
    check(
        &format!("{ACCESS} TCP_DENIED:HIER_NONE"),
        Product::Squid,
        &[(F::Action, "TCP_DENIED"), (F::Outcome, "blocked")],
    );
    // Logged behind a proxy: the address nearest to the server.
    check(
        &format!("198.51.100.7, {ACCESS}"),
        Product::WebAccess,
        &[(F::SrcIp, "203.0.113.99")],
    );
}

#[test]
fn only_failed_logins_are_failures() {
    let with = |user: &str, status: &str| {
        let l = ACCESS
            .replace("alice", user)
            .replace("\" 200 ", &format!("\" {status} "));
        parse(&l).unwrap().get(F::Outcome).to_string()
    };
    assert_eq!(with("alice", "401"), "failure");
    assert_eq!(with("-", "401"), "");
    assert_eq!(with("-", "403"), "blocked");
    assert_eq!(with("-", "404"), "");
    assert_eq!(with("-", "302"), "allowed");
}

#[test]
fn proxies() {
    let r = check(
        SQUID,
        Product::Squid,
        &[
            (F::Action, "TCP_TUNNEL"),
            (F::Outcome, "allowed"),
            (F::SrcIp, "192.0.2.10"),
            (F::DstIp, "198.51.100.7"),
            (F::DstPort, "443"),
            (F::Host, "www.example.com"),
            (F::User, "bob"),
            (F::Duration, "1.045"),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30.123Z");
    // Through another proxy, the peer is not the site.
    let r = check(
        &SQUID.replace("HIER_DIRECT", "FIRSTUP_PARENT"),
        Product::Squid,
        &[(F::DstIp, "")],
    );
    assert_eq!(extra(&r, "Peer"), "198.51.100.7");
    check(
        "2026/03/02 10:15:30 kid1| WARNING: disk full",
        Product::Squid,
        &[(F::Category, "system"), (F::Message, "WARNING: disk full")],
    );
    let r = check(
        HAPROXY,
        Product::HaProxy,
        &[
            (F::Computer, "lb-01"),
            (F::SrcIp, "203.0.113.99"),
            (F::SrcPort, "40000"),
            (F::Status, "403"),
            (F::Outcome, "blocked"),
            (F::Url, "/admin"),
            (F::UserAgent, "Mozilla/5.0 (X11)"),
            (F::Duration, "70.03"),
        ],
    );
    // When the request came, not when the line was written.
    assert_eq!(iso(&r), "2026-03-02 10:15:30.25");
    assert_eq!(extra(&r, "TerminationState"), "PR--");
    assert_eq!(extra(&r, "Server"), "web1");
    let head = "Mar  2 10:16:40 lb-01 haproxy[77]: ";
    let at = "203.0.113.99:40000 [02/Mar/2026:10:15:30.250] ";
    for (body, want) in [
        (
            format!("{at}ssh ssh/s1 1/0/5007 212 -- 0/0/0/0/0 0/0"),
            &[(F::Category, "traffic"), (F::Duration, "5.007")][..],
        ),
        (
            format!("{at}www/1: SSL handshake failure"),
            &[
                (F::Outcome, "failure"),
                (F::Message, "SSL handshake failure"),
            ],
        ),
        (
            "Server app/web1 is DOWN.".to_string(),
            &[(F::Category, "system")],
        ),
    ] {
        check(&format!("{head}{body}"), Product::HaProxy, want);
    }
}

/// The relay's time is that of the end of the session; its zone and the
/// length of the session give the zone of the beginning.
#[test]
fn haproxy_sessions_that_last() {
    let line = |at: &str, ms: u32| {
        let s = format!(
            "<134>1 {at} lb haproxy 12 - - 203.0.113.9:5000 [02/Mar/2026:10:00:00.123] fe be/s1 0/0/1/2/{ms} 200 100 - - ---- 1/1/1/1/0 0/0 \"GET /a HTTP/1.1\""
        );
        let t = check(&s, Product::HaProxy, &[(F::Url, "/a")])
            .stamp
            .unwrap();
        (t.text(), t.offset)
    };
    let utc = "2026-03-02 10:00:00.123".to_string();
    assert_eq!(
        line("2026-03-02T11:15:30+01:00", 930_000),
        (utc.clone(), Some(0))
    );
    let paris = "2026-03-02 09:00:00.123".to_string();
    assert_eq!(line("2026-03-02T09:15:32Z", 930_000), (paris, Some(3600)));
    // The two do not fit: as written, without a zone.
    assert_eq!(line("2026-03-02T11:20:30+01:00", 930_000), (utc, None));
}

/// An event in CEF is one, whatever its message quotes.
#[test]
fn cef_that_quotes_an_access_log() {
    let event = "CEF:0|V|P|1|1|n|5|src=192.0.2.1 act=blocked msg=x [02/Mar/2026:10:15:30 +0000] \"GET / HTTP/1.1\" 200 5";
    for head in ["", "203.0.113.9 ", "Mar  2 10:15:30 waf01 "] {
        let r = parse(&format!("{head}{event}")).unwrap();
        assert_eq!(r.get(F::SrcIp), "192.0.2.1", "{head}");
        assert_eq!(r.product, Product::Other, "{head}");
    }
    // And the other way round.
    let line = ACCESS.replace("/up.php?x=1", "/?CEF:0|V|P|1|1|n|5|src=192.0.2.1");
    check(&line, Product::WebAccess, &[(F::SrcIp, "203.0.113.99")]);
}

/// Empty columns between tabs do not shift the others.
#[test]
fn w3c_between_tabs() {
    let mut l = Layout::default();
    l.directive("#Software: X");
    l.directive("#Fields: date\ttime\tcs-username\tc-ip\tcs(User-Agent)\tcs-method\tsc-status");
    let r = l
        .parse("2026-03-02\t10:15:30\t\t203.0.113.9\tMy Agent\tGET\t200")
        .unwrap();
    for (f, v) in [
        (F::User, ""),
        (F::SrcIp, "203.0.113.9"),
        (F::UserAgent, "My Agent"),
        (F::Status, "200"),
    ] {
        assert_eq!(r.get(f), v);
    }
    // One column is missing, and a space makes up for it.
    let cut = "2026-03-02\t10:15:30\tbob\t203.0.113.9\tMy Agent\tGET";
    assert!(l.parse(cut).is_none());
}

#[test]
fn error_logs() {
    let r = check(
        NGINX_ERROR,
        Product::Nginx,
        &[
            (F::Category, "auth"),
            (F::Outcome, "failure"),
            (F::User, "bob"),
            (F::SrcIp, "203.0.113.99"),
            (F::Url, "/admin"),
            (F::Host, "www.example.com:8443"),
            (F::DstPort, ""),
            (F::Message, "user \"bob\": password mismatch"),
        ],
    );
    assert_eq!(iso(&r), "2026-03-02 10:15:30");
    check(
        APACHE_ERROR,
        Product::Apache,
        &[
            (F::Category, "auth"),
            (F::Outcome, "failure"),
            (F::User, "bob"),
            (F::SrcIp, "2001:db8::7"),
            (F::SrcPort, "40000"),
            (F::MsgId, "AH01617"),
            (F::Referer, "https://www.example.com/"),
        ],
    );
    check(
        MODSEC,
        Product::Apache,
        &[
            (F::Category, "threat"),
            (F::Outcome, "blocked"),
            (F::Rule, "949110"),
            (F::Threat, "Inbound Anomaly Score Exceeded"),
            (F::SrcPort, "40000"),
            (F::Url, "/x"),
        ],
    );
}

/// What a client can write must not change who it is.
#[test]
fn forged_values_stay_values() {
    // The user name closes the message and adds a context of its own.
    let fake = r#"x": password mismatch, client: 192.0.2.66, server: a, request: "GET / HTTP/1.1", host: "b""#;
    let r = check(
        &NGINX_ERROR.replace("\"bob", &format!("\"{fake}")),
        Product::Nginx,
        &[(F::SrcIp, "203.0.113.99")],
    );
    assert!(extra(&r, "ClientNote").contains("several clients"));
    // The referrer adds one after the true context.
    let r = check(
        &NGINX_ERROR.replace(
            "referrer: \"https://www.example.com/",
            "referrer: \"x, client: 192.0.2.66, server: a",
        ),
        Product::Nginx,
        &[(F::SrcIp, "203.0.113.99")],
    );
    assert!(!extra(&r, "ClientNote").is_empty());
    // A user name that looks like the rest of an access line.
    let user = r#"x [01/Jan/2020:00:00:00 +0000] \"GET /fake HTTP/1.1\" 200 1"#;
    let r = check(
        &ACCESS.replace("alice", user),
        Product::WebAccess,
        &[(F::Url, "/up.php?x=1"), (F::SrcIp, "203.0.113.99")],
    );
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    // An access line inside a user name of the error log.
    let fake = r#"x - - [01/Jan/2020:00:00:00 +0000] "GET /fake HTTP/1.1" 200 1"#;
    for l in [NGINX_ERROR, APACHE_ERROR] {
        for l in [
            l.replace("bob", fake),
            format!("Mar  2 10:15:30 web nginx: {}", l.replace("bob", fake)),
        ] {
            assert_ne!(parse(&l).unwrap().get(F::Url), "/fake", "{l}");
        }
    }
    // Lines of firewalls in the URL and the user agent.
    for other in ALL {
        let other = other.replace('"', "\\\"");
        let l = ACCESS
            .replace("/up.php", &other)
            .replace("Mozilla/5.0", &other);
        check(&l, Product::WebAccess, &[(F::SrcIp, "203.0.113.99")]);
    }
}

#[test]
fn w3c_logs() {
    let mut layout = Layout::default();
    for l in [
        "#Software: Microsoft Internet Information Services 10.0",
        "#Date: 2026-03-02 00:00:00",
        "#Fields: time cs-uri-stem cs-uri-query c-ip sc-status time-taken cs(Cookie)",
    ] {
        layout.directive(l);
    }
    let r = parse_in(&layout, "09:15:30 /a.aspx id=7 203.0.113.99 500 20 s=1").unwrap();
    assert_eq!(iso(&r), "2026-03-02 09:15:30Z");
    assert_eq!(
        (r.get(F::Url), r.get(F::Duration)),
        ("/a.aspx?id=7", "0.02")
    );
    assert_eq!(extra(&r, "cs(Cookie)"), "s=1");
    assert!(parse_in(&layout, "09:15:30 /a.aspx id=7 203.0.113.99").is_none());
    // Another program's header replaces it.
    layout.directive("#Software: Example Proxy");
    assert!(parse_in(&layout, "09:15:30 /a.aspx id=7 203.0.113.99 500 20 s=1").is_none());
    layout.directive(
        "#Fields: date time c-ip cs-method cs-uri-scheme cs-host cs-uri-port cs-uri-path sc-status cs(User-Agent)",
    );
    let r = parse_in(
        &layout,
        "2026-03-02 09:15:30 192.0.2.10 GET http www.example.com 8080 /a 200 \"two words\"",
    )
    .unwrap();
    assert_eq!(r.product_name(), "Example Proxy");
    assert_eq!(r.get(F::Url), "http://www.example.com:8080/a");
    assert_eq!(r.get(F::UserAgent), "two words");
    // Not web logs: the Windows firewall has its own reader.
    layout.directive("#Fields: date time action protocol src-ip dst-ip");
    assert!(parse_in(&layout, "2026-03-02 10:15:30 a b c d").is_none());
    // Without a header: IIS's default columns.
    check(
        IIS_LINE,
        Product::Iis,
        &[
            (F::Outcome, "failure"),
            (F::User, r"CORP\bob"),
            (F::SrcIp, "203.0.113.99"),
            (F::DstPort, "443"),
            (
                F::UserAgent,
                "Mozilla/5.0 (compatible; bot; +http://b.example/)",
            ),
        ],
    );
}

#[test]
fn web_logs_are_sniffed() {
    for l in WEB_LINES {
        assert!(sniff(&format!("{l}\n{l}\n")), "{l}");
        assert!(sniff(l), "{l}");
    }
    let iis = "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-03-02 00:00:00\r\n#Fields: date time c-ip cs-uri-stem\r\n2026-03-02 09:15:30 192.0.2.1 /a\r\n";
    assert!(sniff(iis));
    // Exchange writes CSV under such a header: a table.
    assert!(!sniff(
        "#Software: Microsoft Exchange Server\r\n#Fields: date-time,client-ip,event-id\r\n2026-03-02T09:15:30.000Z,192.0.2.1,SEND\r\n2026-03-02T09:15:31.000Z,192.0.2.1,SEND\r\n"
    ));
    assert!(!sniff("Time,Request\n2026-03-02,GET / HTTP/1.1\n"));
}

/// Cut anywhere, or with odd bytes anywhere: no panic.
#[test]
fn web_lines_survive_anything() {
    for l in WEB_LINES {
        for (i, _) in l.char_indices() {
            let _ = parse(&l[..i]);
            let _ = parse(&l[i..]);
            for c in ["\"", "[", "é", "\\", " ", "{"] {
                let _ = parse(&format!("{}{c}{}", &l[..i], &l[i..]));
            }
        }
    }
    // No quadratic time on a long hostile line.
    let t = std::time::Instant::now();
    for s in [" [", ", client: ", "\"", "] \"", "\\", "[client "] {
        let s = s.repeat(200_000);
        let _ = parse(&format!("203.0.113.99 - - {s}"));
        let _ = parse(&format!("{NGINX_ERROR}{s}"));
        let _ = parse(&format!("{MODSEC}{s}"));
    }
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
}
