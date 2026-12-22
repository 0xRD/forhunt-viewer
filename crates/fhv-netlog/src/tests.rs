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
