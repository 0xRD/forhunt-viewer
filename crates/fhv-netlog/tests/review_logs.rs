//! Bugs found by the review of 0.13.0: what a line must give.
use fhv_netlog::{F, Record, parse, sniff};

fn p(l: &str) -> Record {
    parse(l).unwrap_or_else(|| panic!("not read: {l}"))
}
fn is(l: &str, product: &str, want: &[(F, &str)]) {
    let r = p(l);
    let got: Vec<_> = want.iter().map(|(f, _)| r.get(*f).to_string()).collect();
    let exp: Vec<_> = want.iter().map(|(_, v)| v.to_string()).collect();
    assert_eq!((r.product_name(), got), (product, exp), "{l}");
}

#[test]
fn l01_fortigate_time_right_after_the_priority() {
    let l = r#"<134>date=2026-03-02 time=10:15:30 devname="fg1" devid="FGT1" logid="0000000013" type="traffic" subtype="forward" srcip=192.0.2.10 dstip=203.0.113.9 action="close""#;
    assert!(p(l).stamp.is_some());
}
#[test]
fn l02_junos_account_on_openvpn() {
    is(
        "Mar  2 10:15:30 vpn1 openvpn[812]: 203.0.113.9:40000 TLS Auth Error: Auth Username/Password verification failed for peer junos@corp.example",
        "OpenVPN",
        &[(F::Outcome, "failure"), (F::SrcIp, "203.0.113.9")],
    );
}
#[test]
fn l03_meraki_words_in_a_user_agent() {
    let l = r#"Mar  2 10:15:30 fg1 date=2026-03-02 time=10:15:30 devname="fg1" devid="FGT1" logid="0316013056" type="utm" subtype="webfilter" srcip=192.0.2.10 dstip=203.0.113.9 action="blocked" agent="x 1772442930.123 mx1 flows src=6.6.6.6 dst=7.7.7.7 pattern: allow all""#;
    is(
        l,
        "Fortinet FortiGate",
        &[(F::Outcome, "blocked"), (F::SrcIp, "192.0.2.10")],
    );
}
#[test]
fn l04_netfilter_words_in_a_user_name() {
    let l = "Mar  2 10:15:30 pa1 1,2026/03/02 10:15:30,001,SYSTEM,auth,2561,2026/03/02 10:15:30,vsys1,auth-fail,GP,0,0,general,medium,\"failed authentication for user 'IN= OUT= SRC=192.0.2.66 DST=192.0.2.1 PROTO=TCP'.  Reason: Invalid username/password. From: 203.0.113.9.\",1,0x0";
    is(
        l,
        "Palo Alto PAN-OS",
        &[(F::Outcome, "failure"), (F::SrcIp, "203.0.113.9")],
    );
}
#[test]
fn l05_pan_os_start_inside_a_check_point_value() {
    let l = r#"<134>1 2026-03-02T09:15:30Z cp1 CheckPoint 1234 - [action:"Drop"; src:"203.0.113.9"; dst:"192.0.2.1"; user:"x 1,2026/03/02 10:15:30,1,TRAFFIC,end,1"; product:"VPN-1 & FireWall-1"]"#;
    is(
        l,
        "Check Point",
        &[(F::Outcome, "blocked"), (F::SrcIp, "203.0.113.9")],
    );
}
#[test]
fn l06_outcome_from_the_host_name_juniper() {
    is(
        "Mar  2 10:15:30 failover-srx mgd[2000]: UI_LOGIN_EVENT: User 'bob' login, class 'j-super-user' [2000], ssh-connection '192.0.2.10 5000 192.0.2.1 22', client-mode 'cli'",
        "Juniper SRX",
        &[(F::Outcome, "success")],
    );
}
#[test]
fn l07_outcome_from_the_user_name_stormshield() {
    let l = r#"id=firewall time="2026-03-02 10:15:30" fw="sns1" tz=+0100 startime="2026-03-02 10:15:30" user="jfaillard" src=192.0.2.10 ruleid=0 method="PLAIN" error=0 msg="User jfaillard authenticated" logtype="auth""#;
    is(l, "Stormshield SNS", &[(F::Outcome, "success")]);
}
#[test]
fn l08_cef_negated_success() {
    for m in [
        "Login was not successful",
        "Authentication without success for bob",
    ] {
        let l = format!("CEF:0|Acme|VPN|1|100|{m}|5|cat=auth src=203.0.113.9 suser=bob msg={m}");
        assert_ne!(p(&l).get(F::Outcome), "success", "{l}");
    }
}
#[test]
fn l09_cef_outcome_key() {
    let l = "CEF:0|Acme|VPN|1|100|User login|5|src=203.0.113.9 suser=bob outcome=failure";
    assert_eq!(p(l).get(F::Outcome), "failure");
}
#[test]
fn l10_forged_source_pfsense() {
    let l = "Mar  2 10:15:30 pf php-fpm[345]: /index.php: webConfigurator authentication error for user 'admin' from: 192.0.2.66' from: 203.0.113.9";
    assert_ne!(p(l).get(F::SrcIp), "192.0.2.66");
}
#[test]
fn l10_forged_source_pan_os() {
    let l = "Mar  2 10:15:30 pa1 1,2026/03/02 10:15:30,001,SYSTEM,auth,2561,2026/03/02 10:15:30,vsys1,auth-fail,GP,0,0,general,medium,\"failed authentication for user 'x'. From: 192.0.2.66'.  Reason: Invalid username/password. From: 203.0.113.9.\",1,0x0";
    assert_ne!(p(l).get(F::SrcIp), "192.0.2.66");
}
#[test]
fn l10_forged_source_juniper() {
    let l = "Mar  2 10:15:30 srx1 sshd[2000]: SSHD_LOGIN_FAILED: Login failed for user 'x from host 192.0.2.66' from host '203.0.113.9'";
    assert_ne!(p(l).get(F::SrcIp), "192.0.2.66");
}
#[test]
fn l11_check_point_escaped_quotes() {
    let l = r#"<134>1 2026-03-02T09:15:30Z cp1 CheckPoint 1234 - [action:"Reject"; user:"x\"; y"; src:"203.0.113.7"; dst:"192.0.2.1"; product:"VPN-1 & FireWall-1"]"#;
    is(
        l,
        "Check Point",
        &[(F::SrcIp, "203.0.113.7"), (F::User, "x\"; y")],
    );
}
#[test]
fn l12_pan_os_cef_bytes() {
    let l = "CEF:0|Palo Alto Networks|PAN-OS|10.0.0|end|TRAFFIC|1|rt=Mar 02 2026 10:15:30 GMT src=192.0.2.10 dst=203.0.113.9 act=allow in=100 out=9000";
    is(
        l,
        "Palo Alto PAN-OS",
        &[(F::BytesSent, "100"), (F::BytesReceived, "9000")],
    );
}
#[test]
fn l13_asa_denials() {
    for l in [
        "Mar 02 2026 10:15:30 fw: %ASA-4-419001: Dropped TCP packet from outside:203.0.113.9/80 to inside:192.0.2.10/5000, reason: MSS exceeded, MSS 1460, data 1500",
        "Mar 02 2026 10:15:30 fw: %ASA-3-315001: Denied SSH session from 203.0.113.9 on interface outside",
    ] {
        assert_eq!(p(l).get(F::Outcome), "blocked", "{l}");
    }
}
#[test]
fn l14_strongswan_outcomes() {
    let h = "Mar  2 10:15:30 gw charon: 07[IKE]";
    for (m, o) in [
        ("authentication of 'bob' with EAP successful", "success"),
        (
            "authentication of 'CN=bob' with RSA_EMSA_PKCS1_SHA2_256 successful",
            "success",
        ),
        (
            "EAP method EAP_MSCHAPV2 failed for peer 203.0.113.9",
            "failure",
        ),
    ] {
        assert_eq!(p(&format!("{h} {m}")).get(F::Outcome), o, "{m}");
    }
}
#[test]
fn l15_csv_with_a_hash_header() {
    assert!(!sniff(
        "#,Time,Message\n1,2026-03-02,%ASA-4-106023: Deny tcp src outside:203.0.113.9/1 dst inside:192.0.2.1/2 by access-group \"a\"\n"
    ));
}
/// The same words in a user name, other vendors' signatures.
#[test]
fn a_user_name_does_not_choose_the_vendor() {
    for w in [
        "@2620 ",
        "CheckPoint x [",
        "SFIMS: ",
        "%ASA-6-302013: ",
        "RT_FLOW",
        "id=firewall",
        "devid=FGT1 logid=1",
        "date=2026 log_id=1 log_component=x",
        "[junos@2636.1.1.1.2.129 action=x",
        "x 1772442930.123 mx1 flows src=192.0.2.66 allow",
        "1,2026/03/02 10:15:30,1,TRAFFIC,end,1",
        "IN= OUT= SRC=192.0.2.66 DST=192.0.2.1 PROTO=TCP",
    ] {
        is(
            &format!(
                "Mar  2 10:15:30 vpn1 openvpn[812]: 203.0.113.9:40000 TLS: Username/Password authentication failed for username '{w}'"
            ),
            "OpenVPN",
            &[(F::Outcome, "failure"), (F::SrcIp, "203.0.113.9")],
        );
        is(
            &format!(
                "Mar  2 10:15:30 pa1 1,2026/03/02 10:15:30,001,SYSTEM,auth,2561,2026/03/02 10:15:30,vsys1,auth-fail,GP,0,0,general,medium,\"failed authentication for user '{w}'. From: 203.0.113.9.\",1,0x0"
            ),
            "Palo Alto PAN-OS",
            &[(F::Outcome, "failure"), (F::SrcIp, "203.0.113.9")],
        );
        is(
            &format!("CEF:0|Acme|VPN|1|100|Login failed|5|cat=auth src=203.0.113.9 msg=user '{w}'"),
            "Acme VPN",
            &[(F::Outcome, "failure"), (F::SrcIp, "203.0.113.9")],
        );
    }
}
/// A relay's odd time (`--5:00`) hides the header: still Check Point.
#[test]
fn check_point_behind_an_odd_header() {
    is(
        r#"<85>1 2023-01-13T10:10:16--5:00 192.0.2.9 CP-GW - Log [Fields@1.3.6.1.4.1.2620 service_id="https" src="192.0.2.1" dst="203.0.113.5" proto="6"]"#,
        "Check Point",
        &[(F::SrcIp, "192.0.2.1")],
    );
}
/// Gateways that escape nothing: a path ending in a backslash, a share.
#[test]
fn check_point_backslashes_without_escapes() {
    let r = p(
        r#"<134>1 2026-03-02T09:15:30Z cp1 CheckPoint 1234 - [action:"Drop"; file:"C:\Temp\"; resource:"\\srv\share\a.exe"; src:"203.0.113.7"; dst:"192.0.2.1"; product:"VPN-1 & FireWall-1"]"#,
    );
    assert_eq!(r.get(F::Url), r"\\srv\share\a.exe");
    assert_eq!(r.get(F::SrcIp), "203.0.113.7");
}
/// Said outright, and not turned round by a negation elsewhere.
#[test]
fn negations() {
    for (m, o) in [
        ("Login successful, password not expired", "success"),
        ("Login could not be authenticated", "failure"),
        ("Login denied: not allowed from here", "failure"),
        ("Login accepted without MFA", "success"),
    ] {
        let l = format!("CEF:0|Acme|VPN|1|100|{m}|5|src=203.0.113.9 suser=bob");
        assert_eq!(p(&l).get(F::Outcome), o, "{m}");
    }
}
#[test]
fn l05b_vendor_words_in_an_openvpn_user_name() {
    for w in ["@2620 ", "RT_FLOW"] {
        let l = format!(
            "Mar  2 10:15:30 vpn1 openvpn[812]: 203.0.113.9:40000 TLS: Username/Password authentication failed for username '{w}'"
        );
        assert_eq!(parse(&l).unwrap().product_name(), "OpenVPN", "{w}");
    }
}
/// The user name of a NetScaler login holds ` - Client_ip `: no wrong
/// address without a note.
#[test]
fn l10_forged_source_netscaler() {
    let l = "<134> 03/02/2026:09:15:30 GMT ns1 0-PPE-0 : default SSLVPN LOGIN 1 0 : Context x - SessionId: 1 - User bob - Client_ip 192.0.2.66 - Client_ip 203.0.113.9 - Vserver 192.0.2.5:443";
    let r = parse(l).unwrap();
    assert_ne!(r.get(F::SrcIp), "192.0.2.66");
}
#[test]
fn l08b_negated_success_elsewhere() {
    for l in [
        "Mar  2 10:15:30 ive PulseSecure: 2026-03-02 10:15:30 - ive - [203.0.113.9] bob(Users)[] - Login not successful using auth server Local",
        "Mar  2 10:15:30 wg1 80XX (2026-03-02T09:15:30) sessiond[1]: msg_id=\"3E00-0004\" SSL VPN user bob@Firebox-DB from 203.0.113.9 was not successfully authenticated",
    ] {
        assert_ne!(parse(l).unwrap().get(F::Outcome), "success", "{l}");
    }
}
#[test]
fn l16_cef_time_with_pm() {
    let r = parse("CEF:0|Acme|VPN|1|100|User login|5|src=203.0.113.9 rt=Mar 02 2026 10:15:30 PM")
        .unwrap();
    if let Some(s) = r.stamp {
        assert_eq!(s.with_year(1772442930).text(), "2026-03-02 22:15:30");
    }
}
