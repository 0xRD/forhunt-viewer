//! The records are written for these tests: addresses and domains are
//! those reserved for documentation.

use crate::cloud::{C, Event, Source, event};
use crate::split::{Shape, Splitter};
use crate::table::{MAX, Names};
use crate::value::{Value, one_line, parse};
use crate::{sniff, when};

fn read(s: &str) -> Event {
    event(&parse(s).expect(s)).expect(s)
}

fn is(e: &Event, want: &[(C, &str)]) {
    for (c, w) in want {
        assert_eq!(e.get(*c), *w, "{c:?}");
    }
}

fn time(e: &Event) -> String {
    e.stamp.unwrap().text()
}

/// The records of `b`, read in pieces of `size` bytes.
fn split(b: &[u8], shape: &Shape, size: usize) -> (Vec<String>, bool) {
    let mut s = Splitter::new(shape.clone());
    let (mut buf, mut out) = (Vec::new(), Vec::new());
    let mut parts = b.chunks(size).peekable();
    loop {
        buf.extend_from_slice(parts.next().unwrap_or_default());
        let end = parts.peek().is_none();
        while let Some(r) = s.next(&buf, end) {
            out.push(String::from_utf8(buf[r].to_vec()).unwrap());
        }
        buf.drain(..s.used());
        if end {
            return (out, s.closed());
        }
    }
}

/// The same records however the file is cut into blocks.
fn records(b: &str) -> Vec<String> {
    let shape = sniff(b.as_bytes(), true).expect(b).shape;
    let (all, closed) = split(b.as_bytes(), &shape, b.len());
    assert!(closed, "{b}");
    for size in [1, 2, 3, 7, 64] {
        assert_eq!(split(b.as_bytes(), &shape, size).0, all, "{size}: {b}");
    }
    all
}

#[test]
fn values_keep_what_is_written() {
    let s =
        r#"{"b":1.50,"a":12345678901234567890123,"b":[true,null,"\u00e9\ud83d\ude00\n\/"],"c":{}}"#;
    let v = parse(s).unwrap();
    assert_eq!(
        v.json(),
        "{\"b\":1.50,\"a\":12345678901234567890123,\"b\":[true,null,\"é😀\\n/\"],\"c\":{}}"
    );
    // Half of a pair does not lose the rest.
    assert_eq!(parse(r#""x\ud83dy""#).unwrap().text(), "x\u{FFFD}y");
    for bad in [
        "",
        "{",
        "{\"a\"}",
        "[1,]",
        "{\"a\":1} x",
        "\"\\x\"",
        "nul",
        "\"\\u12",
    ] {
        assert_eq!(parse(bad), None, "{bad}");
    }
    let deep = "[".repeat(100_000);
    assert_eq!(parse(&deep), None);
    assert_eq!(
        one_line("{\n  \"a b\": \"x \\\" \\n y\",\r\n \"c\": 1 }"),
        "{\"a b\":\"x \\\" \\n y\",\"c\":1}"
    );
}

#[test]
fn records_of_every_layout() {
    let two = ["{\"a\":1}", "{\"a\":\"}{][,\\\"\"}"];
    let [x, y] = two;
    for file in [
        format!("{x}\n{y}\n"),
        format!("\u{feff}[{x},{y}]"),
        format!("[\n  {x},\n  {y}\n]\n"),
        format!("{{\"Records\":[{x},{y}]}}"),
        format!("{{\"n\":{{\"Records\":[{{}}]}},\"Records\" : [ {x} , {y} ], \"z\":[{{}}]}}"),
        format!("{{\"took\":3,\"hits\":{{\"total\":{{\"value\":2}},\"hits\":[{x},{y}]}}}}"),
        format!("{{\"@odata.context\":\"https://example.com\",\"value\":[{x},{y}]}}"),
        // Azure Monitor: one list per line.
        format!("{{\"records\":[{x}]}}\n{{\"records\":[{y}]}}\n"),
        format!("{x}{y}"),
    ] {
        let got = records(&file);
        let got: Vec<&str> = got
            .iter()
            .map(|r| r.trim_start_matches('\u{feff}'))
            .collect();
        assert_eq!(got, two, "{file}");
    }
    // Several lines each.
    let v = records("{\n \"a\": 1\n}\n{\n \"a\": 2\n}\n");
    assert_eq!(v, ["{\n \"a\": 1\n}", "{\n \"a\": 2\n}"]);
    // A list in an event is not the records of the file.
    let s = "{\"a\":1,\"data\":[{\"b\":2}]}\n{\"a\":2,\"data\":[{\"b\":3}]}\n";
    assert_eq!(records(s).len(), 2);
}

#[test]
fn what_is_not_json_records() {
    for s in [
        "",
        "plain text",
        "a,b\n1,2\n",
        "[1,2]",
        "{not json}",
        "[section]\nkey=value\n",
        "{\"a\":1} trailing",
        "AuditDataSet,b\n1,2\n",
        "AuditData,b\nnot json,2\n",
    ] {
        assert_eq!(sniff(s.as_bytes(), true), None, "{s}");
    }
    // One value is no log: a folder does not open it by itself.
    let k = sniff(b"{\"name\":\"x\",\"version\":1}", true).unwrap();
    assert!(!k.log && !k.cloud);
}

#[test]
fn a_damaged_file_says_so() {
    let (r, closed) = split(b"[{\"a\":1},{\"a\":", &Shape::List(vec![]), 5);
    assert_eq!((r.len(), closed), (2, false));
    // On lines, only the damaged one is lost.
    let (r, _) = split(b"{\"a\":1}\n{\"a\":\"\n{\"a\":3}", &Shape::Lines, 5);
    assert_eq!(r[2], "{\"a\":3}");
}

#[test]
fn times() {
    let t = |s: &str| when(s).map(|t| (t.text(), t.offset.is_some()));
    let at = |s: &str, zone| Some((s.to_string(), zone));
    assert_eq!(
        t("2026-03-02T10:15:30.123+0100"),
        at("2026-03-02 09:15:30.123", true)
    );
    assert_eq!(t("2026-03-02 10:15:30"), at("2026-03-02 10:15:30", false));
    assert_eq!(t("1772446530"), at("2026-03-02 10:15:30", true));
    assert_eq!(t("1772446530123"), at("2026-03-02 10:15:30.123", true));
    assert_eq!(t("/Date(1772446530000)/"), at("2026-03-02 10:15:30", true));
    // Not said, not guessed.
    for s in ["03/02/2026 10:15:30", "Mar  2 10:15:30", "42", "", "today"] {
        assert_eq!(t(s), None, "{s}");
    }
}

const RULE: &str = r#"{"CreationTime":"2026-03-02T10:15:30","Id":"i1","Operation":"New-InboxRule","OrganizationId":"o1","RecordType":1,"ResultStatus":"True","UserType":2,"Workload":"Exchange","ClientIP":"203.0.113.9:52378","ObjectId":"bob\\Invoices","UserId":"bob@example.com","OrganizationName":"example.onmicrosoft.com","Parameters":[{"Name":"Name","Value":"Invoices"},{"Name":"ForwardTo","Value":"x@example.net"}],"SessionId":"s1"}"#;

#[test]
fn microsoft_365() {
    let e = read(RULE);
    assert_eq!(
        (e.source, &*time(&e)),
        (Source::M365, "2026-03-02 10:15:30")
    );
    // Documented as UTC.
    assert_eq!(e.stamp.unwrap().offset, Some(0));
    is(
        &e,
        &[
            (C::Category, "admin"),
            (C::Outcome, "success"),
            (C::SrcIp, "203.0.113.9"),
            (C::SrcPort, "52378"),
            (C::User, "bob@example.com"),
            (C::Action, "New-InboxRule"),
            (C::Target, "bob\\Invoices"),
            (C::Message, "Name=Invoices; ForwardTo=x@example.net"),
            (C::Session, "s1"),
            (C::LogType, "Exchange / ExchangeAdmin"),
        ],
    );
    assert_eq!(
        e.fields,
        r#"{"Id":"i1","OrganizationId":"o1","ResultStatus":"True","UserType":2,"Parameters":{"Name":"Invoices","ForwardTo":"x@example.net"}}"#
    );
}

/// `ResultStatus` is "Success" on failed logons too.
#[test]
fn microsoft_365_logons() {
    let s = |op: &str, more: &str| {
        read(&format!(
            r#"{{"CreationTime":"2026-03-02T10:15:30","Operation":"{op}","RecordType":15,"ResultStatus":"Success","Workload":"AzureActiveDirectory","ActorIpAddress":"::ffff:203.0.113.9","UserId":"bob@example.com","ExtendedProperties":[{{"Name":"UserAgent","Value":"UA/1"}}],"DeviceProperties":[{{"Name":"OS","Value":"Windows 10"}},{{"Name":"SessionId","Value":"s2"}}],{more}}}"#
        ))
    };
    let e = s(
        "UserLoginFailed",
        r#""ErrorNumber":"50126","LogonError":"InvalidUserNameOrPassword""#,
    );
    is(
        &e,
        &[
            (C::Category, "auth"),
            (C::Outcome, "failure"),
            (C::ErrorCode, "50126"),
            (C::Message, "InvalidUserNameOrPassword"),
            (C::SrcIp, "203.0.113.9"),
            (C::UserAgent, "UA/1"),
            (C::Device, "Windows 10"),
            (C::Session, "s2"),
        ],
    );
    let e = s("UserLoggedIn", r#""ErrorNumber":"0""#);
    is(&e, &[(C::Outcome, "success"), (C::ErrorCode, "")]);
}

#[test]
fn microsoft_365_mail_and_changes() {
    let e = read(
        r#"{"CreationTime":"2026-03-02T10:15:30","Operation":"MailItemsAccessed","RecordType":50,"ResultStatus":"Succeeded","Workload":"Exchange","ClientIPAddress":"2001:db8::13","MailboxOwnerUPN":"eve@example.com","UserId":"bob@example.com","ClientInfoString":"Client=REST;","OperationProperties":[{"Name":"MailAccessType","Value":"Bind"}],"Folders":[{"Path":"\\Inbox","FolderItems":[{"InternetMessageId":"<1@example.com>"}]}],"OperationCount":2}"#,
    );
    is(
        &e,
        &[
            (C::Category, "mail"),
            (C::Target, "eve@example.com"),
            (
                C::Message,
                "MailAccessType=Bind; Folders=\\Inbox; OperationCount=2",
            ),
            (C::UserAgent, "Client=REST;"),
        ],
    );
    let e = read(
        r#"{"CreationTime":"2026-03-02T10:15:30","Operation":"Add member to role.","RecordType":8,"ResultStatus":"Failure","Workload":"AzureActiveDirectory","ObjectId":"eve@example.com","UserId":"bob@example.com","ModifiedProperties":[{"Name":"Role.DisplayName","NewValue":"Global Administrator","OldValue":""},{"Name":"Owner","NewValue":"[\"b\"]","OldValue":"[\"a\"]"},{"Name":"Gone","NewValue":"[]","OldValue":"x"}]}"#,
    );
    is(
        &e,
        &[
            (C::Outcome, "failure"),
            (
                C::Message,
                "Role.DisplayName=Global Administrator; Owner: a -> b; Gone: x -> (removed)",
            ),
        ],
    );
}

#[test]
fn records_inside_what_tools_put_around_them() {
    let text = Value::Str(RULE.into()).json();
    let row = format!(
        "{},2026-03-02,bob",
        format_args!("\"{}\"", RULE.replace('"', "\"\""))
    );
    let csv =
        format!("#TYPE Deserialized\n\"AuditData\",\"CreationDate\",\"UserIds\"\n{row}\n{row}\n");
    let k = sniff(csv.as_bytes(), true).unwrap();
    assert!(k.cloud);
    let (r, _) = split(csv.as_bytes(), &k.shape, 9);
    assert_eq!(r.len(), 2);
    assert_eq!(crate::audit(&k.shape, &r[0]), RULE);
    for s in [
        // Search-UnifiedAuditLog | ConvertTo-Json, Microsoft Graph.
        format!("{{\"RecordType\":\"ExchangeAdmin\",\"AuditData\":{text}}}"),
        format!("{{\"service\":\"Exchange\",\"auditData\":{RULE}}}"),
        // Splunk and Elasticsearch.
        format!("{{\"preview\":false,\"result\":{{\"_raw\":{text},\"host\":\"h\"}}}}"),
        format!("{{\"_index\":\"i\",\"_source\":{{\"message\":{text}}}}}"),
    ] {
        is(&read(&s), &[(C::Action, "New-InboxRule")]);
    }
}

#[test]
fn entra_id_sign_ins() {
    let graph = r#"{"id":"i1","createdDateTime":"2026-03-02T10:15:30Z","userPrincipalName":"bob@example.com","appDisplayName":"Office 365","ipAddress":"203.0.113.9","status":{"errorCode":50126,"failureReason":"Invalid username or password.","additionalDetails":"MFA required"},"deviceDetail":{"displayName":"PC1","operatingSystem":"Windows 11","browser":"Edge 120"},"location":{"city":"Lyon","countryOrRegion":"FR"},"resourceDisplayName":"Microsoft Graph","riskLevelDuringSignIn":"high","riskState":"none"}"#;
    let want = [
        (C::Category, "auth"),
        (C::Outcome, "failure"),
        (C::ErrorCode, "50126"),
        (C::SrcIp, "203.0.113.9"),
        (C::Location, "FR, Lyon"),
        (C::User, "bob@example.com"),
        (C::Application, "Office 365"),
        (C::Target, "Microsoft Graph"),
        (C::Message, "Invalid username or password.; MFA required"),
        (C::Risk, "high"),
        (C::Device, "PC1, Windows 11, Edge 120"),
    ];
    let e = read(graph);
    assert_eq!(e.source, Source::EntraSignIn);
    is(&e, &want);
    // Azure Monitor puts it in `properties`.
    let e = read(&format!(
        r#"{{"time":"2026-03-02T10:20:00Z","resourceId":"/tenants/t1/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","tenantId":"t1","resultType":"50126","callerIpAddress":"203.0.113.9","location":"FR","properties":{graph}}}"#
    ));
    // When it happened, not when it was written.
    assert_eq!(time(&e), "2026-03-02 10:15:30");
    is(&e, &want);
    is(&e, &[(C::Tenant, "t1"), (C::LogType, "SignInLogs")]);
    // Log Analytics has it flat, with other capitals.
    let e = read(
        r#"{"TimeGenerated":"2026-03-02T10:15:30Z","OperationName":"Sign-in activity","ResultType":"0","UserPrincipalName":"bob@example.com","IPAddress":"203.0.113.9","AppDisplayName":"Office 365","Type":"SigninLogs"}"#,
    );
    is(
        &e,
        &[
            (C::Outcome, "success"),
            (C::ErrorCode, ""),
            (C::User, "bob@example.com"),
            (C::SrcIp, "203.0.113.9"),
        ],
    );
}

#[test]
fn entra_id_audit() {
    let e = read(
        r#"{"activityDateTime":"2026-03-02T10:15:30Z","activityDisplayName":"Add member to role","category":"RoleManagement","result":"success","loggedByService":"Core Directory","initiatedBy":{"user":{"userPrincipalName":"bob@example.com","ipAddress":"203.0.113.9"}},"targetResources":[{"id":"u2","displayName":null,"userPrincipalName":"eve@example.com","modifiedProperties":[{"displayName":"Role.DisplayName","oldValue":null,"newValue":"\"Global Administrator\""}]}],"additionalDetails":[{"key":"User-Agent","value":"UA/1"}]}"#,
    );
    assert_eq!(e.source, Source::EntraAudit);
    is(
        &e,
        &[
            (C::Category, "admin"),
            (C::Outcome, "success"),
            (C::User, "bob@example.com"),
            (C::SrcIp, "203.0.113.9"),
            (C::Action, "Add member to role"),
            (C::Target, "eve@example.com"),
            (C::Message, "Role.DisplayName=Global Administrator"),
            (C::UserAgent, "UA/1"),
            (C::LogType, "RoleManagement"),
        ],
    );
}

fn trail(user: &str, rest: &str) -> Event {
    read(&format!(
        r#"{{"eventVersion":"1.08","userIdentity":{user},"eventTime":"2026-03-02T10:15:30Z","awsRegion":"eu-west-3","sourceIPAddress":"203.0.113.9","userAgent":"aws-cli/2","recipientAccountId":"111122223333",{rest}}}"#
    ))
}

#[test]
fn aws_cloudtrail() {
    let role = r#"{"type":"AssumedRole","arn":"arn:aws:sts::111122223333:assumed-role/Admin/bob","accessKeyId":"ASIAEXAMPLE"}"#;
    let e = trail(
        role,
        r#""eventSource":"s3.amazonaws.com","eventName":"GetObject","readOnly":true,"managementEvent":false,"eventCategory":"Data","eventType":"AwsApiCall","requestParameters":{"bucketName":"b1","key":"a/b.txt"},"resources":[{"ARN":"arn:aws:s3:::b1"}],"errorCode":"AccessDenied","errorMessage":"Access Denied""#,
    );
    assert_eq!(
        (e.source, &*time(&e)),
        (Source::CloudTrail, "2026-03-02 10:15:30")
    );
    is(
        &e,
        &[
            (C::Category, "data"),
            (C::Outcome, "failure"),
            (C::User, "Admin/bob"),
            (C::Session, "ASIAEXAMPLE"),
            (C::Target, "b1/a/b.txt"),
            (C::ErrorCode, "AccessDenied"),
            (C::Message, "Access Denied"),
            (C::Region, "eu-west-3"),
            (C::Tenant, "111122223333"),
        ],
    );
    let user = r#"{"type":"IAMUser","userName":"bob","arn":"arn:aws:iam::111122223333:user/bob"}"#;
    let login = |r: &str| {
        trail(
            user,
            &format!(
                r#""eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","responseElements":{{"ConsoleLogin":"{r}"}}"#
            ),
        )
    };
    is(
        &login("Failure"),
        &[(C::Outcome, "failure"), (C::Category, "auth")],
    );
    is(
        &login("Success"),
        &[(C::Outcome, "success"), (C::User, "bob")],
    );
    let e = trail(
        r#"{"type":"Root","arn":"arn:aws:iam::111122223333:root"}"#,
        r#""eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","readOnly":false,"requestParameters":{"userName":"eve"}"#,
    );
    is(
        &e,
        &[
            (C::Category, "admin"),
            (C::User, "root"),
            (C::Target, "eve"),
            (C::Message, "userName=eve"),
        ],
    );
}

/// `aws cloudtrail lookup-events` has the record as a text; the address of
/// a service is its name.
#[test]
fn aws_lookup_events_and_services() {
    let inner = r#"{"eventVersion":"1.08","userIdentity":{"type":"AWSService","invokedBy":"ec2.amazonaws.com"},"eventTime":"2026-03-02T10:15:30Z","eventSource":"sts.amazonaws.com","eventName":"AssumeRole","awsRegion":"eu-west-3","sourceIPAddress":"ec2.amazonaws.com"}"#;
    let file = format!(
        "{{\n \"Events\": [\n  {{\n   \"EventId\": \"e1\",\n   \"Resources\": [{{\"ResourceName\":\"r\"}}],\n   \"CloudTrailEvent\": {}\n  }}\n ]\n}}\n",
        Value::Str(inner.into()).json()
    );
    assert!(sniff(file.as_bytes(), true).unwrap().cloud);
    let r = records(&file);
    assert_eq!(r.len(), 1);
    let e = read(&r[0]);
    is(
        &e,
        &[
            (C::Category, "auth"),
            (C::User, "ec2.amazonaws.com"),
            (C::SrcIp, ""),
        ],
    );
    assert!(
        e.fields
            .contains(r#""sourceIPAddress":"ec2.amazonaws.com""#)
    );
    // One event alone: its own list `resources` is not the records.
    let one = r#"{"eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"x","resources":[{"ARN":"a"}]}"#;
    assert_eq!(records(one), [one]);
}

/// What a column shows is not repeated; anything else is in `Fields`.
#[test]
fn fields_have_what_no_column_shows() {
    let e = read(
        r#"{"CreationTime":"2026-03-02T10:15:30","Operation":"X","RecordType":6,"ClientIP":"203.0.113.9","clientip":"198.51.100.7","Operation":"Y"}"#,
    );
    is(&e, &[(C::SrcIp, "203.0.113.9"), (C::Action, "X")]);
    assert_eq!(e.fields, r#"{"clientip":"198.51.100.7","Operation":"Y"}"#);
    let e = read(
        r#"{"category":"SignInLogs","time":"2026-03-02T10:15:30Z","operationName":"Sign-in activity","resultType":"50126","location":"US","properties":{"status":{"errorCode":0},"location":{"city":"Paris","countryOrRegion":"FR"}}}"#,
    );
    is(&e, &[(C::Outcome, "success"), (C::Location, "FR, Paris")]);
    assert!(e.fields.contains(r#""resultType":"50126","location":"US""#));
}

#[test]
fn aws_failures_without_a_code() {
    let e = trail(
        "{}",
        r#""eventSource":"signin.amazonaws.com","eventName":"UserAuthentication","errorMessage":"Failed authentication""#,
    );
    is(&e, &[(C::Outcome, "failure"), (C::ErrorCode, "")]);
    let e = |r: &str| {
        trail(
            "{}",
            &format!(
                r#""eventSource":"sso.amazonaws.com","eventName":"CredentialVerification","eventType":"AwsServiceEvent","serviceEventDetails":{{"CredentialVerification":"{r}"}}"#
            ),
        )
    };
    is(&e("Failure"), &[(C::Outcome, "failure")]);
    is(&e("Success"), &[(C::Outcome, "success")]);
}

/// Keys that are data: not every one is counted, and that is said.
#[test]
fn names_without_end() {
    let mut n = Names::default();
    for i in 0..3 {
        let one: Vec<String> = (0..40_000)
            .map(|k| format!("\"{i}-{k}\":{{\"time\":\"2026-03-02T10:15:30Z\"}}"))
            .collect();
        n.add(&parse(&format!("{{{}}}", one.join(","))).unwrap());
    }
    let c = n.columns();
    assert!(c.full && c.more == 100_000 - MAX);
}

#[test]
fn any_json_as_a_table() {
    let rows = [
        r#"{"timestamp":"2026-03-02T10:15:30.5+0100","src_ip":"192.0.2.1","flow":{"start":"2026-03-02T09:00:00Z","n":2},"tags":["a","b"],"l":[{"x":1}],"e":null}"#,
        r#"{"timestamp":"2026-03-02T10:15:31+0100","src_ip":"192.0.2.2","src_ip":"192.0.2.3","new":true}"#,
        r#"{"flow":{"start":"2026-03-02T09:00:00Z"}}"#,
    ];
    let v: Vec<Value> = rows.iter().map(|r| parse(r).unwrap()).collect();
    // Learned in two parts: the same as in one.
    let (mut a, mut b) = (Names::default(), Names::default());
    a.add(&v[0]);
    b.add(&v[1]);
    b.add(&v[2]);
    a.merge(b);
    let c = a.columns();
    assert_eq!(
        c.names,
        [
            "timestamp",
            "src_ip",
            "flow.start",
            "flow.n",
            "tags",
            "l",
            "new"
        ]
    );
    assert_eq!(c.time(), Some("timestamp"));
    let r = c.row(&v[0]);
    assert_eq!(r.stamp.unwrap().text(), "2026-03-02 09:15:30.5");
    assert_eq!(
        r.cells[1..],
        [
            "192.0.2.1",
            "2026-03-02T09:00:00Z",
            "2",
            "a, b",
            r#"[{"x":1}]"#,
            ""
        ]
    );
    // A name given twice loses nothing; another time is better than none.
    assert_eq!(c.row(&v[1]).fields, r#"{"src_ip":"192.0.2.3"}"#);
    assert_eq!(c.row(&v[2]).stamp.unwrap().text(), "2026-03-02 09:00:00");
}

#[test]
fn elasticsearch_and_splunk_names() {
    let names = |s: &str| {
        let mut n = Names::default();
        n.add(&parse(s).unwrap());
        n.columns().names
    };
    assert_eq!(
        names(r#"{"_index":"i","_id":"1","_source":{"a":{"b":1}}}"#),
        ["a.b", "_index", "_id"]
    );
    assert_eq!(
        names(r#"{"preview":false,"result":{"a":1}}"#),
        ["a", "preview"]
    );
    assert_eq!(names(r#"{"result":{"a":1}}"#), ["result.a"]);
}

#[test]
fn more_fields_than_columns() {
    let mut n = Names::default();
    let one: Vec<String> = (0..MAX + 5).map(|i| format!("\"k{i}\":{i}")).collect();
    let all = format!("{{{}}}", one.join(","));
    n.add(&parse(&all).unwrap());
    n.add(&parse("{\"k254\":1}").unwrap());
    let c = n.columns();
    assert_eq!((c.names.len(), c.more), (MAX, 5));
    // The common one has a column; the rare ones are kept.
    assert!(c.names.contains(&"k254".to_string()));
    assert!(
        c.row(&parse(&all).unwrap())
            .fields
            .contains("\"k253\":\"253\"")
    );
}

/// Evidence may be damaged anywhere: bytes changed, cut or doubled never
/// make the reader panic.
#[test]
fn damaged_files_do_not_panic() {
    let files = [
        format!("{{\"Records\":[{RULE},{RULE}]}}"),
        format!("{RULE}\n{RULE}\n"),
        format!("{{\"hits\":{{\"hits\":[{{\"_source\":{RULE}}}]}}}}"),
        format!("AuditData;x\n\"{}\";1\n", RULE.replace('"', "\"\"")),
    ];
    let mut seed = 7u64;
    let mut random = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    for round in 0..4000 {
        let mut b = files[round % files.len()].clone().into_bytes();
        for _ in 0..1 + random(4) {
            let i = random(b.len());
            match random(3) {
                0 => b[i] = b"{}[]\",:\\\n\xFFu0"[random(12)],
                1 => b.truncate(i + 1),
                _ => b.insert(i, b"{}[]\",:\\\n\xFFu0"[random(12)]),
            }
        }
        let Some(k) = sniff(&b, round % 2 == 0) else {
            continue;
        };
        let mut s = Splitter::new(k.shape.clone());
        while let Some(r) = s.next(&b, true) {
            let text = String::from_utf8_lossy(&b[r]).into_owned();
            let text = crate::audit(&k.shape, &text);
            if let Some(v) = parse(crate::record(&text)) {
                event(&v);
                let mut n = Names::default();
                n.add(&v);
                n.columns().row(&v);
            }
        }
    }
}
