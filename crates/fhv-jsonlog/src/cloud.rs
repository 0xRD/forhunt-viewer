//! Microsoft 365, Entra ID and AWS CloudTrail records, as events with the
//! same columns.

use std::borrow::Cow;
use std::net::IpAddr;

use fhv_netlog::time::Stamp;

use crate::value::{Members, Value, parse};

macro_rules! columns {
    ($($(#[$m:meta])* $v:ident,)*) => {
        /// The common columns, in display order. The names are those of the
        /// firewall logs where both have the data.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum C { $($(#[$m])* $v,)* }
        impl C {
            pub const ALL: &[C] = &[$(C::$v,)*];
            pub const NAMES: &[&str] = &[$(stringify!($v),)*];
        }
    };
}

columns! {
    /// auth, admin, read, mail, file, data, threat or dlp.
    Category,
    /// success or failure, when the record says so.
    Outcome,
    User,
    /// The operation, in the service's words.
    Action,
    /// What it was done to.
    Target,
    SrcIp,
    /// Country, city.
    Location,
    Message,
    Application,
    ErrorCode,
    /// Entra ID's risk level and state.
    Risk,
    UserAgent,
    Device,
    /// Session, or AWS access key: what one intruder's actions share.
    Session,
    SrcPort,
    /// Tenant or AWS account.
    Tenant,
    Region,
    /// The service, and its kind of record.
    LogType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    M365,
    EntraSignIn,
    EntraAudit,
    /// Provisioning, risky users, Graph activity.
    EntraOther,
    CloudTrail,
}

impl Source {
    /// As shown in the `Product` column.
    pub fn name(self) -> &'static str {
        match self {
            Source::M365 => "Microsoft 365",
            Source::EntraSignIn => "Entra ID sign-in",
            Source::EntraAudit => "Entra ID audit",
            Source::EntraOther => "Entra ID",
            Source::CloudTrail => "AWS CloudTrail",
        }
    }
}

pub struct Event {
    pub source: Source,
    pub stamp: Option<Stamp>,
    values: Vec<String>,
    /// What has no column, as a JSON object.
    pub fields: String,
}

impl Event {
    pub fn get(&self, c: C) -> &str {
        &self.values[c as usize]
    }
}

/// The record inside what an export or a shipper put around it.
pub fn inner<'a>(v: &Value<'a>) -> Option<Value<'a>> {
    let mut v = v.clone();
    // Not endless: each step goes inside.
    for _ in 0..4 {
        if source(&v).is_some() {
            return Some(v);
        }
        let next = [
            "AuditData",
            "CloudTrailEvent",
            "_source",
            "result",
            "_raw",
            "message",
            "event.original",
            "event",
            "detail",
        ]
        .iter()
        .find_map(|k| match v.at(k)? {
            o @ Value::Obj(_) => Some(o.clone()),
            Value::Str(s) if s.trim_start().starts_with('{') => own(parse(s)?),
            _ => None,
        })?;
        v = next;
    }
    source(&v).is_some().then_some(v)
}

/// A value that borrows nothing from a text about to go.
fn own(v: Value) -> Option<Value<'static>> {
    let owned = |s: Cow<str>| Cow::<'static, str>::Owned(s.into_owned());
    Some(match v {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(b),
        Value::Num(n) => Value::Num(owned(n)),
        Value::Str(s) => Value::Str(owned(s)),
        Value::Arr(a) => Value::Arr(a.into_iter().filter_map(own).collect()),
        Value::Obj(m) => Value::Obj(
            m.into_iter()
                .filter_map(|(k, v)| Some((owned(k), own(v)?)))
                .collect(),
        ),
    })
}

/// Which log a record is from, by the members only it has.
pub fn source(v: &Value) -> Option<Source> {
    if !matches!(v, Value::Obj(_)) {
        return None;
    }
    if v.has("eventSource") && v.has("eventName") && (v.has("awsRegion") || v.has("eventVersion")) {
        return Some(Source::CloudTrail);
    }
    if v.has("Operation") && v.has("RecordType") && (v.has("CreationTime") || v.has("Workload")) {
        return Some(Source::M365);
    }
    // Azure Monitor (Event Hub, storage) and Log Analytics tables.
    let kind = ["category", "Type"].iter().find_map(|k| {
        let t = v.get(k)?.text();
        if ends(t, "SignInLogs") {
            Some(Source::EntraSignIn)
        } else if t.eq_ignore_ascii_case("AuditLogs") {
            Some(Source::EntraAudit)
        } else {
            None
        }
    });
    if kind.is_some() && (v.has("operationName") || v.has("properties") || v.has("TimeGenerated")) {
        return kind;
    }
    if v.get("resourceId")
        .is_some_and(|r| ends(r.text(), "/providers/microsoft.aadiam"))
    {
        return Some(Source::EntraOther);
    }
    // Microsoft Graph and the portal's downloads.
    if v.has("createdDateTime") && v.has("status") && (v.has("appId") || v.has("appDisplayName")) {
        return Some(Source::EntraSignIn);
    }
    if v.has("activityDisplayName") && v.has("activityDateTime") {
        return Some(Source::EntraAudit);
    }
    None
}

fn ends(s: &str, end: &str) -> bool {
    s.len()
        .checked_sub(end.len())
        .and_then(|n| s.get(n..))
        .is_some_and(|t| t.eq_ignore_ascii_case(end))
}

pub fn event(v: &Value) -> Option<Event> {
    let v = inner(v)?;
    let source = source(&v)?;
    let mut b = Build {
        v: &v,
        e: Event {
            source,
            stamp: None,
            values: vec![String::new(); C::ALL.len()],
            fields: String::new(),
        },
        used: Vec::new(),
    };
    match source {
        Source::M365 => m365(&mut b),
        Source::CloudTrail => cloudtrail(&mut b),
        _ => entra(&mut b),
    }
    b.rest();
    Some(b.e)
}

struct Build<'a, 'v> {
    v: &'a Value<'v>,
    e: Event,
    /// The members at the top whose whole value has a column, by their
    /// place: the same name can come twice.
    used: Vec<usize>,
}

/// Not a value: what services write for "none".
fn blank(s: &str) -> bool {
    let s = s.trim();
    s.is_empty()
        || s == "-"
        || ["null", "Not Available", "N/A", "<null>"]
            .iter()
            .any(|n| s.eq_ignore_ascii_case(n))
}

impl<'a, 'v> Build<'a, 'v> {
    /// Fills a column that is still empty.
    fn set(&mut self, c: C, s: &str) {
        let at = &mut self.e.values[c as usize];
        if at.is_empty() && !blank(s) {
            at.push_str(s.trim());
        }
    }

    /// The member read under this name has a column. One inside another
    /// stays in `Fields` with the rest of it.
    fn shown(&mut self, name: &str) {
        if let Value::Obj(m) = self.v
            && !name.contains('.')
        {
            self.used
                .extend(m.iter().position(|(k, _)| k.eq_ignore_ascii_case(name)));
        }
    }

    /// The first of these members with a value; one at the top is not
    /// repeated in `Fields`.
    fn from(&mut self, c: C, names: &[&'static str]) {
        for n in names {
            if !self.e.get(c).is_empty() {
                return;
            }
            let v = self.v;
            if let Some(x) = v.at(n) {
                self.set(c, &x.cell());
                if !self.e.get(c).is_empty() {
                    self.shown(n);
                }
            }
        }
    }

    /// An address, with or without port. A name (`ec2.amazonaws.com`) is
    /// not one and stays in `Fields`.
    fn ip(&mut self, names: &[&'static str]) {
        for n in names {
            let v = self.v;
            let Some(x) = v.at(n) else { continue };
            if !self.e.get(C::SrcIp).is_empty() {
                // The same address again.
                if let Some((ip, port)) = address(x.text())
                    && ip.to_string() == self.e.get(C::SrcIp)
                    && port.is_empty()
                {
                    self.shown(n);
                }
                continue;
            }
            if let Some((ip, port)) = address(x.text()) {
                self.set(C::SrcIp, &ip.to_string());
                self.set(C::SrcPort, port);
                self.shown(n);
            }
        }
    }

    /// `utc`: the service documents its times as UTC even where they do
    /// not say so.
    fn time(&mut self, names: &[&'static str], utc: bool) {
        for n in names {
            let v = self.v;
            if let Some(x) = v.at(n)
                && let Some(mut t) = crate::when(x.text())
            {
                if utc && t.offset.is_none() {
                    t.offset = Some(0);
                }
                self.e.stamp = Some(t);
                self.shown(n);
                return;
            }
        }
    }

    fn text(&self, name: &str) -> &'a str {
        self.v.at(name).map_or("", Value::text)
    }

    /// What has no column yet.
    fn rest(&mut self) {
        let Value::Obj(m) = self.v else { return };
        let kept: Members = m
            .iter()
            .enumerate()
            .filter(|(i, (_, v))| !v.is_empty() && !self.used.contains(i))
            .map(|(_, (k, v))| (k.clone(), named(v)))
            .collect();
        if !kept.is_empty() {
            self.e.fields = Value::Obj(kept).json();
        }
    }
}

/// Address and port of `1.2.3.4`, `1.2.3.4:80`, `::1`, `[::1]:80`; an IPv4
/// address written as IPv6 (`::ffff:1.2.3.4`) becomes the one it is.
fn address(s: &str) -> Option<(IpAddr, &str)> {
    let s = s.trim();
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let (ip, port) = if let Ok(ip) = s.parse::<IpAddr>() {
        (ip, "")
    } else if let Some((a, p)) = s.strip_prefix('[').and_then(|t| t.split_once(']')) {
        (a.parse().ok()?, p.strip_prefix(':').unwrap_or(""))
    } else {
        let (a, p) = s.rsplit_once(':').filter(|(_, p)| digits(p))?;
        (a.parse().ok()?, p)
    };
    Some((ip.to_canonical(), port))
}

/// `[{"Name":"ForwardTo","Value":"x"}]` as `{"ForwardTo":"x"}`: how
/// Microsoft writes parameters. Left alone if a name comes twice or an
/// element has more to it.
fn named<'v>(v: &Value<'v>) -> Value<'v> {
    let as_is = || v.clone();
    if v.items().is_empty() {
        return as_is();
    }
    let mut out: Members = Vec::new();
    for x in v.items() {
        let Some((k, val)) = pair(x) else {
            return as_is();
        };
        if out.iter().any(|(o, _)| o == k) {
            return as_is();
        }
        out.push((k.to_string().into(), val.clone()));
    }
    Value::Obj(out)
}

/// Name and value of `{"Name":..,"Value":..}` or `{"key":..,"value":..}`.
fn pair<'x, 'v>(x: &'x Value<'v>) -> Option<(&'x str, &'x Value<'v>)> {
    let Value::Obj(m) = x else { return None };
    let k = x.get("Name").or_else(|| x.get("key"))?;
    let v = x.get("Value")?;
    (m.len() == 2 && !k.text().is_empty()).then(|| (k.text(), v))
}

/// The value named so in a list of pairs.
fn of<'x>(list: Option<&'x Value>, name: &str) -> &'x str {
    list.map_or(&[][..], Value::items)
        .iter()
        .filter_map(pair)
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map_or("", |(_, v)| v.text())
}

/// `Name=Invoices; ForwardTo=x@y`, the pairs with a value.
fn pairs(list: Option<&Value>) -> String {
    let v = list.map_or(&[][..], Value::items).iter();
    v.filter_map(pair)
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", v.cell()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `Role.DisplayName: "" -> Global Administrator`.
fn changes(list: Option<&Value>) -> String {
    let v = list.map_or(&[][..], Value::items).iter();
    v.filter_map(|p| {
        let name = p.get("Name").or_else(|| p.get("displayName"))?.text();
        let side = |n: &str| {
            p.get(n)
                .map(|v| plain(&v.cell()).into_owned())
                .unwrap_or_default()
        };
        let (old, new) = (side("OldValue"), side("NewValue"));
        match (old.is_empty(), new.is_empty()) {
            (true, true) => None,
            (true, false) => Some(format!("{name}={new}")),
            (false, true) => Some(format!("{name}: {old} -> (removed)")),
            _ => Some(format!("{name}: {old} -> {new}")),
        }
    })
    .collect::<Vec<_>>()
    .join("; ")
}

/// Entra ID writes the values of a change as JSON in a text:
/// `"\"Global Administrator\""`, `["a"]`.
fn plain(s: &str) -> Cow<'_, str> {
    if s.starts_with(['"', '[']) {
        match parse(s) {
            Some(v) if v.is_empty() => return "".into(),
            Some(v @ (Value::Str(_) | Value::Arr(_))) => return v.cell().into_owned().into(),
            _ => {}
        }
    }
    s.into()
}

fn m365(b: &mut Build) {
    // "UTC" in Microsoft's schema of the common properties.
    b.time(&["CreationTime", "CreationDate"], true);
    let v = b.v;
    let (op, load) = (b.text("Operation"), b.text("Workload"));
    let kind = b.text("RecordType");
    b.set(C::Category, m365_category(kind, load, op));
    let ext = v.get("ExtendedProperties");
    let device = v.get("DeviceProperties");
    let said = b.text("ResultStatus");
    let failed = b.text("LogonError");
    let result = if op.eq_ignore_ascii_case("UserLoginFailed") || !blank(failed) {
        // `ResultStatus` is that of the request, not of the logon.
        "failure"
    } else if op.eq_ignore_ascii_case("UserLoggedIn") {
        "success"
    } else {
        match &*said.to_ascii_lowercase() {
            "success" | "succeeded" | "true" => "success",
            "failure" | "failed" | "false" => "failure",
            _ => "",
        }
    };
    b.set(C::Outcome, result);
    b.ip(&["ClientIP", "ClientIPAddress", "ActorIpAddress"]);
    b.from(C::User, &["UserId", "UserKey"]);
    b.from(C::Action, &["Operation"]);
    // On a mailbox: whose it is.
    b.from(C::Target, &["ObjectId", "MailboxOwnerUPN"]);
    b.from(
        C::Application,
        &[
            "ApplicationDisplayName",
            "AppDisplayName",
            "ClientAppName",
            "ApplicationId",
            "ClientAppId",
            "AppId",
        ],
    );
    b.from(C::Message, &["LogonError"]);
    if matches!(kind, "1" | "18") || v.has("Parameters") {
        b.set(C::Message, &pairs(v.get("Parameters")));
    }
    b.set(C::Message, &changes(v.get("ModifiedProperties")));
    b.set(C::Message, &mail(v));
    b.from(
        C::Message,
        &["Name", "AlertName", "Subject", "SourceFileName"],
    );
    b.from(C::ErrorCode, &["ErrorNumber"]);
    if b.e.get(C::ErrorCode) == "0" {
        b.e.values[C::ErrorCode as usize].clear();
    }
    b.from(C::UserAgent, &["UserAgent"]);
    b.set(C::UserAgent, of(ext, "UserAgent"));
    b.from(C::UserAgent, &["ClientInfoString"]);
    let what = [
        of(device, "DisplayName"),
        of(device, "OS"),
        of(device, "BrowserType"),
    ];
    let what: Vec<&str> = what.into_iter().filter(|s| !blank(s)).collect();
    b.set(C::Device, &what.join(", "));
    b.from(C::Session, &["SessionId", "AppAccessContext.AADSessionId"]);
    b.set(C::Session, of(device, "SessionId"));
    b.from(C::Tenant, &["OrganizationName", "OrganizationId"]);
    let kind = record_type(kind).unwrap_or(kind);
    b.set(C::LogType, &join(&[load, kind], " / "));
    b.shown("Workload");
    b.shown("RecordType");
}

fn join(parts: &[&str], sep: &str) -> String {
    let v: Vec<&str> = parts.iter().copied().filter(|s| !blank(s)).collect();
    v.join(sep)
}

/// Subjects of the messages of a mailbox event, and how it read them.
fn mail(v: &Value) -> String {
    let mut out: Vec<String> = Vec::new();
    let subject = |i: &Value| i.get("Subject").map(|s| s.text().to_string());
    let many = v.get("AffectedItems").map_or(&[][..], Value::items);
    let one = v.get("Item").and_then(subject);
    let subjects: Vec<String> = one
        .into_iter()
        .chain(many.iter().filter_map(subject))
        .filter(|s| !blank(s))
        .collect();
    if !subjects.is_empty() {
        out.push(format!("Subject={}", subjects.join(" | ")));
    }
    out.extend(Some(pairs(v.get("OperationProperties"))).filter(|p| !p.is_empty()));
    let folders = v.get("Folders").map_or(&[][..], Value::items);
    let paths: Vec<&str> = folders
        .iter()
        .filter_map(|f| f.get("Path").map(Value::text))
        .filter(|p| !blank(p))
        .collect();
    if !paths.is_empty() {
        out.push(format!("Folders={}", paths.join(", ")));
    }
    if let Some(n) = v.get("OperationCount") {
        out.push(format!("OperationCount={}", n.text()));
    }
    out.join("; ")
}

fn m365_category(kind: &str, load: &str, op: &str) -> &'static str {
    match kind {
        "9" | "15" => return "auth",
        "1" | "8" | "10" | "18" | "57" | "87" | "106" => return "admin",
        "2" | "3" | "19" | "50" | "101" => return "mail",
        "4" | "6" | "7" | "14" | "36" | "37" | "54" | "55" | "56" => return "file",
        "11" | "13" | "33" | "63" | "99" | "100" | "107" => return "dlp",
        "28" | "34" | "40" | "41" | "47" | "61" | "62" | "64" | "65" | "78" | "90" | "98"
        | "113" => return "threat",
        _ => {}
    }
    // Newer exports write the name of the type.
    if op.eq_ignore_ascii_case("UserLoggedIn") || op.eq_ignore_ascii_case("UserLoginFailed") {
        return "auth";
    }
    match load {
        "SharePoint" | "OneDrive" => "file",
        "AzureActiveDirectory" => "admin",
        _ => match kind {
            "ExchangeAdmin" => "admin",
            "ExchangeItem" | "ExchangeItemGroup" | "ExchangeItemAggregated" => "mail",
            _ => "",
        },
    }
}

/// Microsoft's names of the types of record (AuditLogRecordType).
fn record_type(n: &str) -> Option<&'static str> {
    Some(match n {
        "1" => "ExchangeAdmin",
        "2" => "ExchangeItem",
        "3" => "ExchangeItemGroup",
        "4" => "SharePoint",
        "6" => "SharePointFileOperation",
        "7" => "OneDrive",
        "8" => "AzureActiveDirectory",
        "9" => "AzureActiveDirectoryAccountLogon",
        "10" => "DataCenterSecurityCmdlet",
        "11" => "ComplianceDLPSharePoint",
        "13" => "ComplianceDLPExchange",
        "14" => "SharePointSharingOperation",
        "15" => "AzureActiveDirectoryStsLogon",
        "18" => "SecurityComplianceCenterEOPCmdlet",
        "19" => "ExchangeAggregatedOperation",
        "20" => "PowerBIAudit",
        "21" => "CRM",
        "24" => "Discovery",
        "25" => "MicrosoftTeams",
        "28" => "ThreatIntelligence",
        "29" => "MailSubmission",
        "30" => "MicrosoftFlow",
        "31" => "AeD",
        "32" => "MicrosoftStream",
        "33" => "ComplianceDLPSharePointClassification",
        "34" => "ThreatFinder",
        "36" => "SharePointListOperation",
        "37" => "SharePointCommentOperation",
        "38" => "DataGovernance",
        "40" => "SecurityComplianceAlerts",
        "41" => "ThreatIntelligenceUrl",
        "42" => "SecurityComplianceInsights",
        "43" => "MIPLabel",
        "45" => "PowerAppsApp",
        "46" => "PowerAppsPlan",
        "47" => "ThreatIntelligenceAtpContent",
        "48" => "LabelContentExplorer",
        "50" => "ExchangeItemAggregated",
        "51" => "HygieneEvent",
        "52" => "DataInsightsRestApiAudit",
        "54" => "SharePointListItemOperation",
        "55" => "SharePointContentTypeOperation",
        "56" => "SharePointFieldOperation",
        "57" => "MicrosoftTeamsAdmin",
        "59" => "MicrosoftTeamsDevice",
        "61" => "InformationWorkerProtection",
        "62" => "Campaign",
        "63" => "DLPEndpoint",
        "64" => "AirInvestigation",
        "65" => "Quarantine",
        "66" => "MicrosoftForms",
        "67" => "ApplicationAudit",
        "73" => "MicrosoftTeamsShifts",
        "78" => "WDATPAlerts",
        "82" => "SensitivityLabelPolicyMatch",
        "83" => "SensitivityLabelAction",
        "84" => "SensitivityLabeledFileAction",
        "87" => "SecurityComplianceRBAC",
        "98" => "MCASAlerts",
        "101" => "ExchangeSearch",
        "102" => "SharePointSearch",
        "106" => "SecurityComplianceUserChange",
        "113" => "MS365DCustomDetection",
        _ => return None,
    })
}

/// The record of Azure Monitor has the one of Microsoft Graph in
/// `properties`; Log Analytics has all of it at the top.
fn entra(b: &mut Build) {
    let v = b.v;
    let sign_in = b.e.source == Source::EntraSignIn;
    b.time(
        &[
            "properties.createdDateTime",
            "createdDateTime",
            "properties.activityDateTime",
            "activityDateTime",
            "properties.detectedDateTime",
            "properties.riskLastUpdatedDateTime",
            "riskLastUpdatedDateTime",
            "time",
            "TimeGenerated",
        ],
        true,
    );
    b.ip(&[
        "properties.ipAddress",
        "ipAddress",
        "properties.initiatedBy.user.ipAddress",
        "initiatedBy.user.ipAddress",
        "callerIpAddress",
    ]);
    if sign_in {
        b.set(C::Category, "auth");
        let code = [
            "properties.status.errorCode",
            "status.errorCode",
            "resultType",
        ]
        .iter()
        .map(|n| b.text(n))
        .find(|t| !blank(t))
        .unwrap_or("");
        match code {
            "" => {}
            "0" => b.set(C::Outcome, "success"),
            code => {
                b.set(C::Outcome, "failure");
                b.set(C::ErrorCode, code);
            }
        }
        if b.text("resultType") == code {
            b.shown("resultType");
        }
        b.set(C::Action, "Sign-in");
        if matches!(b.text("operationName"), "Sign-in activity" | "") {
            b.shown("operationName");
        }
    } else {
        let audit = b.e.source == Source::EntraAudit;
        b.set(C::Category, if audit { "admin" } else { "" });
        b.from(
            C::Action,
            &[
                "properties.activityDisplayName",
                "activityDisplayName",
                "operationName",
            ],
        );
        let result = ["properties.result", "result", "resultType"]
            .iter()
            .map(|n| b.text(n))
            .find(|t| !blank(t))
            .unwrap_or("");
        match &*result.to_ascii_lowercase() {
            "success" | "0" => b.set(C::Outcome, "success"),
            "failure" => b.set(C::Outcome, "failure"),
            _ => {}
        }
    }
    b.from(
        C::User,
        &[
            "properties.userPrincipalName",
            "userPrincipalName",
            "properties.initiatedBy.user.userPrincipalName",
            "initiatedBy.user.userPrincipalName",
            "properties.initiatedBy.app.displayName",
            "initiatedBy.app.displayName",
            "properties.servicePrincipalName",
            "servicePrincipalName",
            "identity",
            "properties.userDisplayName",
            "userDisplayName",
            "properties.userId",
            "userId",
            "properties.servicePrincipalId",
            "servicePrincipalId",
        ],
    );
    let targets = v
        .at("properties.targetResources")
        .or_else(|| v.get("targetResources"))
        .map_or(&[][..], Value::items);
    let names: Vec<&str> = targets
        .iter()
        .filter_map(|t| {
            ["userPrincipalName", "displayName", "id"]
                .iter()
                .filter_map(|n| t.get(n))
                .map(Value::text)
                .find(|s| !blank(s))
        })
        .collect();
    b.set(C::Target, &names.join(", "));
    b.from(
        C::Target,
        &["properties.resourceDisplayName", "resourceDisplayName"],
    );
    b.from(
        C::Application,
        &[
            "properties.appDisplayName",
            "appDisplayName",
            "properties.appId",
            "appId",
            "properties.loggedByService",
            "loggedByService",
        ],
    );
    let why = |n: &str| Some(b.text(n)).filter(|t| !blank(t) && *t != "Other.");
    let reason = [
        "properties.status.failureReason",
        "status.failureReason",
        "resultDescription",
        "properties.resultReason",
        "resultReason",
    ]
    .iter()
    .find_map(|n| why(n))
    .unwrap_or("");
    let more = [
        "properties.status.additionalDetails",
        "status.additionalDetails",
    ]
    .iter()
    .find_map(|n| why(n))
    .unwrap_or("");
    let changed: Vec<String> = targets
        .iter()
        .map(|t| changes(t.get("modifiedProperties")))
        .filter(|c| !c.is_empty())
        .collect();
    let message = join(&[reason, more, &changed.join("; ")], "; ");
    b.set(C::Message, &message);
    let place = |names: [&str; 2]| {
        let t = names.iter().map(|n| b.text(n)).find(|t| !blank(t));
        t.unwrap_or("")
    };
    let country = place([
        "properties.location.countryOrRegion",
        "location.countryOrRegion",
    ]);
    // Of other records it is the region of the service.
    let country = if country.is_empty() && sign_in {
        b.text("location")
    } else {
        country
    };
    let city = place(["properties.location.city", "location.city"]);
    b.set(C::Location, &join(&[country, city], ", "));
    if sign_in && !country.is_empty() && b.text("location") == country {
        b.shown("location");
    }
    let quiet = |s: &str| matches!(s, "none" | "hidden" | "unknownFutureValue");
    let risk: Vec<&str> = [
        "properties.riskLevelDuringSignIn",
        "riskLevelDuringSignIn",
        "properties.riskLevel",
        "riskLevel",
        "properties.riskState",
        "riskState",
    ]
    .iter()
    .map(|n| b.text(n))
    .filter(|t| !blank(t) && !quiet(t))
    .collect();
    b.set(C::Risk, &risk.join(", "));
    b.from(C::UserAgent, &["properties.userAgent", "userAgent"]);
    let more = v
        .at("properties.additionalDetails")
        .or_else(|| v.get("additionalDetails"));
    b.set(C::UserAgent, of(more, "User-Agent"));
    let detail = v
        .at("properties.deviceDetail")
        .or_else(|| v.get("deviceDetail"));
    if let Some(d) = detail {
        let t = |n: &str| d.get(n).map_or("", Value::text);
        let device = join(
            &[t("displayName"), t("operatingSystem"), t("browser")],
            ", ",
        );
        b.set(C::Device, &device);
    }
    b.from(C::Session, &["properties.sessionId", "sessionId"]);
    b.from(
        C::Tenant,
        &[
            "tenantId",
            "AADTenantId",
            "properties.resourceTenantId",
            "resourceTenantId",
        ],
    );
    // In an audit record of Graph, `category` is the kind of object.
    b.from(C::LogType, &["category", "Type", "properties.category"]);
}

fn cloudtrail(b: &mut Build) {
    b.time(&["eventTime"], true);
    let v = b.v;
    let (name, service) = (b.text("eventName"), b.text("eventSource"));
    let auth = matches!(service, "signin.amazonaws.com" | "sso.amazonaws.com")
        || (service == "sts.amazonaws.com"
            && (name.starts_with("AssumeRole")
                || matches!(name, "GetSessionToken" | "GetFederationToken")));
    let category = if auth {
        "auth"
    } else if b.text("eventCategory") == "Data" || b.text("managementEvent") == "false" {
        "data"
    } else {
        match b.text("readOnly") {
            "true" => "read",
            "false" => "admin",
            _ => "",
        }
    };
    b.set(C::Category, category);
    b.from(C::ErrorCode, &["errorCode"]);
    // `{"ConsoleLogin":"Failure"}`, in one or the other.
    let login = ["responseElements", "serviceEventDetails"]
        .iter()
        .filter_map(|n| v.get(n)?.get(name))
        .map(Value::text)
        .find(|t| !blank(t))
        .unwrap_or("")
        .to_ascii_lowercase();
    let failed = !b.e.get(C::ErrorCode).is_empty() || !blank(b.text("errorMessage"));
    let insight = b.text("eventCategory") == "Insight";
    let outcome = if failed || login == "failure" {
        "failure"
    } else if login == "success" {
        "success"
    } else if insight || b.text("eventType") == "AwsServiceEvent" {
        // Nobody's call: nothing that could fail.
        ""
    } else {
        "success"
    };
    b.set(C::Outcome, outcome);
    b.ip(&["sourceIPAddress"]);
    b.set(C::User, &aws_user(v));
    b.from(C::Action, &["eventName"]);
    let arns: Vec<&str> = v
        .get("resources")
        .map_or(&[][..], Value::items)
        .iter()
        .filter_map(|r| r.get("ARN").map(Value::text))
        .filter(|a| !blank(a))
        .collect();
    let asked = v.get("requestParameters");
    let t = |n: &str| asked.and_then(|a| a.at(n)).map_or("", Value::text);
    if !t("bucketName").is_empty() && !t("key").is_empty() {
        b.set(C::Target, &format!("{}/{}", t("bucketName"), t("key")));
    }
    b.set(C::Target, &arns.join(", "));
    for n in TARGETS {
        b.set(C::Target, t(n));
    }
    let items = asked
        .and_then(|a| a.at("instancesSet.items"))
        .map_or(&[][..], Value::items);
    let ids: Vec<&str> = items
        .iter()
        .filter_map(|i| i.get("instanceId").map(Value::text))
        .collect();
    b.set(C::Target, &ids.join(", "));
    b.from(C::Application, &["eventSource"]);
    b.from(C::Message, &["errorMessage"]);
    // What was asked, else.
    if let Some(Value::Obj(m)) = asked {
        let said: Vec<String> = m
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}={}", v.cell()))
            .collect();
        b.set(C::Message, &said.join("; "));
    }
    b.from(C::UserAgent, &["userAgent"]);
    b.from(C::Session, &["userIdentity.accessKeyId"]);
    b.from(C::Tenant, &["recipientAccountId", "userIdentity.accountId"]);
    b.from(C::Region, &["awsRegion"]);
    b.from(C::LogType, &["eventType"]);
}

/// Members of `requestParameters` that name what the call is about, the
/// closest first.
const TARGETS: &[&str] = &[
    "userName",
    "roleArn",
    "roleName",
    "groupName",
    "bucketName",
    "functionName",
    "secretId",
    "instanceId",
    "groupId",
    "keyId",
    "policyArn",
    "policyName",
    "trailName",
    "name",
    "topicArn",
    "queueUrl",
    "volumeId",
    "snapshotId",
    "imageId",
    "dBInstanceIdentifier",
    "resourceArn",
];

/// The user, `role/session` for a role, or the service.
fn aws_user(v: &Value) -> String {
    let t = |n: &str| {
        let s = v.at(n).map_or("", Value::text);
        if blank(s) { "" } else { s }
    };
    let arn = t("userIdentity.arn");
    match t("userIdentity.type") {
        "Root" => return "root".into(),
        "AssumedRole" => {
            if let Some((_, who)) = arn.split_once(":assumed-role/") {
                return who.into();
            }
        }
        _ => {}
    }
    [
        t("userIdentity.userName"),
        arn,
        t("userIdentity.sessionContext.sessionIssuer.userName"),
        t("userIdentity.onBehalfOf.userId"),
        t("userIdentity.invokedBy"),
        t("userIdentity.principalId"),
        t("userIdentity.accountId"),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or("")
    .into()
}
