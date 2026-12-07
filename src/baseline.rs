use crate::assessment::Category;
use serde::{Deserialize, Serialize};

pub const SNAPSHOT_VERSION: u16 = 1;
pub const BASELINE_VERSION: u16 = 1;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u16,
    #[serde(default)]
    pub ssh: Ssh,
    #[serde(default)]
    pub kernel: Kernel,
    #[serde(default)]
    pub files: Files,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            schema_version: SNAPSHOT_VERSION,
            ssh: Ssh::default(),
            kernel: Kernel::default(),
            files: Files::default(),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    pub permit_root_login: Option<RootLogin>,
    pub password_authentication: Option<bool>,
    pub kbd_interactive_authentication: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootLogin {
    No,
    Yes,
    ProhibitPassword,
    ForcedCommandsOnly,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Kernel {
    pub randomize_va_space: Option<u32>,
    pub dmesg_restrict: Option<u32>,
    pub kptr_restrict: Option<u32>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    pub passwd: Option<FileMetadata>,
    pub group: Option<FileMetadata>,
    pub shadow: Option<FileMetadata>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, try_from = "RawFileMetadata")]
pub struct FileMetadata {
    pub uid: u32,
    pub mode: u16,
    pub regular: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileMetadata {
    uid: u32,
    mode: u16,
    regular: bool,
}

impl TryFrom<RawFileMetadata> for FileMetadata {
    type Error = &'static str;

    fn try_from(raw: RawFileMetadata) -> Result<Self, Self::Error> {
        if raw.mode > 0o7777 {
            return Err("mode exceeds Unix permission bits");
        }
        Ok(Self {
            uid: raw.uid,
            mode: raw.mode,
            regular: raw.regular,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOrigin {
    Local,
    Snapshot,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub struct Finding {
    pub id: String,
    pub verdict: Verdict,
    pub source: String,
    pub observed: Option<String>,
    pub expected: String,
}

fn finding(id: &str, source: &str, expected: &str, observed: Option<(String, bool)>) -> Finding {
    let verdict = match &observed {
        Some((_, true)) => Verdict::Pass,
        Some((_, false)) => Verdict::Fail,
        None => Verdict::Unknown,
    };
    Finding {
        id: id.into(),
        verdict,
        source: source.into(),
        observed: observed.map(|(value, _)| value),
        expected: expected.into(),
    }
}

fn ssh_boolean(id: &str, directive: &str, observation: Option<bool>) -> Finding {
    finding(
        id,
        &format!("sshd -T (global): {directive}"),
        "no",
        observation.map(|enabled| (if enabled { "yes" } else { "no" }.into(), !enabled)),
    )
}

fn kernel(name: &str, observation: Option<u32>, accepted: &[u32], expected: &str) -> Finding {
    finding(
        &format!("kernel.{name}"),
        &format!("/proc/sys/kernel/{name}"),
        expected,
        observation
            .filter(|value| value <= accepted.last().expect("kernel rule has an accepted value"))
            .map(|value| (value.to_string(), accepted.contains(&value))),
    )
}

fn file(
    name: &str,
    observation: Option<&FileMetadata>,
    allowed_bits: u16,
    expected: &str,
) -> Finding {
    finding(
        &format!("files.{name}"),
        &format!("/etc/{name} metadata"),
        expected,
        observation.map(|value| {
            (
                format!(
                    "uid={}, mode={:04o}, regular={}",
                    value.uid, value.mode, value.regular
                ),
                value.uid == 0 && value.regular && value.mode & !allowed_bits == 0,
            )
        }),
    )
}

pub fn evaluate(snapshot: &Snapshot) -> [Finding; 9] {
    let [ssh_root, ssh_password, ssh_interactive] =
        evaluate_category(Category::SshHardening, snapshot);
    let [aslr, dmesg, kptr] = evaluate_category(Category::KernelHardening, snapshot);
    let [passwd, group, shadow] = evaluate_category(Category::FilePermissions, snapshot);
    [
        ssh_root,
        ssh_password,
        ssh_interactive,
        aslr,
        dmesg,
        kptr,
        passwd,
        group,
        shadow,
    ]
}

pub fn evaluate_category(category: Category, snapshot: &Snapshot) -> [Finding; 3] {
    match category {
        Category::SshHardening => ssh_findings(&snapshot.ssh),
        Category::KernelHardening => kernel_findings(&snapshot.kernel),
        Category::FilePermissions => file_findings(&snapshot.files),
    }
}

fn ssh_findings(ssh: &Ssh) -> [Finding; 3] {
    let root_login = ssh.permit_root_login.as_ref().map(|value| {
        let setting = match value {
            RootLogin::No => "no",
            RootLogin::Yes => "yes",
            RootLogin::ProhibitPassword => "prohibit-password",
            RootLogin::ForcedCommandsOnly => "forced-commands-only",
        };
        (setting.into(), matches!(value, RootLogin::No))
    });
    [
        finding(
            "ssh.permit_root_login",
            "sshd -T (global): PermitRootLogin",
            "no",
            root_login,
        ),
        ssh_boolean(
            "ssh.password_authentication",
            "PasswordAuthentication",
            ssh.password_authentication,
        ),
        ssh_boolean(
            "ssh.kbd_interactive_authentication",
            "KbdInteractiveAuthentication",
            ssh.kbd_interactive_authentication,
        ),
    ]
}

fn kernel_findings(settings: &Kernel) -> [Finding; 3] {
    [
        kernel("randomize_va_space", settings.randomize_va_space, &[2], "2"),
        kernel("dmesg_restrict", settings.dmesg_restrict, &[1], "1"),
        kernel("kptr_restrict", settings.kptr_restrict, &[1, 2], "1 or 2"),
    ]
}

fn file_findings(files: &Files) -> [Finding; 3] {
    [
        file(
            "passwd",
            files.passwd.as_ref(),
            0o7755,
            "root-owned regular file without group or world write access",
        ),
        file(
            "group",
            files.group.as_ref(),
            0o7755,
            "root-owned regular file without group or world write access",
        ),
        file(
            "shadow",
            files.shadow.as_ref(),
            0o640,
            "root-owned regular file with permissions no broader than 0640",
        ),
    ]
}
