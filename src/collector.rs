use crate::{assessment::AssessmentPlan, baseline::Snapshot};
use std::io;

pub const LOCAL_SUPPORTED: bool = cfg!(target_os = "linux");

pub async fn collect() -> io::Result<Snapshot> {
    collect_for(&AssessmentPlan::default()).await
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn collect_for(_: &AssessmentPlan) -> io::Result<Snapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "local collection requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub(crate) async fn collect_for(plan: &AssessmentPlan) -> io::Result<Snapshot> {
    use crate::{
        assessment::Strategy,
        baseline::{Files, Kernel},
    };
    use linux::{file, kernel, ssh};

    let (ssh, kernel, files) = tokio::join!(
        async {
            if plan.uses(Strategy::EffectiveSshConfig) {
                ssh().await
            } else {
                Default::default()
            }
        },
        async {
            if !plan.uses(Strategy::KernelSysctl) {
                return Kernel::default();
            }
            let (randomize_va_space, dmesg_restrict, kptr_restrict) = tokio::join!(
                kernel("/proc/sys/kernel/randomize_va_space", &[0, 1, 2]),
                kernel("/proc/sys/kernel/dmesg_restrict", &[0, 1]),
                kernel("/proc/sys/kernel/kptr_restrict", &[0, 1, 2]),
            );
            Kernel {
                randomize_va_space,
                dmesg_restrict,
                kptr_restrict,
            }
        },
        async {
            if !plan.uses(Strategy::FileMetadata) {
                return Files::default();
            }
            let (passwd, group, shadow) =
                tokio::join!(file("/etc/passwd"), file("/etc/group"), file("/etc/shadow"));
            Files {
                passwd,
                group,
                shadow,
            }
        },
    );
    Ok(Snapshot {
        ssh,
        kernel,
        files,
        ..Snapshot::default()
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_ssh(output: &str) -> crate::baseline::Ssh {
    use crate::baseline::{RootLogin, Ssh};

    fn yes_no(value: &str) -> Option<bool> {
        match value {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        }
    }

    let mut ssh = Ssh::default();
    for line in output.lines() {
        let Some((key, value)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let value = value.trim();
        match key {
            "permitrootlogin" => {
                ssh.permit_root_login = match value {
                    "no" => Some(RootLogin::No),
                    "yes" => Some(RootLogin::Yes),
                    "prohibit-password" | "without-password" => Some(RootLogin::ProhibitPassword),
                    "forced-commands-only" => Some(RootLogin::ForcedCommandsOnly),
                    _ => None,
                };
            }
            "passwordauthentication" => ssh.password_authentication = yes_no(value),
            "kbdinteractiveauthentication" => ssh.kbd_interactive_authentication = yes_no(value),
            _ => {}
        }
    }
    ssh
}

#[cfg(target_os = "linux")]
mod linux {
    use super::parse_ssh;
    use crate::baseline::{FileMetadata, Ssh};
    use std::{os::unix::fs::MetadataExt, process::Stdio, time::Duration};
    use tokio::{fs, io::AsyncReadExt, process::Command, time::timeout};

    pub async fn kernel(path: &str, recognized: &[u32]) -> Option<u32> {
        let file = fs::File::open(path).await.ok()?;
        let mut value = String::new();
        if file.take(32).read_to_string(&mut value).await.ok()? == 32 {
            return None;
        }
        value
            .trim()
            .parse()
            .ok()
            .filter(|value| recognized.contains(value))
    }

    pub async fn file(path: &str) -> Option<FileMetadata> {
        let metadata = fs::symlink_metadata(path).await.ok()?;
        Some(FileMetadata {
            uid: metadata.uid(),
            mode: (metadata.mode() & 0o7777) as u16,
            regular: metadata.is_file(),
        })
    }

    pub async fn ssh() -> Ssh {
        timeout(Duration::from_secs(5), read_ssh())
            .await
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    async fn read_ssh() -> Option<Ssh> {
        const MAX_OUTPUT: u64 = 64 * 1024;
        let binary = ["/usr/sbin/sshd", "/usr/bin/sshd"]
            .into_iter()
            .find(|path| std::path::Path::new(path).is_file())?;
        let mut process = Command::new(binary)
            .arg("-T")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let mut output = String::new();
        let stdout = process.stdout.take()?;
        if stdout
            .take(MAX_OUTPUT + 1)
            .read_to_string(&mut output)
            .await
            .ok()? as u64
            > MAX_OUTPUT
            || !process.wait().await.ok()?.success()
        {
            return None;
        }
        Some(parse_ssh(&output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_extracts_only_allowlisted_global_settings() {
        let ssh = parse_ssh(
            "permitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication unknown\nhostkey /etc/ssh/private\n",
        );
        assert!(matches!(
            ssh.permit_root_login,
            Some(crate::baseline::RootLogin::ProhibitPassword)
        ));
        assert_eq!(ssh.password_authentication, Some(false));
        assert_eq!(ssh.kbd_interactive_authentication, None);
        assert!(!serde_json::to_string(&ssh).unwrap().contains("private"));
    }
}
