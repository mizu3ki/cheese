use sha2::{Digest, Sha256};
use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use crate::Result;

pub(crate) const SING_BOX: Reference = Reference {
    name: "sing-box",
    version: "1.14.6",
    override_var: "SING_BOX_BIN",
    version_arg: "version",
    version_prefix: "sing-box version ",
    package: "./cmd/sing-box",
    tags: "with_quic,with_utls,with_clash_api,with_purego,badlinkname,tfogo_checklinkname0",
    version_symbol: "github.com/sagernet/sing-box/constant.Version",
};
pub(crate) const MIHOMO: Reference = Reference {
    name: "mihomo",
    version: "v1.19.34",
    override_var: "MIHOMO_BIN",
    version_arg: "-v",
    version_prefix: "Mihomo Meta ",
    package: ".",
    tags: "with_gvisor",
    version_symbol: "github.com/metacubex/mihomo/constant.Version",
};
pub(crate) const V2RAY_PLUGIN: Reference = Reference {
    name: "v2ray-plugin",
    version: "v1.5.0",
    override_var: "V2RAY_PLUGIN_BIN",
    version_arg: "-version",
    version_prefix: "v2ray-plugin ",
    package: ".",
    tags: "",
    version_symbol: "main.VERSION",
};

pub(crate) struct Reference {
    name: &'static str,
    version: &'static str,
    pub(crate) override_var: &'static str,
    version_arg: &'static str,
    version_prefix: &'static str,
    package: &'static str,
    tags: &'static str,
    version_symbol: &'static str,
}

impl Reference {
    pub(crate) fn prepare(&self, workspace: &Path) -> Result<PathBuf> {
        if let Some(path) = env::var_os(self.override_var).filter(|path| !path.is_empty()) {
            let path = PathBuf::from(path);
            let binary = path.canonicalize().map_err(|error| {
                format!(
                    "invalid {} at {}: {error}",
                    self.override_var,
                    path.display()
                )
            })?;
            if self.name == SING_BOX.name {
                self.verify_version(&binary)?;
            }
            return Ok(binary);
        }

        let relative = format!("third_party/{}", self.name);
        let source = workspace.join(&relative);
        let revision = submodule_revision(workspace, &relative, &source)?;
        let go_version = checked_output(
            go().current_dir(workspace)
                .arg("version")
                .output()
                .map_err(|error| format!("could not run Go for {}: {error}", self.name))?,
        )?;
        let mut ldflags = format!("-X {}={}", self.version_symbol, self.version);
        if self.name == SING_BOX.name {
            ldflags.push(' ');
            ldflags.push_str(std::fs::read_to_string(source.join("release/LDFLAGS"))?.trim());
        }

        let identity = format!(
            "{revision}\n{go_version}\n{}\n{}\n{ldflags}",
            self.package, self.tags
        );
        let digest = format!("{:x}", Sha256::digest(identity.as_bytes()));
        let cache = workspace
            .join("target")
            .join("test-compat")
            .join("source-builds")
            .join(self.name)
            .join(digest);
        let executable = format!("{}{}", self.name, env::consts::EXE_SUFFIX);
        let binary = cache.join(executable);
        if binary.is_file() {
            self.verify_version(&binary)?;
            println!("Using cached {} {}", self.name, self.version);
            return Ok(binary);
        }

        std::fs::create_dir_all(&cache)?;
        let candidate = tempfile::Builder::new()
            .suffix(env::consts::EXE_SUFFIX)
            .tempfile_in(&cache)?
            .into_temp_path();
        println!("Building {} {} from {revision}", self.name, self.version);
        let status = go()
            .current_dir(source)
            .args([
                "build",
                "-mod=readonly",
                "-trimpath",
                "-buildvcs=false",
                "-tags",
                self.tags,
                "-ldflags",
                &ldflags,
                "-o",
            ])
            .arg(&candidate)
            .arg(self.package)
            .status()?;
        if !status.success() {
            return Err(format!("building {} failed: {status}", self.name).into());
        }
        self.verify_version(&candidate)?;
        if let Err(error) = candidate.persist_noclobber(&binary) {
            if error.error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
            self.verify_version(&binary)?;
        }
        Ok(binary)
    }

    fn verify_version(&self, binary: &Path) -> Result<()> {
        let output = Command::new(binary)
            .arg(self.version_arg)
            .output()
            .map_err(|error| format!("could not run {}: {error}", binary.display()))?;
        let version = checked_output(output)?;
        let version = version.lines().next().unwrap_or_default();
        let expected = format!("{}{}", self.version_prefix, self.version);
        if version != expected
            && !(self.name == MIHOMO.name && version.starts_with(&format!("{expected} ")))
        {
            return Err(
                format!("expected {expected} at {}, got {version}", binary.display()).into(),
            );
        }
        Ok(())
    }
}

fn submodule_revision(workspace: &Path, relative: &str, source: &Path) -> Result<String> {
    let tracked = checked_output(
        Command::new("git")
            .current_dir(workspace)
            .args(["ls-files", "--stage", "--", relative])
            .output()?,
    )?;
    let expected = tracked
        .lines()
        .next()
        .and_then(|entry| entry.strip_prefix("160000 "))
        .and_then(|entry| entry.split_whitespace().next())
        .ok_or_else(|| format!("missing submodule gitlink for {relative}"))?;
    if !source.join("go.mod").is_file() {
        let status = Command::new("git")
            .current_dir(workspace)
            .args([
                "submodule",
                "update",
                "--init",
                "--depth",
                "1",
                "--",
                relative,
            ])
            .status()?;
        if !status.success() {
            return Err(format!("could not initialize {relative}: {status}").into());
        }
    }
    let revision = checked_output(
        Command::new("git")
            .current_dir(source)
            .args(["rev-parse", "HEAD"])
            .output()?,
    )?;
    if revision != expected {
        return Err(format!("{relative} is at {revision}, expected {expected}. Run git submodule update -- {relative}").into());
    }
    let status = checked_output(
        Command::new("git")
            .current_dir(source)
            .args(["status", "--porcelain"])
            .output()?,
    )?;
    if !status.is_empty() {
        return Err(format!("{relative} has uncommitted changes").into());
    }
    Ok(revision)
}

fn go() -> Command {
    let mut command = Command::new("go");
    command
        .envs([
            ("CGO_ENABLED", "0"),
            ("GOTOOLCHAIN", "local"),
            ("GOWORK", "off"),
            ("GOENV", "off"),
            ("GOFLAGS", ""),
            ("GOEXPERIMENT", ""),
            ("GOAMD64", "v1"),
            ("GOARM64", "v8.0"),
        ])
        .env_remove("GOOS")
        .env_remove("GOARCH");
    command
}

fn checked_output(output: Output) -> Result<String> {
    if !output.status.success() {
        return Err(format!(
            "command failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
