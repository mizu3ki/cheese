mod reference;

use std::{
    env,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::{Command, ExitCode, ExitStatus},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new("test-compat")) {
        eprintln!("Usage: cargo xtask test-compat [cargo test arguments]");
        return ExitCode::FAILURE;
    }
    match test_compat(args) {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            eprintln!("test-compat: {error}");
            ExitCode::FAILURE
        }
    }
}

fn test_compat(args: impl Iterator<Item = OsString>) -> Result<ExitStatus> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let workspace = locate_workspace(&cargo)?;
    let mut command = Command::new(cargo);
    command.current_dir(&workspace);
    let sing_box = reference::SING_BOX.prepare(&workspace)?;
    command.env(reference::SING_BOX.override_var, sing_box);
    if ["SHADOWSOCKS_RUST_SERVER_BIN", "SIMPLE_OBFS_SERVER_BIN"]
        .iter()
        .any(|name| env::var_os(name).is_none_or(|path| path.is_empty()))
    {
        let mihomo = reference::MIHOMO.prepare(&workspace)?;
        command.env(reference::MIHOMO.override_var, mihomo);
    }
    let plugin = reference::V2RAY_PLUGIN.prepare(&workspace)?;
    command.env(reference::V2RAY_PLUGIN.override_var, plugin);
    Ok(command
        .args([
            "test",
            "--locked",
            "-p",
            "cheese-box",
            "--features",
            "sing-box-compat",
            "--test",
            "sing_box_compat",
        ])
        .args(args)
        .status()?)
}

fn locate_workspace(cargo: &OsStr) -> Result<PathBuf> {
    // A shared Cargo target directory can reuse an xtask executable from another checkout.
    let output = Command::new(cargo)
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not locate the Cargo workspace: {}",
            String::from_utf8_lossy(&output.stderr).trim_end()
        )
        .into());
    }
    let manifest = String::from_utf8(output.stdout)?;
    Path::new(manifest.trim_end_matches(['\r', '\n']))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cargo did not report a workspace manifest path".into())
}
