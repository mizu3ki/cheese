use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use cheeze_engine::config::Config;

pub(super) fn load(
    mut paths: Vec<PathBuf>,
    directories: &[PathBuf],
    allow_missing_default: bool,
) -> Result<Config, String> {
    if paths.is_empty() && directories.is_empty() {
        paths.push("config.json".into());
    }
    let optional_file =
        allow_missing_default && directories.is_empty() && paths == [Path::new("config.json")];
    let mut configs = Vec::new();
    for path in paths {
        let config = read_config(&path, optional_file)?;
        configs.push((path, config));
    }
    for directory in directories {
        for path in config_paths(directory)? {
            let config = read_config(&path, false)?;
            configs.push((path, config));
        }
    }
    if configs.len() == 1
        && let Some((_, config)) = configs.pop()
    {
        return Ok(config);
    }
    Config::merge(configs.iter().map(|(path, config)| (path, config)))
        .map_err(|error| format!("merge configuration: {error}"))
}

fn config_paths(directory: &Path) -> Result<Vec<PathBuf>, String> {
    read_directory(directory)
        .map_err(|error| format!("read config directory {}: {error}", directory.display()))
}

fn read_directory(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_name().as_encoded_bytes().ends_with(b".json") && !entry.file_type()?.is_dir()
        {
            paths.push(entry.path());
        }
    }
    paths.sort_unstable_by(|left, right| left.as_os_str().cmp(right.as_os_str()));
    Ok(paths)
}

fn read_config(path: &Path, allow_missing: bool) -> Result<Config, String> {
    let source = if path.as_os_str() == "stdin" {
        let mut source = String::new();
        io::stdin()
            .lock()
            .read_to_string(&mut source)
            .map(|_| source)
    } else {
        match fs::read_to_string(path) {
            Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => {
                Ok("{}".into())
            }
            result => result,
        }
    }
    .map_err(|error| format!("read config at {}: {error}", path.display()))?;
    Config::parse(source).map_err(|error| format!("decode config at {}: {error}", path.display()))
}
