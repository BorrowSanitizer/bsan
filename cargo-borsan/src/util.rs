use std::ffi::OsString;
use std::fs::symlink_metadata;
use std::io::{self, Write};
use std::ops::{Deref, Not};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use cargo_metadata::{Metadata, MetadataCommand};
use rustc_version::VersionMeta;

use crate::arg::*;
use crate::setup::EnvConfig;

#[derive(Clone, Debug)]
pub enum BsanCommand {
    /// Our own special 'setup' command.
    Setup,
    /// A command to be forwarded to cargo.
    Forward(String),
    /// Clean the cache
    Clean,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RustcPhase {
    /// Sysroot build
    Setup,
    /// Regular build
    Build,
    /// Rustdoc build
    Rustdoc,
}

pub fn show_error_cmd_(cmd: Command, msg: &impl std::fmt::Display) -> ! {
    eprintln!("{msg}\n - using: {cmd:?}");
    std::process::exit(1)
}

pub fn show_error_(msg: &impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    std::process::exit(1)
}

macro_rules! show_error_cmd {
    ($cmd:ident, $($tt:tt)*) => {
        crate::util::show_error_cmd_($cmd, &format_args!($($tt)*))
    };
}

pub(crate) use show_error_cmd;

macro_rules! show_error {
    ($($tt:tt)*) => { crate::util::show_error_(&format_args!($($tt)*)) };
}

pub(crate) use show_error;

pub fn cmd_output(cmd: &mut Command) -> Option<String> {
    let output = cmd.output().ok()?;
    let output = String::from_utf8(output.stdout).ok()?;
    Some(String::from(output.trim()))
}

/// Debug-print a command that is going to be run.
pub fn debug_cmd(prefix: &str, verbose: bool, cmd: &Command) {
    if verbose {
        eprintln!("{prefix} running command: {cmd:?}");
    }
}
/// Execute the `Command`, where possible by replacing the current process with a new process
/// described by the `Command`. Then exit this process with the exit code of the new process.
pub fn exec(mut cmd: Command) -> ! {
    // On non-Unix imitate POSIX exec as closely as we can
    #[cfg(not(unix))]
    {
        let exit_status = cmd.status().expect("failed to run command");
        std::process::exit(exit_status.code().unwrap_or(-1))
    }
    // On Unix targets, actually exec.
    // If exec returns, process setup has failed. This is the same error condition as the expect in
    // the non-Unix case.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = cmd.exec();
        panic!("failed to run command: {error}")
    }
}

pub fn exec_stdout(mut cmd: Command) -> String {
    let output = cmd.output().expect("failed to run command");
    if output.status.success() {
        String::from_utf8(output.stdout).expect("output bytes should be valid utf8")
    } else {
        panic!("failed to run command: {output:?}")
    }
}
/// Execute the `Command`, then exit this process with the exit code of the new process.
/// `input` is also piped to the new process's stdin.
#[allow(unused)]
pub fn exec_with_pipe(mut cmd: Command) -> ! {
    // We can't use `exec` since then the background thread will stop running.
    cmd.stdin(std::process::Stdio::inherit());
    let mut child = cmd.spawn().expect("failed to spawn process");
    let exit_status = child.wait().expect("failed to run command");
    std::process::exit(exit_status.code().unwrap_or(-1))
}

/// Returns `true` if we are running in CI, where we should not prompt the user.
pub fn is_ci() -> bool {
    // Most platforms set `CI`, but Azure has `TF_BUILD`
    // see: https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables
    env::var_os("CI").is_some() || env::var_os("TF_BUILD").is_some()
}

pub fn ask_to_run(mut cmd: Command, ask: bool, text: &str) {
    if ask && !is_ci() {
        let mut buf = String::new();
        print!("I will run `{cmd:?}` to {text}. Proceed? [Y/n] ");
        io::stdout().flush().unwrap();
        io::stdin().read_line(&mut buf).unwrap();
        match buf.trim().to_lowercase().as_ref() {
            // Proceed.
            "" | "y" | "yes" => {}
            "n" | "no" => show_error!("aborting as per your request"),
            a => show_error!("invalid answer `{}`", a),
        };
    } else {
        eprintln!("Running `{cmd:?}` to {text}.");
    }

    if cmd.status().unwrap_or_else(|_| panic!("failed to execute {cmd:?}")).success().not() {
        show_error!("failed to {}", text);
    }
}

pub struct Cargo;

impl Cargo {
    pub fn get_target_dir() -> PathBuf {
        Self::metadata().target_directory.clone().into_std_path_buf().join("bsan")
    }
    pub fn cmd() -> Command {
        // Honor the `CARGO` env var if set, otherwise look for `cargo` in PATH.
        let cargo = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
        Command::new(cargo)
    }

    pub fn metadata() -> Metadata {
        // This will honor the `CARGO` env var the same way our `cargo()` does.
        MetadataCommand::new().no_deps().other_options(Self::extra_flags()).exec().unwrap_or_else(
            |err| {
                if let cargo_metadata::Error::CargoMetadata { stderr } = err {
                    show_error!("{stderr}")
                } else {
                    show_error!("{err}")
                }
            },
        )
    }

    // Computes the extra flags that need to be passed to cargo to make it behave like the current
    // cargo invocation.
    fn extra_flags() -> Vec<String> {
        let mut flags = Vec::new();
        // Forward `--config` flags.
        let config_flag = "--config";
        for arg in get_arg_flag_values(config_flag) {
            flags.push(config_flag.to_string());
            flags.push(arg);
        }

        // Forward `--manifest-path`.
        let manifest_flag = "--manifest-path";
        if let Some(manifest) = get_arg_flag_value(manifest_flag) {
            flags.push(manifest_flag.to_string());
            flags.push(manifest);
        }

        // Forwarding `--target-dir` would make sense, but `cargo metadata` does not support that flag.
        flags
    }
}

pub fn clean_sysroot_dir(sysroot: &Sysroot) {
    if sysroot.root.exists() {
        std::fs::remove_dir_all(&sysroot.root).unwrap();
    }
}

pub fn clean_target_dir() {
    let target_dir = Cargo::get_target_dir();
    if target_dir.exists() {
        std::fs::remove_dir_all(&target_dir).unwrap();
    }
}

pub fn expect_env(key: &str) -> OsString {
    env::var_os(key).unwrap_or_else(|| panic!("expected `{key}` to be set from a prior phase"))
}

pub fn expect_env_path(key: &str) -> PathBuf {
    let path: PathBuf = expect_env(key).into();
    if !path.exists() {
        panic!("the path set for `{key}` does not exist: {}", path.display())
    }
    path
}

pub fn env_or_host(key: &str, binary: &str) -> PathBuf {
    let path =
        env::var_os(key).map(|p| Some(p.into())).unwrap_or_else(|| which::which(binary).ok());
    path.expect("unable to locate `{binary}`")
}

pub fn rustc_path() -> PathBuf {
    env_or_host("BSAN_ORIG_RUSTC", "rustc")
}

pub fn rustc() -> Command {
    Command::new(rustc_path())
}

pub fn rustdoc_path() -> PathBuf {
    env_or_host("BSAN_ORIG_RUSTDOC", "rustdoc")
}

pub fn rustdoc() -> Command {
    Command::new(rustdoc_path())
}

pub fn try_get_host_binary(sysroot: &Sysroot, binary: &str) -> Option<PathBuf> {
    sysroot.binary(binary).or_else(|| which::which(binary).ok())
}

pub fn assert_host_bin(sysroot: &Sysroot, binary: &str) -> PathBuf {
    try_get_host_binary(sysroot, binary)
        .unwrap_or_else(|| show_error!("failed to find `{}`", binary))
}

pub struct Sysroot {
    root: PathBuf,
}

impl Sysroot {
    pub fn host(env: &EnvConfig) -> Self {
        let mut cmd = rustc();
        cmd.args(["--print", "sysroot"]);
        debug_cmd("[cargo-borsan rustc]", env.verbose, &cmd);
        let libdir = exec_stdout(cmd);
        Self { root: PathBuf::from(libdir.trim()) }
    }

    pub fn target(config: &EnvConfig) -> Self {
        let root = match std::env::var_os("BSAN_SYSROOT") {
            Some(dir) => PathBuf::from(dir),
            None => {
                let target_prefix = if config.lto { "bsan-lto" } else { "bsan" };
                let user_dirs =
                    directories::ProjectDirs::from("org", "borrowsanitizer", target_prefix)
                        .unwrap();
                user_dirs.cache_dir().to_owned()
            }
        };
        Self { root }
    }

    pub fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }

    pub fn lib(&self) -> PathBuf {
        self.root.join("lib")
    }

    pub fn binary(&self, binary: &str) -> Option<PathBuf> {
        let path = self.bin().join(binary);
        path.exists().then_some(path)
    }

    pub fn target_dir(&self, version_meta: &VersionMeta) -> PathBuf {
        let mut target_dir = self.root.clone();
        target_dir.push("lib");
        target_dir.push("rustlib");
        target_dir.push(&version_meta.host);
        if target_dir.exists() {
            target_dir
        } else {
            panic!(
                "The host sysroot `{}` does not contain a target directory for target `{}`.",
                self.root.display(),
                version_meta.host
            );
        }
    }
}

impl Deref for Sysroot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.root
    }
}

/// Creates a temporary directory and a symlink inside it pointing to `target`.
/// The symlink will be destroyed when the returned `TempDir` is dropped.
pub fn create_symlink(target: &Path, link_name: &str) -> io::Result<PathBuf> {
    let temp_dir = Cargo::get_target_dir();

    if !temp_dir.exists() {
        fs::create_dir_all(&temp_dir)?;
    }
    let link_path = temp_dir.join(link_name);

    if link_path.exists() {
        let metadata = symlink_metadata(&link_path)?;
        assert!(metadata.is_symlink(), "unexpected, non-symlink file: {link_path:?}");
        return Ok(link_path);
    }

    symlink(target, &link_path)?;
    Ok(link_path)
}
