use std::fs;
use std::ops::Deref;
use std::path::PathBuf;

use anyhow::Result;
use clap::ValueEnum;
use cmake::Config;
use path_macro::path;
use xshell::cmd;

use crate::Command;
use crate::env::{BsanEnv, Mode};
use crate::stats::*;
use crate::utils::{cmdq, install_git_hooks};

impl Command {
    pub fn exec(
        self,
        quiet: bool,
        skip: bool,
        toolchain_dir: Option<PathBuf>,
        install_from: Option<PathBuf>,
    ) -> Result<()> {
        let mut env = BsanEnv::new(quiet, skip, toolchain_dir, install_from)?;
        let env = &mut env;
        match self {
            Command::Setup => Self::setup(env),
            Command::Clean => Self::clean(env),
            Command::CI { args, allow_unsafe_deps } => Self::ci(env, &args, allow_unsafe_deps),
            Command::Doc { components, args } =>
                components.iter().try_for_each(|c| c.doc(env, &args)),
            Command::Bin { binary_name, args } => Self::bin(env, binary_name, &args),
            Command::Opt { args } => Self::opt(env, &args),
            Command::Fmt { check } => Self::fmt(env, check),
            Command::Build { components, args } =>
                components.iter().try_for_each(|c| {
                    c.build(env, &args)?;
                    Ok(())
                }),
            Command::Check { components, args } =>
                components.iter().try_for_each(|c| {
                    c.check(env, &args)?;
                    Ok(())
                }),
            Command::Clippy { components, args } =>
                components.iter().try_for_each(|c| c.clippy(env, &args)),
            Command::Test { components, args } =>
                components.iter().try_for_each(|c| c.test(env, &args)),
            Command::Install { components, args } =>
                components.iter().try_for_each(|c| c.install(env, &args)),
            Command::UI { bless, keep_sysroot, allow_unsafe_deps, libcxx, filters } =>
                Self::ui(env, bless, keep_sysroot, allow_unsafe_deps, libcxx, &filters),
            Command::Miri { components, args } =>
                components.iter().try_for_each(|c| {
                    c.miri(env, &args)?;
                    Ok(())
                }),
            Command::Inst { file, debug, args } => Self::inst(env, file, debug, &args),
            Command::Fix { keep_sysroot } => Self::fix(env, keep_sysroot),
            Command::Stats => Self::stats(env),
        }
    }

    fn setup(env: &mut BsanEnv) -> Result<()> {
        // We assume that users who are skipping prompts will not want to
        // install git hooks. This also lets us avoid setting hooks by default
        // when building our Docker image.
        if !env.skip {
            install_git_hooks(&env.root_dir)?;
        }
        Ok(())
    }

    fn fmt(env: &mut BsanEnv, check: bool) -> Result<()> {
        env.fmt(check)?;
        LlvmPass::fmt(env, check)?;
        LlvmRt::fmt(env, check)
    }

    fn ui(
        env: &mut BsanEnv,
        bless: bool,
        keep_sysroot: bool,
        allow_unsafe_deps: bool,
        libcxx: bool,
        filters: &[String],
    ) -> Result<()> {
        let config =
            TestConfig { keep_sysroot, allow_unsafe_deps, libcxx, bless, fix: false, filters };

        run_tests(env, config)?;
        if !filters.is_empty() {
            return Ok(());
        }

        crate::all_components!().iter().try_for_each(|c| c.install(env, &[]))?;

        let cargo_test_path = path!(env.target_dir / "bsan");
        cmd!(env.sh, "rm -rf {cargo_test_path}").run()?;
        cmd!(env.sh, "python3 tests/test-cargo-bsan/run_test.py").run()?;
        Self::stats(env)?;
        Ok(())
    }

    fn ci(env: &mut BsanEnv, args: &[String], allow_unsafe_deps: bool) -> Result<()> {
        let components = crate::all_components!();
        env.with_flags("RUSTFLAGS", &["-Dwarnings"], |env| {
            // We want to ensure that all formatting steps are completed for every component
            // before we try running more expensive checks, like unit and integration tests.
            Self::fmt(env, true)?;
            LlvmPass::tidy(env)?;
            components.iter().try_for_each(|c| c.clippy(env, args))?;
            components.iter().try_for_each(|c| c.test(env, args))?;
            Self::ui(env, false, false, allow_unsafe_deps, true, &[])
        })
    }

    fn clean(env: &mut BsanEnv) -> Result<()> {
        fs::remove_dir_all(&env.target_dir)?;
        Ok(())
    }

    fn bin(env: &mut BsanEnv, binary_name: String, flags: &[String]) -> Result<()> {
        let binary_name = env.target_binary(&binary_name);
        cmd!(env.sh, "{binary_name} {flags...}").run()?;
        Ok(())
    }

    fn opt(env: &mut BsanEnv, args: &[String]) -> Result<()> {
        let pass = env.build_artifact(LlvmPass, args)?;
        let pass = pass.to_str().unwrap();
        let opt = env.target_binary("opt");
        cmdq!(env.sh, "{opt} --load-pass-plugin={pass} -passes=borsan {args...}").run()?;
        Ok(())
    }

    fn inst(env: &mut BsanEnv, file: String, debug: bool, args: &[String]) -> Result<()> {
        env.in_mode(Mode::Release, |env| {
            let plugin = env.build_artifact(LlvmPass, &[])?;
            let rust_runtime = if debug {
                env.build_artifact(BorSanRt, &["--features".to_string(), "debug".to_string()])?
            } else {
                env.build_artifact(BorSanRt, &[])?
            };

            let llvm_runtime = env.build_artifact(LlvmRt, &[])?;
            let cargo_bsan = env.build_artifact(CargoBorSan, &[])?;
            let sysroot_dir = path!(&env.target_dir / "sysroot");

            let env_guards = vec![
                env.sh.push_env("BSAN_PLUGIN", &plugin),
                env.sh.push_env("BSAN_RT_RUST", &rust_runtime),
                env.sh.push_env("BSAN_RT_LLVM", &llvm_runtime),
                env.sh.push_env("BSAN_SYSROOT", &sysroot_dir),
            ];

            cmd!(env.sh, "{cargo_bsan} borsan setup").run()?;
            let flags = cmd!(env.sh, "{cargo_bsan} borsan setup --print-rustflags").output()?;
            let flags = String::from_utf8(flags.stdout)?;
            let flags = flags.split_whitespace().collect::<Vec<_>>();

            cmdq!(env.sh, "rustc {file}")
                .args(flags)
                .args(args)
                .arg(format!("--sysroot={}", sysroot_dir.display()))
                .run()?;

            drop(env_guards);

            Ok(())
        })
    }

    fn stats(env: &mut BsanEnv) -> Result<()> {
        let root = &env.root_dir;
        let pass = count_rs(&path!(root / "tests" / "pass"))?
            + count_rs(&path!(root / "tests" / "pass-dep"))?
            + count_rs(&path!(root / "tests" / "cxx" / "pass"))?;
        let miri_pass = count_rs(&path!(root / "tests" / "miri-tests" / "pass"))?;
        let fail = count_rs(&path!(root / "tests" / "fail"))?
            + count_rs(&path!(root / "tests" / "fail-dep"))?
            + count_rs(&path!(root / "tests" / "cxx" / "fail"))?;
        let miri_fail = count_rs(&path!(root / "tests" / "miri-tests" / "fail"))?;
        let mirilli_fail = count_rs(&path!(root / "tests" / "fail-dep" / "mirilli"))?;
        let miri_should_pass = count_rs(&path!(root / "tests" / "miri-tests" / "should-pass"))?;
        let miri_should_fail = count_rs(&path!(root / "tests" / "miri-tests" / "should-fail"))?;
        let total_pass = pass + miri_pass + miri_should_pass;
        let total_fail = fail + miri_fail + miri_should_fail;
        let total = total_pass + total_fail;

        println!();
        println!(
            "True negative (pass) tests: {} ({})",
            pass + miri_pass,
            fmt_percent(pass + miri_pass, total_pass)
        );
        println!("  ├─ original tests: {}", pass);
        println!("  └─ miri tests: {}", miri_pass);
        println!(
            "True positive (fail) tests: {} ({})",
            fail + miri_fail,
            fmt_percent(fail + miri_fail, total_fail)
        );
        println!("  ├─ original tests: {}", fail);
        println!("  ├─ mirilli tests: {}", mirilli_fail);
        println!("  └─ miri tests: {}", miri_fail);

        println!(
            "False positive (should pass) tests: {} ({})",
            miri_should_pass,
            fmt_percent(miri_should_pass, total_pass)
        );
        let should_pass_root = path!(root / "tests" / "miri-tests" / "should-pass");
        if should_pass_root.exists() {
            print_tree(&should_pass_root, "  ")?;
        }

        println!(
            "False negative (should fail) tests: {} ({})",
            miri_should_fail,
            fmt_percent(miri_should_fail, total_fail)
        );
        let should_fail_root = path!(root / "tests" / "miri-tests" / "should-fail");
        if should_fail_root.exists() {
            print_tree(&should_fail_root, "  ")?;
        }

        println!(
            "{}/{} ({}) of tests are covered.",
            total - miri_should_fail - miri_should_pass,
            total,
            fmt_percent(total - miri_should_fail - miri_should_pass, total)
        );

        Ok(())
    }

    fn fix(env: &mut BsanEnv, keep_sysroot: bool) -> Result<()> {
        let config = TestConfig {
            keep_sysroot,
            bless: false,
            fix: true,
            allow_unsafe_deps: false,
            libcxx: false,
            filters: &[],
        };
        run_tests(env, config)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct TestConfig<'a> {
    /// Record test output as canonical
    bless: bool,
    /// If tests that "should" fail or pass have the correct
    /// output, then move them into the corresponding folder.
    fix: bool,
    /// Use the current sysroot, if it exists, to build test
    /// cases.
    keep_sysroot: bool,
    /// Build tests that have dependencies. This includes tests
    /// with known security vulnerabilities or undefined behaviors
    /// that we can recreate with BorrowSanitizer. This should only
    /// be used in CI, or in a secure environment.
    allow_unsafe_deps: bool,
    /// Builds tests with C++ dependencies. This will also build an
    /// instrumented copy of libc++.
    libcxx: bool,
    /// Only run ui tests whose path contains one of these filters.
    filters: &'a [String],
}

fn run_tests(env: &mut BsanEnv, config: TestConfig<'_>) -> Result<(), anyhow::Error> {
    let sysroot_dir = path!(&env.target_dir / "sysroot");
    if !config.keep_sysroot {
        cmdq!(env.sh, "rm -rf {sysroot_dir}").run()?;
        // The cached build of the test suite's dependencies goes stale for the
        // same reasons as the sysroot: Cargo does not know to rebuild it when
        // the instrumentation pass changes.
        let dep_cache = path!(&env.target_dir / "tmp" / "bsan_ui");
        cmdq!(env.sh, "rm -rf {dep_cache}").run()?;
    }
    env.sh.set_var("BSAN_SYSROOT", &sysroot_dir);

    env.in_mode(Mode::Release, |env| {
        let args = &[];
        let mut env_guards = vec![];
        let cargo_bsan = env.build_artifact(CargoBorSan, args)?;

        // We want release mode to ensure a reasonable level of performance, but
        // we also want debug assertions enabled, too. We also enable consistency
        // checks for the wildcard tracking data structure.
        let rust_runtime = env.with_flags("RUSTFLAGS", &["-Cdebug-assertions=on"], |env| {
            env.build_artifact(
                BorSanRt,
                &["--features".to_string(), "expensive-consistency-checks".to_string()],
            )
        })?;
        let llvm_runtime = env.build_artifact(LlvmRt, args)?;

        let pass = env.build_artifact(LlvmPass, args)?;
        let symbolizer = env.sysroot_binary("llvm-symbolizer");

        env_guards.push(env.sh.push_env("BSAN_RT_RUST", &rust_runtime));
        env_guards.push(env.sh.push_env("BSAN_RT_LLVM", &llvm_runtime));

        env_guards.push(env.sh.push_env("BSAN_PLUGIN", &pass));
        env_guards.push(env.sh.push_env("BSAN_SYMBOLIZER", &symbolizer));
        env_guards.push(env.sh.push_env("CARGO_BSAN", &cargo_bsan));

        if config.fix {
            let root = &env.root_dir;
            let miri_sp = count_rs(&path!(root / "tests" / "miri-tests" / "should-pass"))?;
            let miri_sf = count_rs(&path!(root / "tests" / "miri-tests" / "should-fail"))?;
            if miri_sp > 0 {
                env_guards.push(env.sh.push_env("BSAN_SP", miri_sp.to_string()));
            }
            if miri_sf > 0 {
                env_guards.push(env.sh.push_env("BSAN_SF", miri_sf.to_string()));
            }
        }

        cmd!(env.sh, "{cargo_bsan} borsan setup").run()?;
        if config.libcxx {
            if !path!(&sysroot_dir / "libcxx" / ".installed").exists() {
                cmd!(env.sh, "{cargo_bsan} borsan setup --build-libcxx").run()?;
            }
            // This flag is read by the ui-test harness, and used to
            // determine if C++ tests should be executed.
            env_guards.push(env.sh.push_env("BSAN_CXX", "1"));
        }
        let rustflags = cmd!(env.sh, "{cargo_bsan} borsan setup --print-rustflags").output()?;
        let rustflags = String::from_utf8(rustflags.stdout)?;

        env_guards.push(env.sh.push_env("BSAN_RUSTFLAGS", rustflags.trim()));

        if config.allow_unsafe_deps {
            env_guards.push(env.sh.push_env("BSAN_UNSAFE_DEPS", "1"))
        }

        let add_bless = config.bless.then_some("--bless");
        let filters = config.filters;
        cmd!(env.sh, "cargo test -p borsan --test ui -- {add_bless...} {filters...}").run()?;
        Ok(())
    })?;
    Ok(())
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum Component {
    #[value(name = "cargo-borsan")]
    CargoBorSan,
    #[value(name = "borsan-rt")]
    BorSanRt,
    LlvmRt,
    LlvmPass,
}

#[macro_export]
macro_rules! all_components {
    () => {
        [Component::CargoBorSan, Component::BorSanRt, Component::LlvmRt, Component::LlvmPass]
    };
}

impl Deref for Component {
    type Target = dyn Buildable;

    fn deref(&self) -> &Self::Target {
        match self {
            Component::CargoBorSan => &CargoBorSan,
            Component::BorSanRt => &BorSanRt,
            Component::LlvmRt => &LlvmRt,
            Component::LlvmPass => &LlvmPass,
        }
    }
}

pub trait Buildable {
    fn artifact(&self, env: &BsanEnv) -> String;

    fn build(&self, env: &mut BsanEnv, args: &[String]) -> Result<Option<PathBuf>>;

    fn install(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn doc(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn test(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn clippy(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn check(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn miri(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }
}

macro_rules! impl_component {
    ($struct_name:ident, $artifact_name:expr, $should_install:expr, $should_miri:expr) => {
        struct $struct_name;

        impl Buildable for $struct_name {
            #[inline]
            fn artifact(&self, _env: &BsanEnv) -> String {
                $artifact_name.into()
            }

            fn doc(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
                env.doc(self.artifact(env), args)
            }

            fn build(&self, env: &mut BsanEnv, args: &[String]) -> Result<Option<PathBuf>> {
                let artifact = self.artifact(env);
                env.build(&artifact, args)?;
                if $should_install {
                    Ok(Some(path!(env.artifact_dir() / artifact)))
                } else {
                    Ok(None)
                }
            }

            fn clippy(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
                env.clippy(self.artifact(env), args)
            }

            fn install(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
                if $should_install { env.install(self.artifact(env), args) } else { Ok(()) }
            }

            fn check(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
                env.check(self.artifact(env), args)
            }

            fn test(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
                env.test(self.artifact(env), args)
            }

            fn miri(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
                if $should_miri { env.miri(self.artifact(env), args) } else { Ok(()) }
            }
        }
    };
}

impl_component!(CargoBorSan, "cargo-borsan", true, false);

static RT_FLAGS: &[&str] = &[
    "-Cpanic=abort",
    "-Zpanic_abort_tests",
    "-Cembed-bitcode=yes",
    "-Clto",
    "-Crelocation-model=pic",
];

struct LlvmRt;
impl LlvmRt {
    fn cmake(env: &mut BsanEnv) -> Result<Config> {
        let output_dir = path!(env.artifact_dir() / "llvm-rt");
        let src_dir = path!(env.toolchain_config.llvm_dir / "compiler-rt");
        let crt_include = path!(src_dir / "include");
        let sanitizer_common = path!(src_dir / "lib");

        let llvm_cmake = path!(env.toolchain_config.llvm_dir / "llvm" / "cmake");
        let cmake_common = path!(env.toolchain_config.llvm_dir / "cmake");
        let hook = path!(env.root_dir / "llvm-rt" / "hook.cmake");

        // On AArch64, atomics are lowered to calls to "outline" helpers functions, like `__aarch64_swp1_acq`.
        // These functions are implemented in assembly by Rust's `compiler_builtins`. These used to be declared
        // as `#[unsafe(naked)]`, which meant that they were only ever declarations and did not have an
        // instrumentable function body. However, recent changes have removed this attribute (see #1321).
        // Our runtime calls these functions on aarch64 during its initialization, so if they are instrumented
        // we will end up in an infinite loop. We need to pass `-mno-outline-atomics` to prevent this.
        // We could do better to ensure that our runtime becomes a no-op prior to full initialization, but
        // that would not be sufficient to fix this bug, because we insert shadow memory accesses directly
        // into the instrumented binary, which will likely segfault in this case.
        // compiler-rt's CMake doesn't invoke `llvm-config`, so we pass its flags in directly.
        let llvm_cxxflags = env.llvm_cxxflags()?;
        let mut extra_cxxflags = vec![llvm_cxxflags.as_str()];
        if env.toolchain_config.meta.host.starts_with("aarch64") {
            extra_cxxflags.push("-mno-outline-atomics");
        }
        let mut cfg = env.llvm_cmake(
            &src_dir,
            &output_dir,
            &[crt_include, sanitizer_common],
            &extra_cxxflags,
        )?;

        cfg.define("LLVM_MAIN_SRC_DIR", &env.toolchain_config.llvm_dir);
        cfg.define("COMPILER_RT_SANITIZERS_TO_BUILD", "");
        // At the end of the build process, we inject a "hook", adding a deferred
        // call to build our runtime library.
        cfg.define("CMAKE_PROJECT_CompilerRT_INCLUDE", hook);

        cfg.define("COMPILER_RT_HAS_LLVMTESTINGSUPPORT", "FALSE");
        cfg.define("LLVM_COMMON_CMAKE_UTILS", cmake_common);
        cfg.define("LLVM_CMAKE_DIR", llvm_cmake);
        cfg.define("BSAN_CLANG_FORMAT", env.sysroot_binary("clang-format"));
        if env.mode() == Mode::Debug {
            cfg.define("COMPILER_RT_DEBUG", "ON");
        }

        cfg.build_target(&LlvmRt.artifact(env));
        Ok(cfg)
    }

    fn fmt(env: &mut BsanEnv, check: bool) -> Result<()> {
        let mut cfg = Self::cmake(env)?;
        if check {
            cfg.build_target("clang-format-check");
        } else {
            cfg.build_target("clang-format");
        }
        cfg.build();
        Ok(())
    }
}

impl Buildable for LlvmRt {
    fn artifact(&self, env: &BsanEnv) -> String {
        let host = &env.toolchain_config.meta.host;
        let arch = host.split("-").next().unwrap_or_else(|| {
            panic!("Invalid target triple: `{}`", env.toolchain_config.meta.host)
        });
        format!("libclang_rt.borsan-{}.a", arch)
    }

    fn build(&self, env: &mut BsanEnv, args: &[String]) -> Result<Option<PathBuf>> {
        let mut cfg = Self::cmake(env)?;
        args.iter().for_each(|arg| {
            cfg.build_arg(arg);
        });
        let target_dir = path!(cfg.build() / "build" / "lib" / "linux");
        let target = path!(target_dir / self.artifact(env));
        Ok(Some(target))
    }
    fn install(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.in_mode(Mode::Release, |env| {
            let built = self.build(env, args)?.expect("Compiler-rt was not built.");
            env.copy_to_sysroot_libdir(&built)
        })
    }
}

struct BorSanRt;

impl Buildable for BorSanRt {
    fn artifact(&self, _env: &BsanEnv) -> String {
        "libborsan_rt.a".into()
    }

    fn doc(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.doc("borsan-rt", args)
    }

    fn build(&self, env: &mut BsanEnv, args: &[String]) -> Result<Option<PathBuf>> {
        let llvm_objcopy = env.target_binary("llvm-objcopy");
        let rust_runtime = env.with_flags("RUSTFLAGS", RT_FLAGS, |env| {
            let mut args: Vec<String> = args.to_vec();
            // We need to build the standard library from source so that we propagate
            // `-Cpanic=abort` to `core` and `alloc`. Otherwise, we will use the prebuilt
            // versions of these libraries, which use `-Cpanic=unwind`. This means that
            // the symbol `rust_eh_personality` will be included, undefined, in the final
            // static library.
            args.push("-Zbuild-std=core,alloc".to_string());
            env.build("borsan-rt", &args)?;
            Ok(env.assert_artifact(&self.artifact(env)))
        })?;

        cmdq!(env.sh, "{llvm_objcopy} -w -G __borsan_*").arg(&rust_runtime).run()?;

        Ok(Some(rust_runtime))
    }

    fn test(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.with_flags("RUSTFLAGS", RT_FLAGS, |env| env.test("borsan-rt", args))
    }

    fn clippy(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.with_flags("RUSTFLAGS", RT_FLAGS, |env| env.clippy("borsan-rt", args))
    }

    fn check(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.with_flags("RUSTFLAGS", RT_FLAGS, |env| env.check("borsan-rt", args))
    }

    fn miri(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.with_flags(
            "MIRIFLAGS",
            &["-Zmiri-permissive-provenance", "-Zmiri-disable-alignment-check"],
            |env| env.miri("borsan-rt", args),
        )
    }

    fn install(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.in_mode(Mode::Release, |env| {
            self.build(env, args)?;
            let runtime = env.assert_artifact(&self.artifact(env));
            env.copy_to_sysroot_libdir(&runtime)
        })
    }
}

struct LlvmPass;

impl LlvmPass {
    fn cmake(env: &mut BsanEnv) -> Result<Config> {
        let source_dir = path!(env.root_dir / "llvm-pass");
        let output_dir = path!(env.artifact_dir() / "llvm-pass");
        let mut cfg = env.llvm_cmake(&source_dir, &output_dir, &[], &[])?;
        // The pass's CMakeLists.txt invokes `llvm-config --cxxflags` itself.
        cfg.define("LLVM_CONFIG", env.sysroot_binary("llvm-config"));
        cfg.define("BSAN_CLANG_FORMAT", env.sysroot_binary("clang-format"));
        Ok(cfg)
    }

    fn fmt(env: &mut BsanEnv, check: bool) -> Result<()> {
        let mut cfg = LlvmPass::cmake(env)?;
        if check {
            cfg.build_target("clang-format-check");
        } else {
            cfg.build_target("clang-format");
        }
        cfg.build();
        Ok(())
    }

    fn tidy(env: &mut BsanEnv) -> Result<()> {
        let mut cfg = LlvmPass::cmake(env)?;
        cfg.build_target("clang-tidy");
        cfg.build();
        Ok(())
    }
}

impl Buildable for LlvmPass {
    fn artifact(&self, env: &BsanEnv) -> String {
        let Some(llvm_version) = env.toolchain_config.meta.llvm_version.as_ref() else {
            crate::utils::show_error!(
                "Unable to resolve the LLVM version of the BorrowSanitizer toolchain."
            )
        };
        #[cfg(target_os = "macos")]
        let ext = "dylib";
        #[cfg(target_os = "linux")]
        let ext = "so";
        format!("libborsan-plugin-{}.{ext}", llvm_version.major)
    }

    fn doc(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn build(&self, env: &mut BsanEnv, _args: &[String]) -> Result<Option<PathBuf>> {
        let mut cfg = LlvmPass::cmake(env)?;
        cfg.build_target("borsan_plugin");
        cfg.pic(true);
        let path = cfg.build();
        Ok(Some(path!(path / "build" / self.artifact(env))))
    }

    fn test(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn clippy(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn install(&self, env: &mut BsanEnv, args: &[String]) -> Result<()> {
        env.in_mode(Mode::Release, |env| {
            let pass = self.build(env, args)?.expect("LLVM pass was not built.");
            env.copy_to_sysroot_libdir(&pass)
        })
    }

    fn check(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }

    fn miri(&self, _env: &mut BsanEnv, _args: &[String]) -> Result<()> {
        Ok(())
    }
}
